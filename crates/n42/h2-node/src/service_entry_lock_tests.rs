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
            dial: None,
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
    let entry = if found.commit {
        commit_qc_for(&rig, &[1, 2, 3], found.entry_view, b)
    } else {
        let wire = prepare_qc(&rig.svc, &rig.keys, &[1, 2, 3], found.entry_view, b);
        let wire = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
        wire_bridge::qc_to_engine(&wire, 4, "test").expect("an engine QC")
    };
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
async fn wanting() -> (Rig, Rig, B256) {
    let mut peer = node(4, 1, None).await;
    let (mut rig, b, lock) =
        restart(Found { journalled: &[1], commit: true, dial: Some(peer.addr.clone()), ..Found::default() }).await;
    assert_eq!(lock, ENTRY);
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
    rig.svc.restored_lock_block = Some(LockBlockWish::new(b));
    rig.svc.body_requested_at.clear();
    (rig, peer, b)
}

fn asks(rig: &Rig) -> Option<u64> {
    rig.svc.restored_lock_block.map(|wish| wish.asks)
}

/// Nobody has the block: the pauses double from 750 ms to 30 s, so an hour
/// takes 125 asks (4,801 without them); a newly connected peer is asked at
/// once and the pauses start again.
#[tokio::test]
async fn a_lock_block_nobody_has_is_asked_for_less_and_less() {
    let (mut rig, peer, _) = Box::pin(wanting()).await;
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
    let (mut rig, peer, b) = Box::pin(wanting()).await;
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
    let (mut rig, _peer, b) = Box::pin(wanting()).await;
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
    let (mut rig, mut peer, b) = Box::pin(wanting()).await;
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

/// The end of the wish names the refusal it was given. A block whose parent
/// lost its height never reached the execution layer, and the log must not
/// say that the layer called it INVALID.
#[tokio::test]
async fn the_end_of_the_wish_names_the_refusal() {
    let (mut rig, _peer, b) = Box::pin(wanting()).await;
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

/// The lock's block is told once at the start, again only when the lock is on
/// another block, and by the loop itself.
#[tokio::test]
async fn the_lock_observer_hears_the_restored_lock_and_each_new_one() {
    let (mut rig, _peer, b) = Box::pin(wanting()).await;
    let told = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let hears = told.clone();
    rig.svc.lock_observer = Some(Box::new(move |hash, view| hears.lock().expect("told").push((hash, view))));
    let mut events = Vec::new();
    rig.svc.drain_outputs(&mut events).await.expect("drains");
    rig.svc.drain_outputs(&mut events).await.expect("drains");
    let lock = rig.svc.engine.locked_qc().view;
    assert_eq!(*told.lock().expect("told"), [(b, lock)]);
    let next = B256::repeat_byte(0x33);
    let qc = commit_qc_for(&rig, &[1, 2, 3], ENTRY + 1, next);
    rig.svc.engine.adopt_verified_qc_by(&qc, n42_h2_consensus::QcCarrier::AboveView).expect("adopted");
    rig.svc.drain_outputs(&mut events).await.expect("drains");
    assert_eq!(*told.lock().expect("told"), [(b, lock), (next, ENTRY + 1)]);
}
