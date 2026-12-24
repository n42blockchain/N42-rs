// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! v1.4 V14-1 on the wire: two real services over loopback TCP, one asking
//! for a view report on `/rpc/view_report/1/ssz_snappy`, the other answering
//! through its own handler. What the asker sees is what a peer sees: a
//! signed body that its engine's check counts, or no reply at all.

use super::*;
use n42_h2_primitives::consensus::{EntryCertificate, JoinCertificate, QuorumCertificate};
use n42_h2_wire::view_report::{ViewReport, CERT_KIND_JC, CERT_KIND_VOTE_QC};

/// A rig whose engine was recovered having signed up to `signed` (a v1.3
/// journal: no entry record), so E = 1 < S until an entry reaches S.
async fn recovered_node(keys: &[BlsSecretKey], set: &ValidatorSet, index: usize, signed: u64) -> Rig {
    recovered_node_with(keys, set, index, signed, Arc::new(n42_h2_consensus::NoopVoteLog)).await
}

pub(super) async fn recovered_node_with(
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    index: usize,
    signed: u64,
    log: Arc<dyn n42_h2_consensus::VoteLogWriter>,
) -> Rig {
    let held = crate::persistence::ConsensusCheckpoint {
        view: signed,
        locked_qc: QuorumCertificate::genesis(),
        last_committed_qc: QuorumCertificate::genesis(),
        consecutive_timeouts: 0,
        last_voted_view: signed,
        last_commit_voted_view: signed,
    };
    recovered_node_from(keys, set, index, held, log).await
}

/// A rig whose engine starts on what a disk held.
pub(super) async fn recovered_node_from(
    keys: &[BlsSecretKey],
    set: &ValidatorSet,
    index: usize,
    held: crate::persistence::ConsensusCheckpoint,
    log: Arc<dyn n42_h2_consensus::VoteLogWriter>,
) -> Rig {
    let mut config = TransportConfig::new(ID).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().expect("addr"));
    if PROFILE1.with(std::cell::Cell::get) {
        config = config.with_profile1(n42_h2_net::Profile1Gossip::new(keys.len(), n42_h2_net::HeaderProfile::default()));
    }
    let mut transport = H2V4Transport::new(config).expect("transport");
    let listen = within(async {
        loop {
            match transport.next_event().await {
                Some(TransportEvent::Listening(addr)) => return addr,
                Some(_) => {}
                None => panic!("transport ended before listening"),
            }
        }
    })
    .await;
    let addr = listen.with(libp2p::multiaddr::Protocol::P2p(*transport.local_peer_id()));
    let (tx, rx) = mpsc::channel::<EngineOutput>(256);
    let mut engine = ConsensusEngine::with_recovered_state_and_vote_log(
        index as u32,
        keys[index].clone(),
        n42_h2_consensus::EpochManager::new(set.clone()),
        1_000,
        4_000,
        tx,
        held.view,
        held.locked_qc,
        held.last_committed_qc,
        held.consecutive_timeouts,
        held.last_voted_view,
        held.last_commit_voted_view,
        log,
    );
    engine.enable_h2_v4_signing(ID);
    let el = MockExecutionLayer::new();
    let driver = ExecutionDriver::new(el.clone(), ID.genesis_hash);
    let svc = H2Service::new(transport, engine, driver, rx, keys.len());
    Rig { svc, el, addr, seen: Vec::new(), keys: keys.to_vec() }
}

/// `asker` dials `server`; returns once both see each other.
pub(super) async fn connect(asker: &mut Rig, server: &mut Rig) {
    asker.svc.transport.dial(server.addr.clone()).expect("dial");
    let mut ignored = Vec::new();
    super::net_tests::pump(asker, server, (false, false), &mut ignored, |a, b, _| {
        !a.svc.transport.connected_peer_ids().is_empty() && !b.svc.transport.connected_peer_ids().is_empty()
    })
    .await;
}

/// `asker` asks `server` for a report over `nonce`; both services handle
/// their events meanwhile. The reply as the asker's transport surfaces it.
async fn ask(asker: &mut Rig, server: &mut Rig, nonce: B256) -> Result<Vec<u8>, String> {
    let server_peer = *server.svc.transport.local_peer_id();
    asker.svc.transport.request_view_report(server_peer, nonce);
    within(async {
        loop {
            tokio::select! {
                event = server.svc.transport.next_event() => {
                    server.svc.handle_transport_event(event.expect("server transport open")).expect("handled");
                }
                event = asker.svc.transport.next_event() => match event.expect("asker transport open") {
                    TransportEvent::ViewReportFetched { nonce: n, reply, .. } if n == nonce => return reply,
                    other => asker.svc.handle_transport_event(other).expect("handled"),
                },
            }
        }
    })
    .await
}

pub(super) fn shared_keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
    keys(4)
}

/// Any peer, once a second: a member is answered with a body its own check
/// counts, not again inside the second, and again after it; a stranger
/// (not a member) is answered the same way.
#[tokio::test]
async fn any_peer_is_answered_once_a_second() {
    let (keys, set) = shared_keys();
    let mut server = node_in(&keys, &set, 1, None).await;
    let mut asker = node_in(&keys, &set, 0, None).await;
    let mut stranger = node_in(&keys, &set, 2, None).await;
    connect(&mut asker, &mut server).await;
    connect(&mut stranger, &mut server).await;
    server.svc = server.svc.with_view_reports(true, false, false);
    assert!(server.svc.add_view_report_member(*asker.svc.transport.local_peer_id()));

    let nonce = B256::repeat_byte(0x31);
    let body = ask(&mut asker, &mut server, nonce).await.expect("a member is answered");
    let counted = asker.svc.engine.check_view_report(&body, nonce).expect("the asker's check counts it");
    assert_eq!((counted.member, counted.cert_view, counted.enter), (1, 0, 1), "the genesis QC, enter 1");
    assert_eq!(ViewReport::decode(&body).expect("decode").cert_kind, CERT_KIND_VOTE_QC);

    let nonce = B256::repeat_byte(0x34);
    let body = ask(&mut stranger, &mut server, nonce).await.expect("a stranger is answered");
    assert!(stranger.svc.engine.check_view_report(&body, nonce).is_ok());
    assert!(!server.svc.view_reports().is_member(stranger.svc.transport.local_peer_id()));

    let again = ask(&mut asker, &mut server, B256::repeat_byte(0x32)).await;
    assert!(again.is_err(), "member inside the second: no reply ({again:?})");
    let again = ask(&mut stranger, &mut server, B256::repeat_byte(0x35)).await;
    assert!(again.is_err(), "stranger inside the second: no reply ({again:?})");
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    let nonce = B256::repeat_byte(0x33);
    let body = ask(&mut asker, &mut server, nonce).await.expect("answered after the interval");
    assert!(asker.svc.engine.check_view_report(&body, nonce).is_ok());
    assert!(ask(&mut stranger, &mut server, B256::repeat_byte(0x36)).await.is_ok(), "the stranger too");
}

/// The E < S silence on the wire: a member recovered with signatures up to
/// view 10 and no entry record sends no reply at all, and answers at once
/// (its member's turn was not spent on the silence) after a journalled
/// certificate enters 10.
#[tokio::test]
async fn a_silenced_server_sends_nothing_until_its_entry_reaches_s() {
    let (keys, set) = shared_keys();
    let mut server = recovered_node(&keys, &set, 1, 10).await;
    let mut asker = node_in(&keys, &set, 0, None).await;
    connect(&mut asker, &mut server).await;
    server.svc = server.svc.with_view_reports(true, false, false);
    server.svc.add_view_report_member(*asker.svc.transport.local_peer_id());
    assert!(server.svc.engine.view_report_silenced());

    let silent = ask(&mut asker, &mut server, B256::repeat_byte(0x41)).await;
    assert!(silent.is_err(), "E < S: no reply ({silent:?})");

    // A journalled TC of view 9 (enter 10 at tenure 1) brings E to S.
    let message = server.svc.engine.signing_profile().timeout_message(9);
    let sigs: Vec<_> = (1..4).map(|i| server.svc.engine.signing_profile().sign(&keys[i], &message)).collect();
    let refs: Vec<_> = sigs.iter().collect();
    let tc = n42_h2_primitives::consensus::TimeoutCertificate {
        view: 9,
        aggregate_signature: n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate"),
        signers: [false, true, true, true].into_iter().collect(),
        high_qc: QuorumCertificate::genesis(),
    };
    server.svc.engine.restore_entry_certificates(vec![EntryCertificate::Tc(tc)]);
    assert!(!server.svc.engine.view_report_silenced());
    let nonce = B256::repeat_byte(0x42);
    let body = ask(&mut asker, &mut server, nonce).await.expect("answers at once, its turn unspent");
    let counted = asker.svc.engine.check_view_report(&body, nonce).expect("counts");
    assert_eq!((counted.cert_view, counted.enter, counted.v_m), (9, 10, 10));
}

/// Kind 4 on the wire: a member whose journalled certificate is a JC
/// reports it, and the asker's check counts it with `enter = min(view_i)`.
#[tokio::test]
async fn a_jc_report_crosses_the_wire_and_counts() {
    let (keys, set) = shared_keys();
    let mut server = node_in(&keys, &set, 1, None).await;
    let mut asker = node_in(&keys, &set, 0, None).await;
    connect(&mut asker, &mut server).await;
    server.svc = server.svc.with_view_reports(true, false, false);
    server.svc.add_view_report_member(*asker.svc.transport.local_peer_id());
    let profile = server.svc.engine.signing_profile();
    let sigs = [profile.sign(&keys[2], &profile.timeout_message(11)), profile.sign(&keys[3], &profile.timeout_message(12))];
    let refs: Vec<_> = sigs.iter().collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate");
    server.svc.engine.restore_entry_certificates(vec![EntryCertificate::Jc(JoinCertificate::new(vec![(2, 11), (3, 12)], aggregate))]);

    let nonce = B256::repeat_byte(0x51);
    let body = ask(&mut asker, &mut server, nonce).await.expect("answered");
    let report = ViewReport::decode(&body).expect("decode");
    assert_eq!((report.cert_kind, report.v_m), (CERT_KIND_JC, 1), "v_m = min(view 1, enter 11)");
    let counted = asker.svc.engine.check_view_report(&body, nonce).expect("counts");
    assert_eq!((counted.cert_view, counted.enter), (10, 11));
}

/// `asker` asks `server` for its best certificate (`view_cert/1`) entering
/// above view 0: whether one came.
async fn ask_cert(asker: &mut Rig, server: &mut Rig) -> bool {
    let server_peer = *server.svc.transport.local_peer_id();
    asker.svc.transport.request_view_cert(server_peer, 0);
    within(async {
        loop {
            tokio::select! {
                event = server.svc.transport.next_event() => {
                    server.svc.handle_transport_event(event.expect("server transport open")).expect("handled");
                }
                event = asker.svc.transport.next_event() => match event.expect("asker transport open") {
                    TransportEvent::ViewCertFetched { reply, .. } => {
                        return matches!(reply, Ok(n42_h2_net::view_cert::ViewCertResponse::Cert(_)));
                    }
                    other => asker.svc.handle_transport_event(other).expect("handled"),
                },
            }
        }
    })
    .await
}

/// A halted member sends no view report: after a proven conflict, after a
/// restart into that halt, after a committed block that its execution layer
/// refuses, and after a vote log that cannot be written. `view_cert/1` answers
/// in all of them, and one that is not halted answers both.
#[tokio::test]
async fn a_halted_member_sends_no_view_report() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Case {
        Runs,
        VoteLog,
        Invalid,
        Conflict,
        InvalidThenConflict,
        Restart,
    }
    let dir = tempfile::tempdir().expect("datadir");
    let path = crate::safety_halt::evidence_path(dir.path());
    for case in [Case::Runs, Case::VoteLog, Case::Invalid, Case::Conflict, Case::InvalidThenConflict, Case::Restart] {
        let mut server = if case == Case::Restart {
            // The evidence of the case before is in the datadir.
            node(4, 0, None).await
        } else {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_file(crate::safety_halt::record_path(&path));
            let _ = std::fs::remove_file(crate::execution_halt::halt_path(dir.path()));
            let _ = std::fs::remove_file(crate::execution_halt::record_path(dir.path()));
            super::halt_tests::committed_rig().await.0
        };
        server.svc = server.svc.with_safety_halt_file(path.clone()).with_view_reports(true, false, false).with_view_certs(true);
        if matches!(case, Case::Invalid | Case::InvalidThenConflict) {
            server.svc.halt_commit_invalid(B256::repeat_byte(0x33), Some(1), "refused".to_owned(), false);
        }
        if matches!(case, Case::Conflict | Case::InvalidThenConflict) {
            super::halt_tests::conflicted(&mut server).await;
        }
        if case == Case::VoteLog {
            server.svc.engine.halt_voting("vote_log");
        }
        let reason = match case {
            Case::Runs => None,
            Case::VoteLog => Some("vote_log"),
            Case::Conflict | Case::Restart => Some("commit_conflict"),
            Case::Invalid | Case::InvalidThenConflict => Some("commit_invalid"),
        };
        assert_eq!(server.svc.voting_halted(), reason, "{case:?}");
        assert!(!server.svc.engine.view_report_silenced(), "{case:?}: only the halt can silence it");

        let set = server.svc.engine.epoch_manager().current_validator_set().clone();
        let mut asker = node_in(&server.keys, &set, 1, None).await;
        connect(&mut asker, &mut server).await;
        let nonce = B256::repeat_byte(0x61);
        let reply = ask(&mut asker, &mut server, nonce).await;
        if case == Case::Runs {
            asker.svc.engine.check_view_report(&reply.expect("answered"), nonce).expect("counts");
        } else {
            assert!(reply.is_err(), "{case:?}: no reply ({reply:?})");
        }
        assert!(ask_cert(&mut asker, &mut server).await, "{case:?}: view_cert answers");
    }
}

/// Rule 5e: a certificate that enters a higher view is still in the transport
/// when the abstention would end. It is handled first, and the floor covers
/// the view it enters.
#[tokio::test]
async fn a_collected_floor_covers_a_certificate_the_transport_holds() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut asker, _) = on_a_store(dir.path()).await;
    let keys = asker.keys.clone();
    let set = asker.svc.engine.epoch_manager().current_validator_set().clone();
    let mut server = node_in(&keys, &set, 1, None).await;
    connect(&mut asker, &mut server).await;
    asker.svc = asker.svc.with_view_reports(true, true, true);
    server.svc = server.svc.with_view_reports(true, false, false);

    // The three other members report the genesis QC.
    let peer = *server.svc.transport.local_peer_id();
    let asked = asker.svc.view_reports.due_round(std::time::Instant::now(), &[peer; 3]);
    let nonce = asked.first().expect("a round").1;
    let mut outcome = None;
    for i in 1..4 {
        let mut member = node_in(&keys, &set, i, None).await;
        let body = member.svc.engine.view_report(nonce).expect("a report");
        outcome = asker.svc.view_reports.on_reply(&mut asker.svc.engine, peer, nonce, Ok(body));
    }
    let outcome = outcome.expect("2f+1 members");
    assert!(outcome.floor < 16, "{outcome:?}");
    assert!(asker.svc.engine.vote_floor().is_abstaining(), "no commit above it yet");

    // Member 1 enters view 51 by TC(50) and answers once more.
    let profile = server.svc.engine.signing_profile();
    let sigs: Vec<_> = (1..4).map(|i| profile.sign(&keys[i], &profile.timeout_message(50))).collect();
    let refs: Vec<_> = sigs.iter().collect();
    let tc = n42_h2_primitives::consensus::TimeoutCertificate {
        view: 50,
        aggregate_signature: n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate"),
        signers: [false, true, true, true].into_iter().collect(),
        high_qc: QuorumCertificate::genesis(),
    };
    server.svc.engine.restore_entry_certificates(vec![EntryCertificate::Tc(tc)]);
    asker.svc.transport.request_view_report(peer, nonce);
    within(async {
        loop {
            tokio::select! {
                event = server.svc.transport.next_event() => {
                    let event = event.expect("server transport open");
                    let asked = matches!(event, TransportEvent::ViewReportRequest { .. });
                    server.svc.handle_transport_event(event).expect("handled");
                    if asked { break }
                }
                event = asker.svc.transport.next_event() => {
                    asker.svc.handle_transport_event(event.expect("asker transport open")).expect("handled");
                }
            }
        }
    })
    .await;
    // The reply crosses while the asker looks at nothing.
    let quiet = tokio::time::Instant::now() + Duration::from_millis(500);
    while let Ok(event) = tokio::time::timeout_at(quiet, server.svc.transport.next_event()).await {
        server.svc.handle_transport_event(event.expect("server transport open")).expect("handled");
    }
    let (a, header, body) = block(1, ID.genesis_hash);
    asker.svc.remember_block(a, &header);
    asker.svc.remember_body(a, body);
    asker.svc.remember_imported(a);
    commit_in_33(&mut asker, a);
    within(asker.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(asker.svc.engine.vote_floor(), &n42_h2_consensus::VoteFloor::At(51));
}

/// Rule 5e: a report counted in a round that did not complete still names a
/// view its certificate enters; the floor of a later round covers it. So does it
/// when the report comes after its round.
#[tokio::test]
async fn a_collected_floor_covers_a_report_of_an_earlier_round() {
    covers_a_report_of_an_earlier_round(false).await;
    covers_a_report_of_an_earlier_round(true).await;
}

async fn covers_a_report_of_an_earlier_round(late: bool) {
    let (keys, set) = shared_keys();
    let mut asker = node_in(&keys, &set, 0, None).await;
    asker.svc = asker.svc.with_view_reports(false, true, true);
    asker.svc.engine.abstain_without_floor();
    let peer = *asker.svc.transport.local_peer_id();
    let now = std::time::Instant::now();

    let nonce = asker.svc.view_reports.due_round(now, &[peer; 3]).first().expect("a round").1;
    let mut member = node_in(&keys, &set, 1, None).await;
    let profile = member.svc.engine.signing_profile();
    let sigs: Vec<_> = (1..4).map(|i| profile.sign(&keys[i], &profile.timeout_message(15))).collect();
    let refs: Vec<_> = sigs.iter().collect();
    let tc = n42_h2_primitives::consensus::TimeoutCertificate {
        view: 15,
        aggregate_signature: n42_h2_primitives::bls::AggregateSignature::aggregate(&refs).expect("aggregate"),
        signers: [false, true, true, true].into_iter().collect(),
        high_qc: QuorumCertificate::genesis(),
    };
    member.svc.engine.restore_entry_certificates(vec![EntryCertificate::Tc(tc)]);
    let body = member.svc.engine.view_report(nonce).expect("a report");
    let first = nonce;
    if !late {
        assert!(asker.svc.view_reports.on_reply(&mut asker.svc.engine, peer, first, Ok(body.clone())).is_none(), "one of three");
    }

    let later = now + Duration::from_secs(3_600);
    let nonce = asker.svc.view_reports.due_round(later, &[peer; 3]).first().expect("a second round").1;
    if late {
        assert!(asker.svc.view_reports.on_reply(&mut asker.svc.engine, peer, first, Ok(body)).is_none(), "of another round");
    }
    let mut outcome = None;
    for i in 1..4 {
        let mut member = node_in(&keys, &set, i, None).await;
        let body = member.svc.engine.view_report(nonce).expect("a report");
        outcome = asker.svc.view_reports.on_reply(&mut asker.svc.engine, peer, nonce, Ok(body));
    }
    assert!(outcome.expect("2f+1 members").floor < 16);
    assert_eq!(asker.svc.engine.vote_floor().floor(), Some(16));
}

/// Member 0 on the store in `dir`, abstaining, with a floor of 32 it collected
/// in this life; every checkpoint it writes is counted.
pub(super) async fn with_a_collected_floor(dir: &std::path::Path) -> (Rig, Arc<std::sync::atomic::AtomicUsize>) {
    let (mut rig, saves) = on_a_store(dir).await;
    assert_eq!(rig.svc.engine.take_collected_floor(32).expect("a floor"), 32);
    (rig, saves)
}

pub(super) async fn on_a_store(dir: &std::path::Path) -> (Rig, Arc<std::sync::atomic::AtomicUsize>) {
    use crate::persistence::{checkpoint_from, ConsensusStore};
    let (keys, set) = shared_keys();
    let store = ConsensusStore::open(dir).expect("open");
    assert!(store.floor_start(None, crate::start_rules::ElHead::GENESIS).expect("starts").abstains());
    let mut rig = recovered_node_with(&keys, &set, 0, 0, Arc::new(store.vote_log().expect("log"))).await;
    let journal = crate::block_journal::BlockJournal::open(dir.join("block-journal")).expect("journal");
    let saves = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = Arc::clone(&saves);
    rig.svc = rig.svc.with_block_journal(journal).with_checkpoint(move |engine| {
        store.save(&checkpoint_from(engine)).map_err(|err| err.to_string())?;
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    });
    rig.svc.engine.watch_own_key(None, None);
    rig.svc.engine.abstain_without_floor();
    (rig, saves)
}

/// The Decide of `b` in view 33 arrives.
pub(super) fn commit_in_33(rig: &mut Rig, b: B256) {
    commit_in(rig, 33, b);
}

pub(super) fn commit_in(rig: &mut Rig, view: u64, b: B256) {
    let keys = rig.keys.clone();
    let profile = rig.svc.engine.signing_profile();
    let sigs: Vec<_> = (1..4).map(|i| profile.sign(&keys[i], &profile.commit_message(view, b, B256::ZERO))).collect();
    let commit_qc = QuorumCertificate {
        view,
        block_hash: b,
        aggregate_signature: n42_h2_primitives::bls::AggregateSignature::aggregate(&sigs.iter().collect::<Vec<_>>()).expect("aggregate"),
        signers: [false, true, true, true].into_iter().collect(),
    };
    let decide = n42_h2_primitives::consensus::Decide { view, block_hash: b, commit_qc, validator_changes_hash: B256::ZERO };
    let decide = n42_h2_primitives::consensus::ConsensusMessage::Decide(decide);
    rig.svc.engine.process_event(ConsensusEvent::Message(decide)).expect("the commit");
}

pub(super) fn on_disk(dir: &std::path::Path) -> (crate::persistence::VoteFloorRecord, Option<u64>) {
    // A copy: the node under test holds the directory itself.
    let copy = tempfile::tempdir().expect("a dir");
    for file in std::fs::read_dir(dir).expect("read").map(|entry| entry.expect("an entry").path()).filter(|path| path.is_file()) {
        std::fs::copy(&file, copy.path().join(file.file_name().expect("a name"))).expect("copy");
    }
    let store = crate::persistence::ConsensusStore::open(copy.path()).expect("open");
    let committed = store.load().expect("load").map(|held| held.last_committed_qc.view);
    (store.vote_floor().expect("the record"), committed.filter(|view| *view > 0))
}

/// A commit above a collected floor arrives before its block, and the chain
/// then stands still: the block and its parent alone end the abstention on the
/// disk, by a checkpoint written without a new commit.
#[tokio::test]
async fn a_block_that_comes_after_its_commit_secures_the_floor_without_another_commit() {
    use crate::persistence::VoteFloorRecord::{NoFloor, Set};
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, saves) = with_a_collected_floor(dir.path()).await;
    let saved = || saves.load(std::sync::atomic::Ordering::SeqCst);
    let (a, header_a, body_a) = block(1, ID.genesis_hash);
    let (b, header_b, body_b) = block(2, a);
    commit_in_33(&mut rig, b);
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert_eq!((saved(), on_disk(dir.path())), (1, (NoFloor, Some(33))), "the commit's own checkpoint; its block is not here");

    rig.svc.remember_block(b, &header_b);
    rig.svc.remember_body(b, body_b);
    rig.svc.remember_imported(b);
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert_eq!((saved(), on_disk(dir.path())), (1, (NoFloor, Some(33))), "the block before it is not here");

    rig.svc.remember_block(a, &header_a);
    rig.svc.remember_body(a, body_a);
    rig.svc.remember_imported(a);
    rig.svc.floor_tried = None;
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert_eq!((saved(), on_disk(dir.path())), (2, (Set(34), Some(33))), "no commit since");
    rig.svc.floor_tried = None;
    within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
    assert_eq!(saved(), 2, "once");
}

/// The committed block's body is here and not executed: it is not journalled
/// for the floor's sake, and the abstention stands until it is imported.
#[tokio::test]
async fn a_committed_block_that_is_not_imported_does_not_end_the_abstention() {
    use crate::persistence::VoteFloorRecord::{NoFloor, Set};
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = with_a_collected_floor(dir.path()).await;
    let (a, header, body) = block(1, ID.genesis_hash);
    commit_in_33(&mut rig, a);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    rig.svc.remember_block(a, &header);
    rig.svc.remember_body(a, body);
    rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
    assert!(!rig.svc.block_journal().expect("journal").contains(&a), "not executed here");
    assert_eq!(on_disk(dir.path()), (NoFloor, Some(33)));
    rig.svc.remember_imported(a);
    rig.svc.secure_collected_floor(&mut Vec::new()).await.expect("no fault");
    assert_eq!(on_disk(dir.path()), (Set(34), Some(33)));
}

/// After a safety halt nothing more is written about the floor: the commit may
/// be one of the two that conflict. The member goes on abstaining on its disk.
#[tokio::test]
async fn a_halted_member_does_not_end_its_abstention() {
    use crate::persistence::VoteFloorRecord::{NoFloor, Set};
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, saves) = with_a_collected_floor(dir.path()).await;
    let (a, header, body) = block(1, ID.genesis_hash);
    commit_in_33(&mut rig, a);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    rig.svc.remember_block(a, &header);
    rig.svc.remember_body(a, body);
    rig.svc.remember_imported(a);
    rig.svc.safety_halt = Some(crate::safety_halt::SafetyHalt::Unreadable { path: dir.path().join("evidence"), error: "damaged".into() });
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    let saved = saves.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!((saved, on_disk(dir.path())), (1, (NoFloor, Some(33))), "halted");
    // The halt alone stood in the way.
    rig.svc.safety_halt = None;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(on_disk(dir.path()), (Set(34), Some(33)));
}

/// The order on the disk at a commit that secures the floor: the commit's own
/// checkpoint, the one that secures the floor, the floor file, the mark. Cut
/// off before the last, the member would abstain at a restart; the running one
/// tries again.
#[tokio::test]
async fn the_checkpoint_is_on_the_disk_before_the_abstention_ends() {
    use crate::persistence::{write_cut, VoteFloorRecord::{NoFloor, Set}};
    for (writes, then) in [(0, (NoFloor, None)), (1, (NoFloor, Some(33))), (2, (NoFloor, Some(33))), (3, (NoFloor, Some(33))), (4, (Set(34), Some(33)))] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = with_a_collected_floor(dir.path()).await;
        let (a, header, body) = block(1, ID.genesis_hash);
        rig.svc.remember_block(a, &header);
        rig.svc.remember_body(a, body);
        rig.svc.remember_imported(a);
        rig.svc.make_durable(a).await;
        commit_in_33(&mut rig, a);
        let mut events = Vec::new();
        write_cut::after(Some(writes));
        let drained = within(rig.svc.drain_outputs(&mut events)).await;
        write_cut::after(None);
        drained.expect("drain");
        assert_eq!(on_disk(dir.path()), then, "cut off after {writes} writes");
        // A commit whose own checkpoint failed is not finalised here: its
        // checkpoint is not written by this road either.
        let later = if writes == 0 { (NoFloor, None) } else { (Set(34), Some(33)) };
        rig.svc.floor_tried = None;
        within(rig.svc.drain_outputs(&mut events)).await.expect("drain");
        assert_eq!(on_disk(dir.path()), later, "cut off after {writes} writes, then tried again");
    }
}

/// The block before the committed one is in the execution layer's memory only,
/// has no journalled copy, and the layer does not hand it out for a new one: the
/// abstention stands until the layer has persisted it.
#[tokio::test]
async fn a_pruned_ancestor_that_is_not_persisted_does_not_end_the_abstention() {
    use crate::persistence::VoteFloorRecord::{NoFloor, Set};
    use n42_h2_execution::{ChainBlock, PersistedHeight};
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = with_a_collected_floor(dir.path()).await;
    let persisted = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let height = Arc::clone(&persisted);
    rig.svc.driver.set_persisted_height(Arc::new(move || PersistedHeight::Known(height.load(std::sync::atomic::Ordering::SeqCst))));
    let (a, header_a, _) = block(1, ID.genesis_hash);
    let (b, header_b, body_b) = block(2, a);
    rig.el.hold_block(ChainBlock { header: header_a, transactions: Vec::new(), withdrawals: None });
    rig.svc.remember_block(b, &header_b);
    rig.svc.remember_body(b, body_b);
    rig.svc.remember_imported(a);
    rig.svc.remember_imported(b);
    rig.svc.make_durable(b).await;
    let journalled = |rig: &Rig| [a, b].map(|hash| rig.svc.block_journal().expect("journal").contains(&hash));
    assert_eq!(journalled(&rig), [true, true], "durable with its ancestor");
    rig.el.miss_block_reads(usize::MAX);

    commit_in_33(&mut rig, b);
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(journalled(&rig), [false, true], "the commit took the ancestor out");
    assert_eq!(on_disk(dir.path()), (NoFloor, Some(33)), "it is in the layer's memory only");

    rig.el.miss_block_reads(0);
    persisted.store(1, std::sync::atomic::Ordering::SeqCst);
    rig.svc.floor_tried = None;
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drain");
    assert_eq!(on_disk(dir.path()), (Set(34), Some(33)), "persisted by the layer");
    assert_eq!(journalled(&rig), [false, true], "without a new copy");
}

/// Rule 5e (iii) through the road a commit vote takes: the bound of a block
/// about to be journalled is the view this member is in.
#[tokio::test]
async fn a_block_above_the_view_it_is_certified_in_is_not_journalled() {
    let (keys, set) = shared_keys();
    for (view, journalled) in [(9, true), (10, false), (1_000, false)] {
        let dir = tempfile::tempdir().expect("a dir");
        let mut rig = recovered_node(&keys, &set, 0, 9).await;
        rig.svc = rig.svc.with_block_journal(crate::block_journal::BlockJournal::open(dir.path()).expect("journal"));
        rig.svc.header_rules.profile1 = true;
        let mut header = block(1, ID.genesis_hash).1;
        header.extra_data = n42_h2_consensus::HeaderExtra::for_view(view).encode();
        let hash = header.hash_slow();
        let body = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None));
        rig.svc.remember_block(hash, &header);
        rig.svc.remember_body(hash, body);
        rig.svc.make_durable(hash).await;
        assert_eq!(rig.svc.block_journal().expect("journal").contains(&hash), journalled, "view {view} in view 9");
    }
}

/// A member that is behind takes the commit of a far view with its block: the
/// journal names no view that the vote log has not entered, wherever the member
/// is stopped on that road. The next start takes the record for whole each time.
#[tokio::test]
async fn a_stop_on_the_road_of_a_far_commit_leaves_a_whole_record() {
    use crate::persistence::ConsensusStore;
    let dir = tempfile::tempdir().expect("a dir");
    let mut rig = on_a_store(dir.path()).await.0;
    rig.svc.engine.set_vote_floor(0).expect("in force");
    rig.svc.header_rules.profile1 = true;
    let mut header = block(1, ID.genesis_hash).1;
    header.extra_data = n42_h2_consensus::HeaderExtra::for_view(33).encode();
    let hash = header.hash_slow();
    let body = alloy_primitives::Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None));
    rig.svc.remember_block(hash, &header);
    rig.svc.remember_body(hash, body);
    rig.svc.remember_imported(hash);
    // As a kill leaves the directory: what the vote log and the journal hold, and
    // whether the next start calls the log an older one.
    let killed = || {
        let copy = tempfile::tempdir().expect("a dir");
        for entry in std::fs::read_dir(dir.path()).expect("read").map(|entry| entry.expect("an entry").path()) {
            let to = copy.path().join(entry.file_name().expect("a name"));
            if entry.is_file() {
                std::fs::copy(&entry, to).expect("copy");
                continue;
            }
            std::fs::create_dir(&to).expect("created");
            for file in std::fs::read_dir(&entry).expect("read").map(|file| file.expect("an entry").path()) {
                std::fs::copy(&file, to.join(file.file_name().expect("a name"))).expect("copy");
            }
        }
        let evidence = ConsensusStore::open(copy.path()).expect("open").start_evidence().expect("readable");
        let named = |what: &str| evidence.views.iter().find(|(file, _)| *file == what).map(|(_, view)| *view);
        (named("the vote log").is_some_and(|view| view > 33), named("the block journal"), evidence.stale)
    };

    // Asked for before the view is entered: nothing is journalled.
    rig.svc.make_durable(hash).await;
    assert_eq!(killed(), (false, None, None), "before the entry");
    // The commit: its view entry is on the disk first.
    commit_in(&mut rig, 33, hash);
    assert_eq!(killed(), (true, None, None), "between the two writes");
    rig.svc.make_durable(hash).await;
    assert_eq!(killed(), (true, Some(33), None), "after both");
}
