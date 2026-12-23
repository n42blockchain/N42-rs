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
    let mut transport =
        H2V4Transport::new(TransportConfig::new(ID).with_listen_addr("/ip4/127.0.0.1/tcp/0".parse().expect("addr")))
            .expect("transport");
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
        signed,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        0,
        signed,
        signed,
        Arc::new(n42_h2_consensus::NoopVoteLog),
    );
    engine.enable_h2_v4_signing(ID);
    let el = MockExecutionLayer::new();
    let driver = ExecutionDriver::new(el.clone(), ID.genesis_hash);
    let svc = H2Service::new(transport, engine, driver, rx, keys.len());
    Rig { svc, el, addr, seen: Vec::new(), keys: keys.to_vec() }
}

/// `asker` dials `server`; returns once both see each other.
async fn connect(asker: &mut Rig, server: &mut Rig) {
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

fn shared_keys() -> (Vec<BlsSecretKey>, ValidatorSet) {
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
    server.svc = server.svc.with_view_reports(true, false);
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
    server.svc = server.svc.with_view_reports(true, false);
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
    server.svc = server.svc.with_view_reports(true, false);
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

/// The safety halt silences view reports: after a proven conflict, after a
/// conflict that follows a `commit_invalid` halt (whose reason the engine
/// keeps), and after a restart into the halt. A `commit_invalid` halt alone
/// does not. `view_cert/1` answers in all of them.
#[tokio::test]
async fn the_safety_halt_silences_view_reports_and_an_invalid_commit_does_not() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Case {
        Invalid,
        Conflict,
        InvalidThenConflict,
        Restart,
    }
    let dir = tempfile::tempdir().expect("datadir");
    let path = crate::safety_halt::evidence_path(dir.path());
    for case in [Case::Invalid, Case::Conflict, Case::InvalidThenConflict, Case::Restart] {
        let mut server = if case == Case::Restart {
            // The evidence of the case before is in the datadir.
            node(4, 0, None).await
        } else {
            let _ = std::fs::remove_file(&path);
            super::halt_tests::committed_rig().await.0
        };
        server.svc = server.svc.with_safety_halt_file(path.clone()).with_view_reports(true, false).with_view_certs(true);
        if matches!(case, Case::Invalid | Case::InvalidThenConflict) {
            server.svc.halt_commit_invalid();
        }
        if matches!(case, Case::Conflict | Case::InvalidThenConflict) {
            super::halt_tests::conflicted(&mut server).await;
        }
        let reason = if matches!(case, Case::Conflict | Case::Restart) { "commit_conflict" } else { "commit_invalid" };
        assert_eq!(server.svc.voting_halted(), Some(reason), "{case:?}");
        assert!(!server.svc.engine.view_report_silenced(), "{case:?}: only the halt can silence it");

        let set = server.svc.engine.epoch_manager().current_validator_set().clone();
        let mut asker = node_in(&server.keys, &set, 1, None).await;
        connect(&mut asker, &mut server).await;
        let nonce = B256::repeat_byte(0x61);
        let reply = ask(&mut asker, &mut server, nonce).await;
        if case == Case::Invalid {
            asker.svc.engine.check_view_report(&reply.expect("answered"), nonce).expect("counts");
        } else {
            assert!(reply.is_err(), "{case:?}: no reply ({reply:?})");
        }
        assert!(ask_cert(&mut asker, &mut server).await, "{case:?}: view_cert answers");
    }
}
