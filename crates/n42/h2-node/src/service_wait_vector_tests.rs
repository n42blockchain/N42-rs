// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The shared vectors on a member that waits
//! (`testdata/v14-start-commands/start-commands-3.json`), and those on certificates
//! with the member's own key (`own-bit-2.json`), on the service with the real store.

use super::checks_tests::{by_gossip, genesis_qc, member, settle, tc, timeout};
use super::own_queue_tests::flood;
use super::view_report_tests::commit_in;
use super::vote_floor_tests::{ended, signed_since, started_with, steps_for, votes_once};
use super::*;
use crate::own_queue::{Limits, OwnQueue};

/// The cases of `name` in the shared vectors on start commands.
fn vector_cases(name: &str) -> Vec<serde_json::Value> {
    const FILE: &[u8] = include_bytes!("../testdata/v14-start-commands/start-commands-3.json");
    let file: serde_json::Value = serde_json::from_slice(FILE).expect("json");
    let vector = file["vectors"].as_array().expect("vectors").iter().find(|vector| vector["name"] == name).expect("the vector");
    vector["cases"].as_array().expect("cases").clone()
}

/// Commits come with their blocks: one in the view that the case names, and one
/// above it. Which of them ends the wait is what `expected` says, `None` for none.
async fn ends_above(rig: &mut Rig, expected: Option<u64>, what: &str) {
    let (mut parent, mut number) = (ID.genesis_hash, 1);
    let views = expected.map_or([90, 100], |view| [view, view + 1]);
    for view in views {
        let (hash, header, body) = block(number, parent);
        rig.svc.remember_block(hash, &header);
        rig.svc.remember_body(hash, body);
        rig.svc.remember_imported(hash);
        commit_in(rig, view, hash);
        steps_for(rig, Duration::from_millis(if expected.is_some_and(|above| view > above) { 10_000 } else { 700 }), ended).await;
        let ends = expected.is_some_and(|above| view > above);
        assert_eq!(ended(rig), ends, "{what}: the commit of view {view}");
        if !ends {
            rig.svc.engine.on_timeout().expect("the timer");
            assert_eq!(signed_since(rig), [""; 0], "{what}: it waits");
        }
        (parent, number) = (hash, number + 1);
    }
}

/// `a_floor_from_reports_only_where_the_start_allows_it`.
#[tokio::test]
async fn the_shared_vectors_on_a_floor_from_reports_hold() {
    use crate::persistence::{read_vote_floor, VoteFloorRecord};
    let cases = vector_cases("a_floor_from_reports_only_where_the_start_allows_it");
    assert_eq!(cases.len(), 16);
    for case in cases {
        let what = case.to_string();
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
        let keys = rig.keys.clone();
        let log = dir.path().join("vote-log.bin");
        let record = case["record"].as_str().expect("a record");
        match record {
            "waits, a collected floor of 24 is on disk" => assert_eq!(rig.svc.engine.take_collected_floor(24).expect("a floor"), 24),
            "waits, a collected floor of 24 is on disk, then a message was lost unchecked" => {
                assert_eq!(rig.svc.engine.take_collected_floor(24).expect("a floor"), 24);
                assert!(rig.svc.engine.drop_collected_floor());
            }
            "waits, a floor of 30 from the operator is on disk" => rig.svc.engine.abstain_under_given_floor(30).expect("recorded"),
            _ => {}
        }
        drop(rig);
        let gone = |change: &dyn Fn()| {
            votes_once(dir.path());
            change();
        };
        match record {
            "lost" => gone(&|| std::fs::remove_file(&log).expect("lost")),
            "there, with 0 bytes" => gone(&|| std::fs::write(&log, b"").expect("emptied")),
            "there, with 32 zero bytes" => gone(&|| std::fs::write(&log, [0; 32]).expect("zeroed")),
            other => assert!(other.starts_with("waits, "), "the record {other}"),
        }
        let floor_on_disk = || match read_vote_floor(&dir.path().join("vote-floor.bin")).expect("readable") {
            VoteFloorRecord::Collected { floor, .. } | VoteFloorRecord::Given { floor, .. } | VoteFloorRecord::Lost(floor) => floor,
            VoteFloorRecord::Absent | VoteFloorRecord::NoFloor => 0,
            other => panic!("{what}: {other:?}"),
        };
        let (mut rig, plan) = match started_with(dir.path(), &keys, case["operator_floor"].as_u64()).await {
            Ok(started) => started,
            Err(err) => {
                assert!(case["start_is_refused"] == true || case["that_start_may_be_refused"] == true, "{what}: {err}");
                assert_eq!(floor_on_disk(), case["floor_on_disk_before_a_commit"].as_u64().expect("a floor"), "{what}");
                continue;
            }
        };
        assert_ne!(case["start_is_refused"], true, "{what}");
        let allowed = case["floor_from_reports_allowed"] == true;
        let without_a_floor = !matches!(plan.floor, crate::persistence::FloorStart::AbstainUnder(_));
        let role = crate::p1_args::view_report_role(true, false, without_a_floor, allowed);
        rig.svc = rig.svc.with_view_reports(role.serve, role.collect, allowed);
        let peer = *rig.svc.transport.local_peer_id();
        let asked = rig.svc.view_reports.due_round(std::time::Instant::now(), &[peer; 3]);
        assert_eq!(!asked.is_empty(), case["collects_a_floor"] == true, "{what}");
        let nonce = asked.first().map_or(B256::repeat_byte(0x33), |(_, nonce)| *nonce);
        for i in 1..4 {
            let mut member = super::node_in(&keys, &set_of(&keys), i, None).await;
            let tc = wire_bridge::tc_to_engine(&tc(&rig, 22), 4).expect("a TC");
            member.svc.engine.restore_entry_certificates(vec![n42_h2_primitives::consensus::EntryCertificate::Tc(tc)]);
            let body = member.svc.engine.view_report(nonce).expect("a report");
            let _ = rig.svc.view_reports.on_reply(&mut rig.svc.engine, peer, nonce, Ok(body));
        }
        assert_eq!(floor_on_disk(), case["floor_on_disk_before_a_commit"].as_u64().expect("a floor"), "{what}");
        ends_above(&mut rig, case["a_commit_above_this_view_ends_the_wait"].as_u64(), &what).await;
    }
}

/// `messages_that_give_way_in_the_wait`. A paused peer's messages do not get here,
/// and their ids are not noted, which the tests over real gossip show.
#[tokio::test]
async fn the_shared_vectors_on_messages_that_give_way_hold() {
    const BOUND: usize = 4;
    let cases = vector_cases("messages_that_give_way_in_the_wait");
    assert_eq!(cases.len(), 9);
    for case in cases {
        let what = case.to_string();
        let dir = tempfile::tempdir().expect("a dir");
        let (mut rig, _) = super::view_report_tests::on_a_store(dir.path()).await;
        match case["floor"].as_str().expect("a floor") {
            "22, from the operator" => rig.svc.engine.abstain_under_given_floor(22).expect("recorded"),
            "22, from view reports" => assert_eq!(rig.svc.engine.take_collected_floor(22).expect("a floor"), 22),
            other => panic!("the floor {other}"),
        }
        let given = case["floor"] == "22, from the operator";
        let most = if case["no_copy_can_come_any_more"] == true { 0 } else { 2 * BOUND };
        rig.svc.checks.own = OwnQueue::new(Limits { places: BOUND, again: BOUND / 2, most, ..Default::default() });
        let peers = [("a", member(&mut rig)), ("b", member(&mut rig))];
        let own = timeout(&rig, 0, 0, 80, genesis_qc());
        let mut next = 40;
        for brought in case["brings"].as_array().expect("messages") {
            let peer = peers.iter().find(|(name, _)| brought["peer"] == *name).expect("a or b").1;
            let sender = match brought["messages"].as_str().expect("messages") {
                "the true one of the own key in view 80" => {
                    if !rig.svc.checks.own.holds_paused(&peer) {
                        by_gossip(&mut rig, peer, own.clone());
                    }
                    continue;
                }
                "one of another member, dropped before anybody looked at it" => {
                    flood(&mut rig, peer, 1);
                    continue;
                }
                "one that names the own key, dropped before anybody looked at it" if !given => {
                    flood(&mut rig, peer, 0);
                    continue;
                }
                "one that names the own key, dropped before anybody looked at it" => {
                    by_gossip(&mut rig, peer, own.clone());
                    continue;
                }
                "false ones that name another member, more than its bound" => 1,
                "false ones that name the own key, more than its bound" => 0,
                other => panic!("the messages {other}"),
            };
            for view in next..next + 3 * BOUND as u64 {
                if !rig.svc.checks.own.holds_paused(&peer) {
                    let message = timeout(&rig, sender, 2, view, genesis_qc());
                    by_gossip(&mut rig, peer, message);
                }
            }
            next += 3 * BOUND as u64;
        }
        settle(&mut rig).await;
        ends_above(&mut rig, case["a_commit_above_this_view_ends_the_wait"].as_u64(), &what).await;
    }
}

/// Leaves the record of `vector` in `dir`, as a member writes it: a commit and then a
/// Timeout in the last view signed, and the last commit. Returns the blocks by the
/// view of their commit, those of the certificates below the last commit too.
async fn has_a_record(dir: &std::path::Path, keys: &[BlsSecretKey], vector: &serde_json::Value) -> Vec<(u64, B256)> {
    let record = &vector["record"];
    let (signed, commit) = (record["signed"].as_u64().expect("a view"), record["commit"].as_u64().expect("a view"));
    let steps = vector["steps"].as_array().expect("steps").iter();
    let certified = steps.filter(|step| step["do"] == "certificate").filter_map(|step| step["view"].as_u64()).filter(|view| *view < commit);
    let views: std::collections::BTreeSet<u64> = certified.chain([signed - 1, commit]).collect();
    let (mut rig, _) = started_with(dir, keys, None).await.expect("starts");
    rig.svc.engine.set_vote_floor(0).expect("in force");
    let (mut chain, mut parent) = (Vec::new(), ID.genesis_hash);
    for view in views {
        let (hash, header, body) = block(chain.len() as u64 + 1, parent);
        rig.svc.remember_block(hash, &header);
        rig.svc.remember_body(hash, body);
        rig.svc.remember_imported(hash);
        if view == signed - 1 || view == commit {
            commit_in(&mut rig, view, hash);
        }
        if view == signed - 1 {
            rig.svc.engine.on_timeout().expect("a Timeout");
        }
        chain.push((view, hash));
        parent = hash;
    }
    steps_for(&mut rig, Duration::from_millis(700), |_| false).await;
    chain
}

/// The cases of `own-bit-2.json`: a certificate that lists this member's key, and a
/// member without a floor that hears its key; a member with a record hears its key in a
/// view below that record's. The checksum is that of
/// `tests/v14_start_commands`.
#[tokio::test]
async fn the_shared_vectors_on_certificates_with_the_own_key_hold() {
    use super::own_key_tests::{certificate_of, hears, Brings};
    let file: serde_json::Value = serde_json::from_slice(include_bytes!("../testdata/v14-start-commands/own-bit-2.json")).expect("json");
    let names = [
        "commit_certificate_with_the_own_key_above_the_floor",
        "commit_certificate_without_the_own_key",
        "commit_certificate_that_does_not_verify",
        "timeout_certificate_with_the_own_key_above_the_floor",
        "no_floor_own_message_then_a_commit_above_it",
        "no_floor_own_message_then_a_restart_then_a_commit_above_it",
        "certificate_below_the_view_and_the_commit_of_the_record",
        "certificate_below_the_view_and_the_commit_of_the_record_restarts",
        "own_vote_below_the_view_and_the_commit_of_the_record",
        "own_vote_below_the_view_and_the_commit_of_the_record_restarts",
    ];
    let vectors = file["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.iter().map(|vector| vector["name"].as_str().expect("a name")).collect::<Vec<_>>(), names);
    let (keys, _) = super::view_report_tests::shared_keys();
    let mut differences = Vec::new();
    for vector in vectors {
        let dir = tempfile::tempdir().expect("a dir");
        // The blocks by the view of their commit.
        let mut chain: Vec<(u64, B256)> = Vec::new();
        if vector["record"].is_object() {
            chain = has_a_record(dir.path(), &keys, vector).await;
        }
        let (mut rig, _) = started_with(dir.path(), &keys, vector["floor"].as_u64()).await.expect("starts");
        if vector["record"].is_object() {
            let engine = &rig.svc.engine;
            let record = serde_json::json!({"signed": engine.highest_signed_view(), "view": engine.current_view(), "commit": engine.last_committed_qc().view});
            assert_eq!((&record, engine.locked_qc().view, ended(&rig)), (&vector["record"], engine.last_committed_qc().view, true), "{}", vector["name"]);
        }
        for (number, step) in vector["steps"].as_array().expect("steps").iter().enumerate() {
            let view = step["view"].as_u64().unwrap_or(0);
            let what = format!("{}, step {number}: {step}", vector["name"]);
            let commits = step["do"] == "commit" || step["round"] == "commit";
            let sound = step["verifies"] != false;
            if commits && sound && chain.iter().all(|(at, _)| *at != view) {
                chain.push((view, B256::ZERO));
            }
            let mut parent = ID.genesis_hash;
            for (number, (_, hash)) in chain.iter_mut().enumerate() {
                let (this, header, body) = block(number as u64 + 1, parent);
                rig.svc.remember_block(this, &header);
                rig.svc.remember_body(this, body);
                rig.svc.remember_imported(this);
                (*hash, parent) = (this, this);
            }
            let committed = chain.iter().find(|(at, _)| *at == view).map_or(B256::repeat_byte(0x77), |(_, hash)| *hash);
            match step["do"].as_str().expect("a step") {
                "certificate" => {
                    let brings = match step["round"].as_str().expect("a round") {
                        "commit" => Brings::Commit,
                        "timeout" => Brings::Timeout,
                        "prepare" => Brings::Vote,
                        other => panic!("the round {other}"),
                    };
                    let signers = if step["own_bit"] == true { [0, 1, 2] } else { [1, 2, 3] };
                    certificate_of(&mut rig, brings, signers, view, sound, committed).await;
                }
                "own_vote" => {
                    let message = super::checks_tests::vote(&rig, 0, 0, view, B256::repeat_byte(0x72), None);
                    hears(&mut rig, message).await;
                }
                "commit" => commit_in(&mut rig, view, committed),
                "restart" => {
                    drop(rig);
                    rig = started_with(dir.path(), &keys, None).await.expect("starts").0;
                }
                "start_with_floor" => {
                    drop(rig);
                    rig = started_with(dir.path(), &keys, Some(view)).await.expect("starts").0;
                }
                other => panic!("the step {other}"),
            }
            let signs = step["then"] == "signs";
            assert!(signs || step["then"] == "waits", "{what}");
            steps_for(&mut rig, if signs { Duration::from_secs(10) } else { Duration::from_millis(700) }, ended).await;
            if ended(&rig) != signs {
                differences.push(what);
            }
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}
