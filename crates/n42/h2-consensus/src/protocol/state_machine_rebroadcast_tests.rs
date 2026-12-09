// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM42 item 2 with AM45's timers (n42-b2's ruling of 2026-12-06): while a
//! view has no TC, a member re-sends its Timeout every `base_eff` from its
//! first send; the back-off (AM33) governs only the next views' timers.
//! Replayed against `testdata/profile1/AM45/rebroadcast.json` on one engine
//! at the vector's explicit effective timers (12000 / 60000, chain 94 under
//! AM45; AM46 derives 6000 / 30000 there, but the cadence is the same rule
//! for any `base_eff`), n = 4 and n = 7, on a paused tokio clock with no
//! slot grid (entry-armed timers, as the vector assumes): for each
//! `c = 0..10` on entry the test waits out the view's timer and five
//! re-sends, then delivers the other members' Timeouts so a TC forms, and
//! checks the next view's timer.

use super::*;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::{hex, Address};
use n42_h2_primitives::consensus::{H2V4ChainIdentity, TimeoutMessage};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// SHA-256 of `rebroadcast.json` as `gen_rebroadcast.py` wrote it.
const REBROADCAST_SHA256: &str = "88720bb282bee1db5ae69d15ae8473655ab39770f9ef28e4eafd27a6f1f2667a";

fn vector() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/AM45/rebroadcast.json");
    let raw = std::fs::read(path).expect("rebroadcast.json");
    assert_eq!(hex::encode(Sha256::digest(&raw)), REBROADCAST_SHA256, "rebroadcast.json is not the generated file");
    serde_json::from_slice(&raw).expect("json")
}

fn ms(value: &Value) -> u64 {
    value.as_u64().unwrap_or_else(|| panic!("a number: {value}"))
}

fn list(value: &Value) -> Vec<u64> {
    value.as_array().expect("an array").iter().map(ms).collect()
}

use super::profile1_tests::Keys;

/// The vector's effective timers, explicit inputs (AM45's values at
/// chain 94; AM46's derivation is checked in `tests/profile1_am46.rs`).
const AM45_TIMERS: (u64, u64) = (12_000, 60_000);

/// `n` validators, the vector's effective timers; this engine is member 0.
fn engine(n: usize) -> (ConsensusEngine, Keys, mpsc::Receiver<EngineOutput>) {
    let sks: Keys = (0..n).map(|i| n42_h2_primitives::BlsSecretKey::key_gen(&[0x70 + i as u8; 32]).expect("key")).collect();
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    let vs = ValidatorSet::new(&infos, ((n - 1) / 3) as u32);
    let (base, max) = AM45_TIMERS;
    let (tx, rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::new(0, sks[0].clone(), vs, base, max, tx);
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 94, genesis_hash: B256::repeat_byte(0x94) });
    e.set_vote_rules(VoteRules::PROFILE1);
    (e, sks, rx)
}

fn timeout_from(e: &ConsensusEngine, sks: &Keys, view: u64, sender: u32) -> ConsensusEvent {
    let message = e.signing_profile.timeout_message(view);
    ConsensusEvent::Message(ConsensusMessage::Timeout(TimeoutMessage {
        view,
        high_qc: QuorumCertificate::genesis(),
        sender,
        signature: e.signing_profile.sign(&sks[sender as usize], &message),
    }))
}

/// This engine's own Timeout broadcasts for `view` in `rx` so far.
fn own_timeouts(rx: &mut mpsc::Receiver<EngineOutput>, view: u64) -> usize {
    let mut count = 0;
    while let Ok(output) = rx.try_recv() {
        if matches!(output, EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(t)) if t.view == view && t.sender == 0) {
            count += 1;
        }
    }
    count
}

/// Runs the clock to the engine's next deadline and fires its timer as the
/// service would; returns the time of the firing, from `since`.
async fn fire(e: &mut ConsensusEngine, since: tokio::time::Instant) -> u64 {
    tokio::time::advance(e.pacemaker().remaining()).await;
    assert!(e.pacemaker().is_timed_out());
    e.on_timeout().expect("the timer");
    tokio::time::Instant::now().duration_since(since).as_millis() as u64
}

fn paused<F: std::future::Future<Output = ()>>(f: F) {
    tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("a runtime").block_on(f);
}

/// The vector, view by view: send times `timeout(c) + k * base_eff` with no
/// TC, `c + 1` after the first, and the next view timed `timeout(c + 1)`.
#[test]
fn stalled_view_resends_follow_the_vector() {
    let v = vector();
    assert_eq!((ms(&v["chain"]["effectiveBaseMs"]), ms(&v["chain"]["effectiveMaxMs"])), (12_000, 60_000));
    for fleet in v["fleets"].as_array().expect("fleets") {
        let n = ms(&fleet["n"]) as usize;
        paused(async {
            let (mut e, sks, mut rx) = engine(n);
            assert_eq!(u64::from(e.pacemaker().backoff_group()), ms(&fleet["g"]), "n = {n}");
            let quorum = e.validator_set().quorum_size();
            for row in fleet["views"].as_array().expect("views") {
                let c = ms(&row["cOnEntry"]) as u32;
                let view = e.current_view();
                assert_eq!(e.consecutive_timeouts(), c, "n = {n}, view {view}: c on entry");
                assert_eq!(e.pacemaker().remaining().as_millis() as u64, ms(&row["viewTimerMs"]), "n = {n}, c = {c}: view timer");
                let entry = tokio::time::Instant::now();
                let _ = own_timeouts(&mut rx, view);
                let want = list(&row["timeoutSendTimesMs"]);
                let mut got = Vec::new();
                for _ in &want {
                    got.push(fire(&mut e, entry).await);
                    assert_eq!(own_timeouts(&mut rx, view), 1, "n = {n}, c = {c}: one Timeout per firing");
                    assert_eq!(e.current_view(), view, "no TC yet");
                }
                assert_eq!(got, want, "n = {n}, c = {c}: send times (ms after entry)");
                assert_eq!(e.consecutive_timeouts(), ms(&row["cAfterFirstTimeout"]) as u32, "n = {n}, c = {c}: re-sends do not count");
                // The TC: the other members' Timeouts up to a quorum.
                for sender in 1..quorum as u32 {
                    e.process_event(timeout_from(&e, &sks, view, sender)).expect("a timeout");
                }
                assert_eq!(e.current_view(), view + 1, "n = {n}, c = {c}: the TC moved the view");
                assert_eq!(
                    e.pacemaker().remaining().as_millis() as u64,
                    ms(&row["nextViewTimerAfterTcMs"]),
                    "n = {n}, c = {c}: the next view backs off"
                );
                // The TC stopped the re-sends: every later firing (the next
                // row's) sends Timeout(view + 1), one each, never Timeout(view).
                assert_eq!(own_timeouts(&mut rx, view), 0, "n = {n}, c = {c}: nothing more for the view");
            }
        });
    }
}

/// A QC for a later view (here a proposal for `v + 1` justified by QC(v))
/// moves the member out of the timed-out view: no Timeout(v) is sent again.
#[test]
fn a_qc_stops_the_resends() {
    paused(async {
        let (mut e, sks, mut rx) = engine(4);
        let start = tokio::time::Instant::now();
        assert_eq!(fire(&mut e, start).await, 12_000);
        assert_eq!(fire(&mut e, start).await, 24_000);
        assert_eq!(own_timeouts(&mut rx, 1), 2);
        let block = B256::repeat_byte(0xD1);
        e.remember_test_block(block, B256::ZERO, 1);
        let vs = e.validator_set().clone();
        let qc = super::profile1_tests::prepare_qc(&e, &sks, &vs, 1, block);
        let _ = super::profile1_tests::propose(&mut e, &sks, 2, B256::repeat_byte(0xD2), qc);
        assert!(e.current_view() > 1, "the QC moved the view");
        for _ in 0..5 {
            fire(&mut e, start).await;
        }
        assert_eq!(own_timeouts(&mut rx, 1), 0, "no Timeout(1) after the QC");
    });
}

/// A restart into the stalled view: the first timer is `base_eff` (AM33 (a)),
/// and from the first send after the restart the Timeout goes out every
/// `base_eff`, whatever the restored count.
#[test]
fn after_a_restart_the_cadence_is_base_from_the_first_send() {
    let v = vector();
    let offsets = list(&v["restart"]["timeoutSendOffsetsFromFirstSendMs"]);
    for restored_c in [1, 3, 6] {
        paused(async {
            let (live, sks, _) = engine(4);
            let (tx, mut rx) = mpsc::channel(4096);
            let (base, max) = AM45_TIMERS;
            let mut e = ConsensusEngine::with_recovered_state(
                0,
                sks[0].clone(),
                EpochManager::new(live.validator_set().clone()),
                base,
                max,
                tx,
                5,
                QuorumCertificate::genesis(),
                QuorumCertificate::genesis(),
                restored_c,
                5,
            );
            e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 94, genesis_hash: B256::repeat_byte(0x94) });
            e.set_vote_rules(VoteRules::PROFILE1);
            let start = tokio::time::Instant::now();
            let first = fire(&mut e, start).await;
            assert_eq!(first, ms(&v["restart"]["firstTimerAfterRestartMs"]), "c = {restored_c}: the first timer after a restart is base_eff");
            let mut got = vec![0];
            for _ in 1..offsets.len() {
                got.push(fire(&mut e, start).await - first);
            }
            assert_eq!(got, offsets, "c = {restored_c}: the cadence from the first send");
            assert_eq!(own_timeouts(&mut rx, 5), offsets.len());
        });
    }
}

/// A restart into a view this node already timed out (both vote watermarks
/// at it): the announce on start sends its Timeout at once, the count becomes
/// the restored one + 1, and the re-sends follow every `base_eff` from that
/// send (gov5 `TimedOutInView`).
#[test]
fn a_restart_into_a_timed_out_view_sends_at_once() {
    let v = vector();
    let offsets = list(&v["restart"]["timeoutSendOffsetsFromFirstSendMs"]);
    for restored_c in [0, 2, 5] {
        paused(async {
            let (live, sks, _) = engine(4);
            let (tx, mut rx) = mpsc::channel(4096);
            let (base, max) = AM45_TIMERS;
            let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
                0,
                sks[0].clone(),
                EpochManager::new(live.validator_set().clone()),
                base,
                max,
                tx,
                5,
                QuorumCertificate::genesis(),
                QuorumCertificate::genesis(),
                restored_c,
                5,
                5,
                Arc::new(crate::NoopVoteLog),
            );
            e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 94, genesis_hash: B256::repeat_byte(0x94) });
            e.set_vote_rules(VoteRules::PROFILE1);
            let start = tokio::time::Instant::now();
            assert!(e.announce_view().expect("the announce"), "a Timeout on start");
            assert_eq!(own_timeouts(&mut rx, 5), 1, "c = {restored_c}: sent at restart + 0");
            assert_eq!(e.consecutive_timeouts(), restored_c + 1, "c = {restored_c}: the entry count + 1");
            let mut got = vec![0];
            for _ in 1..offsets.len() {
                got.push(fire(&mut e, start).await);
            }
            assert_eq!(got, offsets, "c = {restored_c}: every base_eff from the send at restart");
            assert_eq!(own_timeouts(&mut rx, 5), offsets.len() - 1);
            assert_eq!(e.consecutive_timeouts(), restored_c + 1, "re-sends do not count");
        });
    }
}
