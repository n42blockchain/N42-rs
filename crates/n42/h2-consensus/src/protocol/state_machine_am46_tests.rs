// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM46 item 2 as amended by `AM46a` on the engine: what each arm counts
//! from. Chain 94's timers (6000 / 30000, `base_eff = base`), n = 4 (g = 2),
//! the grid of the AM46 vectors (G = 1700000000, I = 8000 ms) and an
//! injected wall clock. `m(c) = min(T, ceil(T * I / (2 * base_eff)))`, so
//! `m` = 4000 at `T` = 6000 and 8000 at `T` = 12000.
//!
//! - a view entered by a QC or a TC: `max(entry + timeout(c), anchor + m(c))`;
//! - the restart arm: `max(now + base_eff, anchor + m(0))`, whatever the
//!   restored count;
//! - a Timeout sent (and its re-sends), the return from catch-up:
//!   `now + base_eff`.

use super::profile1_tests::{prepare_qc, propose, timeout, Keys};
use super::*;
use crate::{SlotGrid, ValidatorInfo, VoteRules, WallClock};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use std::sync::atomic::{AtomicU64, Ordering};

const G: u64 = 1_700_000_000;
const GRID: SlotGrid = SlotGrid { genesis_time: G, interval_ms: 8_000 };
const BASE_MS: u64 = 6_000;
const MAX_MS: u64 = 30_000;

fn keys() -> Keys {
    (0..4).map(|i| n42_h2_primitives::BlsSecretKey::key_gen(&[0xA6 + i as u8; 32]).expect("key")).collect()
}

fn set_of(sks: &Keys) -> ValidatorSet {
    let infos: Vec<_> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
        .collect();
    ValidatorSet::new(&infos, 1)
}

/// Puts the grid and a clock reading `clock` on `e`.
fn on_grid(e: &mut ConsensusEngine, clock: &Arc<AtomicU64>) {
    e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 94, genesis_hash: B256::repeat_byte(0x94) });
    e.set_vote_rules(VoteRules::PROFILE1);
    let read = clock.clone();
    e.pacemaker_mut().set_wall_clock(WallClock::new(move || read.load(Ordering::SeqCst)));
    e.pacemaker_mut().set_slot_grid(Some(GRID));
}

/// Member `me` of four on chain 94's timers, at view 1.
fn engine(me: u32) -> (ConsensusEngine, Keys, ValidatorSet, mpsc::Receiver<EngineOutput>, Arc<AtomicU64>) {
    let sks = keys();
    let vs = set_of(&sks);
    let (tx, rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::new(me, sks[me as usize].clone(), vs.clone(), BASE_MS, MAX_MS, tx);
    let clock = Arc::new(AtomicU64::new(G * 1000));
    on_grid(&mut e, &clock);
    (e, sks, vs, rx, clock)
}

fn armed(e: &ConsensusEngine) -> u64 {
    e.pacemaker().armed_deadline_ms().expect("an armed timer")
}

/// A follower of view 2 (tenure 1).
fn follower_of_2() -> u32 {
    let (probe, ..) = engine(0);
    let leader = probe.leader_index_for_view(2);
    (0..4).find(|i| *i != leader).expect("a follower")
}

/// Entered by a QC: `max(entry + timeout(0), anchor + m(0))`, the anchor
/// read from the header time of the block the QC certifies. AM46 row 4 (a
/// parent stamped in the local future, the `entry + I` cap) tells a held
/// header from an unknown one: unknown, the anchor would be the next slot
/// after entry (800000) and the deadline 805000.
#[test]
fn a_view_entered_by_a_qc_arms_the_anchor_margin() {
    let me = follower_of_2();
    let (mut e, sks, vs, _rx, clock) = engine(me);
    let parent = B256::repeat_byte(0xB1);
    e.remember_test_block(parent, B256::ZERO, 1);
    e.remember_block_time(parent, G + 800);
    let qc = prepare_qc(&e, &sks, &vs, 1, parent);
    clock.store(1_700_000_799_000, Ordering::SeqCst);
    let _ = propose(&mut e, &sks, 2, B256::repeat_byte(0xB2), qc);
    assert_eq!(e.current_view(), 2, "the QC moved the view");
    assert_eq!(e.consecutive_timeouts(), 0);
    // AM46 armed 813000 (anchor + 6 s); AM46a: max(805000, 807000 + 4 s).
    assert_eq!(armed(&e), 1_700_000_807_000 + 4_000, "row 4: anchor = entry + I, deadline anchor + m(0)");
}

/// The anchor reads the header time of the block the highQC certifies, not
/// the older lock's block nor the proposed one: three blocks with three
/// different times, and only the highQC's gives row 1's `AM46a` deadline.
#[test]
fn the_anchor_reads_the_high_qc_block_time() {
    let (probe, ..) = engine(0);
    let me = (0..4).find(|i| *i != probe.leader_index_for_view(2) && *i != probe.leader_index_for_view(3)).expect("a follower");
    let (mut e, sks, vs, _rx, clock) = engine(me);
    let (a, b, c) = (B256::repeat_byte(0xE1), B256::repeat_byte(0xE2), B256::repeat_byte(0xE3));
    e.remember_test_block(a, B256::ZERO, 1);
    e.remember_test_block(b, a, 2);
    // A (the lock before entry) in slot 103, B (the highQC's) in slot 100,
    // C (proposed in view 3) in slot 105: each would give another anchor.
    e.remember_block_time(a, G + 824);
    e.remember_block_time(b, G + 800);
    e.remember_block_time(c, G + 840);
    let qc_a = prepare_qc(&e, &sks, &vs, 1, a);
    let _ = propose(&mut e, &sks, 2, b, qc_a);
    assert_eq!(e.current_view(), 2);
    assert_eq!(e.locked_qc().block_hash, a);
    let qc_b = prepare_qc(&e, &sks, &vs, 2, b);
    clock.store(1_700_000_801_500, Ordering::SeqCst);
    let _ = propose(&mut e, &sks, 3, c, qc_b);
    assert_eq!(e.current_view(), 3, "the QC moved the view");
    assert_eq!(e.locked_qc().block_hash, b, "the highQC certifies B");
    // B: anchor 808000 (row 1). A would give 832000 (capped 809500), C 848000 (capped 809500).
    // AM46 armed 814000 (anchor + 6 s); AM46a: max(807500, 808000 + 4 s).
    assert_eq!(armed(&e), 1_700_000_808_000 + 4_000);
}

/// Entered by a TC with `c = 2` (two timed-out views, g = 2): AM46 row 3's
/// entry and anchor, `AM46a`'s `max(entry + timeout(2), anchor + m(2))`. Each
/// Timeout this node sends re-arms `now + base_eff`, not on the slot.
#[test]
fn a_view_entered_by_a_tc_arms_the_backed_off_margin_and_a_timeout_rearms_now_plus_base() {
    let (mut e, sks, _vs, mut rx, clock) = engine(0);
    for view in [1, 2] {
        let now = 1_700_000_801_500 + view * 10_000;
        clock.store(now, Ordering::SeqCst);
        e.on_timeout().expect("the timer");
        assert_eq!(armed(&e), now + BASE_MS, "view {view}: the arm after the Timeout is now + base_eff");
        clock.store(now + 3_000, Ordering::SeqCst);
        e.on_timeout().expect("the re-send");
        assert_eq!(armed(&e), now + 3_000 + BASE_MS, "view {view}: a re-send re-arms now + base_eff");
        if view == 2 {
            clock.store(1_700_000_830_500, Ordering::SeqCst);
        }
        for sender in 1..3 {
            e.process_event(timeout(&e, &sks, view, sender, QuorumCertificate::genesis())).expect("a timeout");
        }
        assert_eq!(e.current_view(), view + 1, "the TC moved the view");
    }
    let _ = std::iter::from_fn(|| rx.try_recv().ok()).count();
    assert_eq!(e.consecutive_timeouts(), 2);
    // P is the genesis's (no header held): sP = 0, s = ceil((entry + δ - G) / I).
    // AM46 armed 844000 (anchor + 12 s); AM46a: max(830500 + 12 s, 832000 + 8 s).
    assert_eq!(armed(&e), 1_700_000_830_500 + 12_000, "row 3: entry + timeout(2) wins");
}

/// The restart arm: `max(now + base_eff, anchor + m(0))` with entry = the
/// restart time, whatever the restored count (AM46 `restart` rows'
/// inputs), the count kept for the later arms. The return from catch-up
/// arms `now + base_eff`.
#[test]
fn a_restart_arms_the_anchor_margin_and_the_return_from_catch_up_now_plus_base() {
    let sks = keys();
    let vs = set_of(&sks);
    let parent = B256::repeat_byte(0xC1);
    for restored_c in [0, 2, 4, 8] {
        let (tx, _rx) = mpsc::channel(4096);
        let lock = prepare_qc(&ConsensusEngine::new(0, sks[0].clone(), vs.clone(), BASE_MS, MAX_MS, mpsc::channel(1).0), &sks, &vs, 4, parent);
        let mut e = ConsensusEngine::with_recovered_state(
            0,
            sks[0].clone(),
            EpochManager::new(vs.clone()),
            BASE_MS,
            MAX_MS,
            tx,
            5,
            lock,
            QuorumCertificate::genesis(),
            restored_c,
            4,
        );
        let clock = Arc::new(AtomicU64::new(1_700_000_801_500));
        on_grid(&mut e, &clock);
        e.remember_block_time(parent, G + 800);
        e.arm_restart_timer();
        // AM46 armed 814000 (anchor + base_eff); AM46a: max(807500, 808000 + 4 s).
        assert_eq!(armed(&e), 1_700_000_812_000, "c = {restored_c}: anchor + m(0)");
        assert_eq!(e.consecutive_timeouts(), restored_c, "the count is kept");
    }
    // The return from catch-up (AM42 item 1 (a)): now + base_eff; the view
    // is announced with a Timeout, which keeps that arm.
    let (mut e, _, _, _rx, clock) = engine(0);
    clock.store(1_700_000_801_500, Ordering::SeqCst);
    e.announce_view().expect("the announce");
    assert_eq!(armed(&e), 1_700_000_807_500, "now + base_eff");
}

/// Entered by a QC into a view this node already sent its Timeout in (both
/// watermarks at it, an engine restored below its journalled timeout view):
/// `now + base_eff`, not anchored, whatever the count (vector row
/// `entry-into-timed-out-view`).
#[test]
fn entry_into_a_view_already_timed_out_arms_now_plus_base() {
    let sks = keys();
    let vs = set_of(&sks);
    let probe = ConsensusEngine::new(0, sks[0].clone(), vs.clone(), BASE_MS, MAX_MS, mpsc::channel(1).0);
    let me = (0..4).find(|i| *i != probe.leader_index_for_view(5)).expect("a follower");
    let (tx, _rx) = mpsc::channel(4096);
    let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
        me,
        sks[me as usize].clone(),
        EpochManager::new(vs.clone()),
        BASE_MS,
        MAX_MS,
        tx,
        3,
        QuorumCertificate::genesis(),
        QuorumCertificate::genesis(),
        4,
        5,
        5,
        Arc::new(crate::NoopVoteLog),
    );
    let clock = Arc::new(AtomicU64::new(1_700_000_801_500));
    on_grid(&mut e, &clock);
    let parent = B256::repeat_byte(0xD4);
    e.remember_test_block(parent, B256::ZERO, 4);
    e.remember_block_time(parent, G + 800);
    let qc = prepare_qc(&e, &sks, &vs, 4, parent);
    let _ = propose(&mut e, &sks, 5, B256::repeat_byte(0xD5), qc);
    assert_eq!(e.current_view(), 5, "the QC moved the view");
    assert_eq!(armed(&e), 1_700_000_801_500 + BASE_MS, "now + base_eff, not the anchor (808000)");
}

/// The leader's proposal slot (A17 / AM27a) keeps no guard: entering at
/// `S - 1 ms` it proposes at `S`, while the timer anchors at `S + I - 1 ms`
/// (row 11).
#[test]
fn the_guard_is_the_timers_only() {
    let entry = 1_700_000_807_999;
    assert_eq!(GRID.slot_start_ms(GRID.proposal_slot(G + 800, entry)), 1_700_000_808_000);
    assert_eq!(GRID.view_timer_anchor_ms(Some(G + 800), entry), 1_700_000_815_999);
}
