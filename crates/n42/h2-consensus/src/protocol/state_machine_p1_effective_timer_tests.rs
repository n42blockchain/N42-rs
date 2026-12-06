// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM45: on Profile 1's slot grid a leader with healthy commits finishes its
//! whole tenure without a view timeout once the timers are the effective
//! ones, and does not with chain 94's raw values.
//!
//! Four in-memory Profile 1 engines on a paused tokio clock, leader tenure 8,
//! rotate-on-timeout from view 0. Each view: the fleet enters it when the
//! previous one commits; its leader proposes at the next slot of the grid
//! (`I` = 8000 ms); the votes and certificates take `d` (the commit latency)
//! and are then delivered at once. At the proposal and again just before the
//! commit the test checks that no engine's timer has expired. The timer is
//! armed at view entry, so its deadline is `entry + base_eff`, and the view
//! commits at `entry + I` (`I - d` waiting for the slot, `d` to commit).

use super::*;
use crate::{profile1_effective_timeouts_ms, ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use std::time::Duration;

/// Chain 94's genesis timers.
const INTERVAL_MS: u64 = 8_000;
const BASE_MS: u64 = 6_000;
const MAX_MS: u64 = 30_000;
const TENURE: u64 = 8;
const N: usize = 4;

fn key(seed: u8) -> n42_h2_primitives::BlsSecretKey {
    n42_h2_primitives::BlsSecretKey::key_gen(&[seed; 32]).expect("a valid deterministic key")
}

struct Fleet {
    engines: Vec<ConsensusEngine>,
    rxs: Vec<mpsc::Receiver<EngineOutput>>,
    queue: VecDeque<(usize, ConsensusEvent)>,
    parents: HashMap<B256, (B256, u64)>,
    committed: HashSet<u64>,
    /// The slot the next proposal goes out on.
    next_slot: tokio::time::Instant,
}

impl Fleet {
    fn new(base_ms: u64, max_ms: u64) -> Self {
        let sks: Vec<_> = (0..N).map(|i| key(0xC0 + i as u8)).collect();
        let infos: Vec<_> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
            .collect();
        let vs = ValidatorSet::new(&infos, 1);
        let mut engines = Vec::new();
        let mut rxs = Vec::new();
        for (i, sk) in sks.iter().enumerate() {
            let (tx, rx) = mpsc::channel(4096);
            let mut e = ConsensusEngine::new(i as u32, sk.clone(), vs.clone(), base_ms, max_ms, tx);
            e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 94, genesis_hash: B256::repeat_byte(0x94) });
            e.set_vote_rules(VoteRules::PROFILE1);
            e.set_leader_tenure(TENURE);
            e.set_rotate_on_timeout(Some(0), 0);
            engines.push(e);
            rxs.push(rx);
        }
        Self {
            engines,
            rxs,
            queue: VecDeque::new(),
            parents: HashMap::new(),
            committed: HashSet::new(),
            next_slot: tokio::time::Instant::now() + Duration::from_millis(INTERVAL_MS),
        }
    }

    fn collect(&mut self) {
        for from in 0..N {
            while let Ok(output) = self.rxs[from].try_recv() {
                match output {
                    EngineOutput::BroadcastMessage(message) => {
                        if let ConsensusMessage::Proposal(p) = &message {
                            self.parents.entry(p.block_hash).or_insert((p.justify_qc.block_hash, p.view));
                        }
                        for to in (0..N).filter(|to| *to != from) {
                            self.queue.push_back((to, ConsensusEvent::Message(message.clone())));
                        }
                    }
                    EngineOutput::SendToValidator(to, message) => self.queue.push_back((to as usize, ConsensusEvent::Message(message))),
                    EngineOutput::ExecuteBlock(hash) => {
                        match self.parents.get(&hash).copied() {
                            Some((parent, view)) => self.engines[from].remember_test_block(hash, parent, view),
                            None => self.engines[from].remember_parent(hash, B256::ZERO),
                        }
                        self.queue.push_back((from, ConsensusEvent::BlockImported(hash)));
                    }
                    EngineOutput::DurabilityWanted(hash) => self.queue.push_back((from, ConsensusEvent::BlockDurable(hash))),
                    EngineOutput::BlockCommitted { view, .. } => {
                        self.committed.insert(view);
                    }
                    _ => {}
                }
            }
        }
    }

    fn settle(&mut self) {
        for _ in 0..100_000 {
            self.collect();
            let Some((to, event)) = self.queue.pop_front() else { return };
            let _ = self.engines[to].process_event(event);
        }
        panic!("no quiescence");
    }

    fn any_timed_out(&self) -> bool {
        self.engines.iter().any(|e| e.pacemaker().is_timed_out())
    }

    /// One view at commit latency `d`; returns (the view, its leader, whether
    /// any timer expired before the view committed).
    async fn run_view(&mut self, d: Duration) -> (u64, usize, bool) {
        self.settle();
        let view = self.engines[0].current_view();
        assert!(self.engines.iter().all(|e| e.current_view() == view), "the fleet is in one view");
        tokio::time::advance(self.next_slot.saturating_duration_since(tokio::time::Instant::now())).await;
        self.next_slot += Duration::from_millis(INTERVAL_MS);
        let mut expired = self.any_timed_out();
        let leader = (0..N).find(|i| self.engines[*i].is_current_leader()).expect("a leader");
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&view.to_be_bytes());
        hash[31] = 0xE5;
        self.engines[leader].process_event(ConsensusEvent::BlockReady(B256::new(hash), None)).expect("the proposal");
        tokio::time::advance(d).await;
        expired |= self.any_timed_out();
        self.settle();
        assert!(self.committed.contains(&view), "view {view} committed");
        (view, leader, expired)
    }
}

/// Runs two tenures at latency `d`; returns the views of one whole tenure
/// window, each with its leader and whether a timer expired in it.
fn run_tenures(base_ms: u64, max_ms: u64, d: Duration) -> Vec<(u64, usize, bool)> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("a runtime");
    rt.block_on(async {
        let mut fleet = Fleet::new(base_ms, max_ms);
        let mut views = Vec::new();
        for _ in 0..2 * TENURE + 1 {
            views.push(fleet.run_view(d).await);
        }
        let first = views.iter().position(|(v, _, _)| v % TENURE == 0).expect("a window start");
        views[first..first + TENURE as usize].to_vec()
    })
}

/// AM45 at chain 94's (8000, 6000, 30000): every view of a leader's tenure
/// commits with no timer expiring, for commit latencies up to just under
/// 4 s; the timer armed at view entry is `base_eff`, and the cap is `max_eff`.
#[test]
fn chain94_tenure_commits_without_a_timeout_on_effective_timers() {
    let (base_eff, max_eff) = profile1_effective_timeouts_ms(BASE_MS, MAX_MS, INTERVAL_MS);
    assert_eq!((base_eff, max_eff), (12_000, 60_000));
    for d_ms in [0, 1_000, 2_500, 3_999] {
        let window = run_tenures(base_eff, max_eff, Duration::from_millis(d_ms));
        assert_eq!(window.len(), TENURE as usize);
        let leader = window[0].1;
        assert!(window.iter().all(|(_, l, _)| *l == leader), "d = {d_ms}: one leader for the window: {window:?}");
        assert!(window.iter().all(|(_, _, expired)| !expired), "d = {d_ms}: no timeout in the tenure: {window:?}");
    }
    let pm = Pacemaker::with_committee_size(base_eff, max_eff, N);
    assert_eq!(pm.timeout_duration(0), Duration::from_millis(12_000));
    assert_eq!(pm.timeout_duration(2), Duration::from_millis(24_000));
    assert_eq!(pm.timeout_duration(10), Duration::from_millis(60_000));
}

/// The control: the raw genesis timers expire in every view of the slot
/// grid (6 s timer, 8 s wait from entry to commit), which is AM45's finding.
#[test]
fn chain94_raw_timers_expire_on_the_slot_grid() {
    let window = run_tenures(BASE_MS, MAX_MS, Duration::from_millis(1_000));
    assert!(window.iter().all(|(_, _, expired)| *expired), "the raw 6 s timer expires before the commit: {window:?}");
}
