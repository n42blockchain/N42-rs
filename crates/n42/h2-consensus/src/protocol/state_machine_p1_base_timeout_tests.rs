// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Profile 1 view timeouts come from the GENESIS base timeout only.
//!
//! [`Pacemaker`] has an adaptive mode: `observe_commit_latency` feeds a ring
//! buffer and, from five samples on, the base becomes
//! `max(base, 2 * p95)`. The coordinator ruled that Profile 1 uses the
//! genesis base and nothing else (gov5 and n42-26 had the adaptive base on
//! and removed it). This client complies only because no engine or node
//! code feeds the pacemaker a latency. These tests fail the day someone
//! does:
//!
//! - [`p1_timeout_stays_at_the_genesis_base_after_slow_commits`] runs four
//!   Profile 1 engines on a paused tokio clock through 30 committed views,
//!   each committing about 9 s after it started under a 12 s base (so
//!   `2 * p95` would be 18 s), and checks the timer armed for the next view
//!   is the base to the millisecond, `c = 2` gives exactly `2 * base`
//!   (n = 4: `g = 2`), and the pacemaker holds no latency sample at all
//!   (which also catches a wiring measured on the wall clock).
//! - [`nothing_outside_tests_feeds_commit_latency`] scans the N42 crates and
//!   `bin/` for a call of `observe_commit_latency` outside test code, which
//!   covers the node path (`H2Service` reaches the pacemaker through
//!   `ConsensusEngine::pacemaker_mut`).

use super::*;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The genesis base timeout the engines run.
const BASE_MS: u64 = 12_000;
/// Far above `2 * p95` of the run, so a cap cannot hide an adaptive base.
const MAX_MS: u64 = 120_000;
/// How long after its start each view's block is ready: well over `base / 2`.
const BUILD_MS: u64 = 9_000;
/// Committed views to run: a full adaptive window (20) and then some.
const COMMITTED_VIEWS: u64 = 30;
const N: usize = 4;

fn key(seed: u8) -> n42_h2_primitives::BlsSecretKey {
    n42_h2_primitives::BlsSecretKey::key_gen(&[seed; 32]).expect("a valid deterministic key")
}

/// Four in-memory Profile 1 engines with instant delivery; the clock is
/// tokio's (paused), which is the pacemaker's.
struct Fleet {
    engines: Vec<ConsensusEngine>,
    rxs: Vec<mpsc::Receiver<EngineOutput>>,
    queue: VecDeque<(usize, ConsensusEvent)>,
    /// A proposed block's parent and the view its header carries (the
    /// view it was first proposed in).
    parents: HashMap<B256, (B256, u64)>,
    proposed: HashSet<u64>,
    /// When each view was first entered by any node.
    view_start: BTreeMap<u64, tokio::time::Instant>,
    /// When each view committed (first report).
    committed_at: BTreeMap<u64, tokio::time::Instant>,
}

impl Fleet {
    fn new() -> Self {
        let sks: Vec<_> = (0..N).map(|i| key(0xA0 + i as u8)).collect();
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
            let mut e = ConsensusEngine::new(i as u32, sk.clone(), vs.clone(), BASE_MS, MAX_MS, tx);
            e.enable_h2_v4_signing(H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) });
            e.set_vote_rules(VoteRules::PROFILE1);
            engines.push(e);
            rxs.push(rx);
        }
        Self {
            engines,
            rxs,
            queue: VecDeque::new(),
            parents: HashMap::new(),
            proposed: HashSet::new(),
            view_start: BTreeMap::new(),
            committed_at: BTreeMap::new(),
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
                        self.committed_at.entry(view).or_insert_with(tokio::time::Instant::now);
                    }
                    _ => {}
                }
            }
        }
    }

    /// Delivers until quiet, noting when each view is entered.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            self.collect();
            for e in &self.engines {
                self.view_start.entry(e.current_view()).or_insert_with(tokio::time::Instant::now);
            }
            let Some((to, event)) = self.queue.pop_front() else { return };
            let _ = self.engines[to].process_event(event);
        }
        panic!("no quiescence");
    }

    /// The current view's leader proposes `BUILD_MS` after the view began.
    async fn run_view(&mut self) {
        self.settle();
        let view = self.engines[0].current_view();
        assert!(self.engines.iter().all(|e| e.current_view() == view), "the fleet is in one view");
        tokio::time::advance(Duration::from_millis(BUILD_MS)).await;
        assert!(self.engines.iter().all(|e| !e.pacemaker().is_timed_out()), "view {view} timed out");
        let leader = (0..N).find(|i| self.engines[*i].is_current_leader()).expect("a leader");
        assert!(self.proposed.insert(view), "view {view} proposed once");
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&view.to_be_bytes());
        hash[31] = 0xB1;
        let parent = self.engines[leader].proposal_parent();
        self.engines[leader].remember_parent(B256::new(hash), parent);
        self.engines[leader].process_event(ConsensusEvent::BlockReady(B256::new(hash), None)).expect("the proposal");
        self.settle();
    }
}

/// See the module docs. Engine level, paused tokio clock.
#[test]
fn p1_timeout_stays_at_the_genesis_base_after_slow_commits() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().expect("a runtime");
    rt.block_on(async {
        let mut fleet = Fleet::new();
        let base = Duration::from_millis(BASE_MS);
        while (fleet.committed_at.len() as u64) < COMMITTED_VIEWS {
            let before = fleet.committed_at.len();
            fleet.run_view().await;
            assert!(fleet.committed_at.len() > before, "view {} made no commit", fleet.engines[0].current_view());
        }

        // Every commit took well over base / 2 after its view began, so an
        // adaptive pacemaker fed these would sit at 2 * p95 > base.
        let latencies: Vec<Duration> =
            fleet.committed_at.iter().map(|(view, at)| at.duration_since(fleet.view_start[view])).collect();
        assert!(latencies.iter().all(|l| *l >= Duration::from_millis(BUILD_MS)), "slow commits: {latencies:?}");
        let mut control = Pacemaker::with_committee_size(BASE_MS, MAX_MS, N);
        for latency in &latencies {
            control.observe_commit_latency(*latency);
        }
        assert!(control.timeout_duration(0) >= Duration::from_millis(2 * BUILD_MS), "the run would move an adaptive base");

        // The view the fleet stands in was just entered: nothing has advanced
        // the paused clock since, so the armed deadline is exactly c = 0's.
        for (i, e) in fleet.engines.iter().enumerate() {
            let pm = e.pacemaker();
            assert_eq!(e.consecutive_timeouts(), 0, "node {i}: no timeout in the run");
            assert_eq!(pm.latency_samples(), 0, "node {i}: Profile 1 never feeds the adaptive window");
            assert_eq!(pm.remaining(), base, "node {i}: the armed timer is the genesis base");
            assert_eq!(pm.timeout_duration(0), base, "node {i}: c = 0");
            assert_eq!(pm.backoff_group(), 2, "node {i}: n = 4, g = 2");
            assert_eq!(pm.timeout_duration(1), base, "node {i}: c = 1");
            assert_eq!(pm.timeout_duration(2), 2 * base, "node {i}: c = 2 is exactly 2 * base");
        }
    });
}

/// Every `.rs` file under `dir`, skipping build output.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if path.is_dir() {
            if name != "target" && !name.to_string_lossy().starts_with('.') {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// A test file: an integration-test or bench directory, or a `*_tests.rs` /
/// `test_*.rs` module. Inline `#[cfg(test)] mod ... {` blocks are cut off in
/// [`nothing_outside_tests_feeds_commit_latency`].
fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    path.components().any(|c| c.as_os_str() == "tests" || c.as_os_str() == "benches")
        || name.ends_with("_tests.rs")
        || name.starts_with("test_")
}

/// The node path half of the rule: no non-test code anywhere in the N42
/// crates or binaries calls `Pacemaker::observe_commit_latency`. If Profile 1
/// ever needs it, this test is where the coordinator's ruling has to be
/// revisited first.
#[test]
fn nothing_outside_tests_feeds_commit_latency() {
    let crates_n42 = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("crates/n42").to_path_buf();
    let root = crates_n42.parent().and_then(Path::parent).expect("the repository root").to_path_buf();
    let mut files = Vec::new();
    rust_files(&crates_n42, &mut files);
    rust_files(&root.join("bin"), &mut files);
    assert!(files.iter().any(|f| f.ends_with("h2-node/src/service.rs")), "the scan reaches the node");
    let needle = concat!("observe_commit", "_latency(");
    let mut callers = Vec::new();
    for file in files.iter().filter(|f| !is_test_file(f)) {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        let lines: Vec<&str> = text.lines().collect();
        for (line_no, line) in lines.iter().enumerate() {
            // An inline test module ends the production part of the file.
            let next = lines.get(line_no + 1).map_or("", |l| l.trim());
            if line.trim() == "#[cfg(test)]" && next.starts_with("mod ") && next.ends_with('{') {
                break;
            }
            if line.contains(needle) && !line.contains(concat!("fn observe_commit", "_latency(")) {
                callers.push(format!("{}:{}", file.display(), line_no + 1));
            }
        }
    }
    assert!(callers.is_empty(), "Profile 1 timeouts use the genesis base only; non-test callers of the adaptive window: {callers:?}");
}
