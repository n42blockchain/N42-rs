// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one line of each signature this node gives (`log_own_signature`).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::checks_tests::{envelope, genesis_qc, qc, tc, timeout, vote};
use super::entry_lock_tests::Recording;
use super::unnamed_tests::Stage;
use super::*;
use n42_h2_consensus::{ConsensusError, ConsensusResult};
use n42_h2_primitives::consensus::ConsensusMessage;
use n42_h2_wire::h2_wire::H2PrepareQc;

/// A vote log whose disk can go away, for the votes and for the lock.
#[derive(Debug)]
struct Disk {
    no_votes: AtomicBool,
    /// The writes of the lock that still succeed.
    locks_left: AtomicUsize,
}

impl Default for Disk {
    fn default() -> Self {
        Self { no_votes: AtomicBool::new(false), locks_left: AtomicUsize::new(usize::MAX) }
    }
}

fn unless(gone: bool) -> ConsensusResult<()> {
    if gone { Err(ConsensusError::VoteLogFsync("injected: disk gone".into())) } else { Ok(()) }
}

impl n42_h2_consensus::VoteLogWriter for Disk {
    fn record_vote(&self, _view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        unless(self.no_votes.load(Ordering::SeqCst))
    }
    fn record_commit_vote(&self, _view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        unless(self.no_votes.load(Ordering::SeqCst))
    }
    fn record_timeout(&self, _view: u64, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        unless(self.no_votes.load(Ordering::SeqCst))
    }
    fn record_lock(&self, _lock: &QuorumCertificate) -> ConsensusResult<()> {
        let left = self.locks_left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| left.checked_sub(1));
        unless(left.is_err())
    }
}

/// The lines, each from its common text to its end.
fn lines(log: &Recording) -> Vec<String> {
    let text = log.take();
    text.lines().filter_map(|line| line.find("own signature").map(|at| line[at..].to_owned())).collect()
}

/// The leader of the views 1 to 3 of four, sealing as gov5 does.
async fn leader(disk: &Arc<Disk>) -> Rig {
    let (keys, set) = keys(4);
    for (index, key) in keys.iter().enumerate() {
        let log = Arc::clone(disk) as Arc<dyn n42_h2_consensus::VoteLogWriter>;
        let mut rig = Box::pin(node_in_with_vote_log(&keys, &set, index, None, log)).await;
        rig.svc.engine.set_leader_tenure(8);
        if (1..=3).all(|view| rig.svc.engine.is_leader_for_view(view)) {
            rig.svc = rig.svc.with_gov5_h2_profile(key.clone()).with_payload_attributes(|_| {
                Some(PayloadAttributes {
                    timestamp: 1_700_000_100,
                    prev_randao: B256::ZERO,
                    suggested_fee_recipient: Address::ZERO,
                    withdrawals: Some(Vec::new()),
                    parent_beacon_block_root: Some(B256::ZERO),
                    target_gas_limit: None,
                    slot_number: None,
                    mobile_registry_root: None,
                })
            });
            return rig;
        }
    }
    panic!("a tenure of 8 has one leader for the views 1 to 3");
}

fn me(rig: &Rig) -> usize {
    rig.svc.engine.my_index() as usize
}

/// The Timeouts of the three other members for `view`.
fn others_time_out(rig: &mut Rig, view: u64) {
    let me = me(rig);
    for other in (0..4).filter(|other| *other != me) {
        let message = timeout(rig, other as u32, other, view, genesis_qc());
        rig.svc.accept_envelope(&message);
    }
}

async fn propose(rig: &mut Rig) {
    let _ = within(rig.svc.propose_if_leader(&mut Vec::new())).await;
}

/// A leader's Timeout, `NewView`, seal, proposal, vote and commit vote: one line
/// each, in the common form, and none when the Timeout is sent again.
#[tokio::test]
async fn each_signature_of_a_leader_gives_one_line() {
    let mut rig = Box::pin(leader(&Arc::default())).await;
    let log = Recording::start();
    rig.svc.engine.on_timeout().expect("timed out");
    rig.svc.engine.on_timeout().expect("timed out again");
    assert_eq!(lines(&log), ["own signature kind=timeout view=1 block=none"]);

    others_time_out(&mut rig, 1);
    assert_eq!(rig.svc.engine.current_view(), 2);
    assert_eq!(lines(&log), ["own signature kind=new_view view=2 block=none"]);

    propose(&mut rig).await;
    let hash = rig.svc.outbox.iter().find_map(|m| match m {
        ConsensusMessage::Proposal(p) => Some(p.block_hash),
        _ => None,
    });
    let hash = hash.expect("proposed");
    let line = |kind: &str| format!("own signature kind={kind} view=2 block={hash}");
    assert_eq!(lines(&log), [line("seal"), line("proposal"), line("vote")]);
    assert_eq!(hash.to_string().len(), 66, "the whole hash");

    let me = me(&rig);
    for other in (0..4).filter(|other| *other != me).take(2) {
        let message = vote(&rig, other as u32, other, 2, hash, None);
        rig.svc.accept_envelope(&message);
    }
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    assert_eq!(lines(&log), [line("commit_vote")]);
}

/// A follower's vote and commit vote.
#[tokio::test]
async fn each_vote_of_a_follower_gives_one_line() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let log = Recording::start();
    let base = (1, stage.base.0);
    stage.deliver(&block).await;
    assert!(lines(&log).is_empty(), "a block nobody proposed");
    stage.propose(2, block.0, base).await;
    stage.drain().await;
    let line = |kind: &str| format!("own signature kind={kind} view=2 block={}", block.0);
    assert_eq!(lines(&log), [line("vote")]);

    let named = qc(&stage.rig, 2, block.0);
    let prepare = H2Message::PrepareQc(H2PrepareQc { view: 2, block_hash: block.0, qc: named });
    stage.rig.svc.accept_envelope(&envelope(prepare));
    stage.drain().await;
    assert_eq!(lines(&log), [line("commit_vote")]);
}

/// What is not signed, or signed and kept back, has no line: no record on the
/// disk. Tried again on a good disk it has one.
#[tokio::test]
async fn a_signature_held_back_gives_no_line() {
    let disk = Arc::<Disk>::default();
    let mut rig = Box::pin(leader(&disk)).await;
    let log = Recording::start();
    disk.no_votes.store(true, Ordering::SeqCst);
    rig.svc.engine.on_timeout().expect_err("no record");
    assert_eq!(lines(&log), Vec::<String>::new(), "a Timeout");
    disk.no_votes.store(false, Ordering::SeqCst);
    rig.svc.engine.on_timeout().expect("recorded");
    assert_eq!(lines(&log), ["own signature kind=timeout view=1 block=none"]);

    others_time_out(&mut rig, 1);
    assert_eq!(lines(&log), ["own signature kind=new_view view=2 block=none"]);
    disk.no_votes.store(true, Ordering::SeqCst);
    propose(&mut rig).await;
    assert_eq!(lines(&log), Vec::<String>::new(), "a seal, a proposal and a vote");
}

/// A `NewView` is announced only with its lock on the disk: whichever write of
/// the lock fails, the line is there exactly when the `NewView` is.
#[tokio::test]
async fn a_new_view_kept_back_gives_no_line() {
    let mut kept_back = 0;
    for good in 0..6 {
        let disk = Arc::<Disk>::default();
        let mut rig = Box::pin(leader(&disk)).await;
        rig.svc.engine.on_timeout().expect("timed out");
        let log = Recording::start();
        disk.locks_left.store(good, Ordering::SeqCst);
        others_time_out(&mut rig, 1);
        let sent = std::iter::from_fn(|| rig.svc.next_output())
            .filter(|output| matches!(output, EngineOutput::BroadcastMessage(ConsensusMessage::NewView(_))))
            .count();
        assert_eq!(lines(&log).len(), sent, "{good} good writes");
        kept_back += usize::from(sent == 0 && rig.svc.engine.current_view() == 2);
    }
    assert!(kept_back > 0, "no case entered the view and kept the NewView");
}

/// A member that abstains signs nothing and says nothing.
#[tokio::test]
async fn an_abstaining_member_gives_no_line() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    stage.rig.svc.engine.abstain_without_floor();
    let block = stage.block_on(&stage.base.1, 2, 0);
    let log = Recording::start();
    let base = (1, stage.base.0);
    stage.deliver(&block).await;
    stage.propose(2, block.0, base).await;
    stage.rig.svc.engine.on_timeout().expect("looked again");
    let tc = wire_bridge::tc_to_engine(&tc(&stage.rig, 2), 4).expect("a TC");
    stage.rig.svc.engine.adopt_embedded_tc(&tc).expect("adopted");
    stage.drain().await;
    assert_eq!(lines(&log), Vec::<String>::new());
}
