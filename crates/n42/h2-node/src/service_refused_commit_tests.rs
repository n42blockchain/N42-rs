// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A restart between an own block's INVALID and its commit by the others
//! (profile 1): the INVALID was only in memory, the committed block is
//! executed again, and a second INVALID halts voting.

use super::halt_tests::commit_qc_for;
use super::*;
use alloy_consensus::Header as EthHeader;
use alloy_primitives::Bytes;
use alloy_rpc_types_engine::PayloadStatusEnum;
use n42_h2_consensus::{HeaderExtra, VoteRules};
use n42_h2_primitives::consensus::{ConsensusMessage as Msg, Decide};

fn answering(new_payload_status: PayloadStatusEnum) -> MockBehaviour {
    // A restarted layer does not know the block: its commit is SYNCING.
    MockBehaviour { new_payload_status, forkchoice_status: PayloadStatusEnum::Syncing, ..Default::default() }
}

fn invalid(text: &str) -> MockBehaviour {
    answering(PayloadStatusEnum::Invalid { validation_error: text.into() })
}

/// Block 1 of `view`'s leader, with `txs` under a header naming `named`.
fn block_of_view(view: u64, named: &[Bytes], txs: &[Bytes]) -> (B256, Bytes) {
    block_on(1, ID.genesis_hash, view, named, txs)
}

fn block_on(number: u64, parent_hash: B256, view: u64, named: &[Bytes], txs: &[Bytes]) -> (B256, Bytes) {
    let header = n42_h2_consensus::N42Header::from(EthHeader {
        parent_hash,
        number,
        gas_limit: 30_000_000,
        timestamp: 1_700_000_000 + number,
        base_fee_per_gas: Some(7),
        ommers_hash: B256::ZERO,
        withdrawals_root: Some(n42_h2_consensus::GOV5_NIL_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        transactions_root: alloy_consensus::proofs::ordered_trie_root_encoded(named),
        extra_data: HeaderExtra::for_view(view).encode(),
        ..Default::default()
    });
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, txs, &[], None);
    (header.hash_slow(), Bytes::from(rlp))
}

/// A freshly started member, the same one each time, and a view it led before the
/// restart.
async fn restarted(behaviour: MockBehaviour) -> (Rig, u64) {
    let keys: Vec<_> = (0..4u8).map(|i| BlsSecretKey::key_gen(&[0x60 + i; 32]).expect("a key")).collect();
    let mut rig = node_in(&keys, &set_of(&keys), 0, None).await;
    rig.svc = rig.svc.with_header_profile(HeaderProfile::Gov5H2);
    rig.svc.engine.set_vote_rules(VoteRules::PROFILE1);
    rig.svc.remember_imported(ID.genesis_hash);
    rig.el.set_behaviour(behaviour);
    let me = rig.svc.engine.my_index();
    let view = (1..9).find(|v| rig.svc.engine.leader_of_view(*v) == me).expect("a view it leads");
    (rig, view)
}

async fn decided(rig: &mut Rig, view: u64, block: B256) {
    let commit_qc = commit_qc_for(rig, &[1, 2, 3], view, block);
    let decide = Decide { view, block_hash: block, commit_qc, validator_changes_hash: B256::ZERO };
    rig.svc.engine.process_event(ConsensusEvent::Message(Msg::Decide(decide))).expect("the Decide");
    settle(rig).await;
}

async fn settle(rig: &mut Rig) {
    for _ in 0..6 {
        within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    rig.svc.check_local_faults().expect("a halt is not fatal");
}

fn body_arrives(rig: &mut Rig, rlp: &Bytes) {
    let data = n42_h2_net::compress_block_rlp(rlp).expect("snappy");
    rig.svc.handle_transport_event(TransportEvent::Block { from: None, data }).expect("ok");
}

fn executions(rig: &Rig, block: B256) -> usize {
    rig.el.calls().iter().filter(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == block)).count()
}

async fn signs_a_timeout(rig: &mut Rig) -> bool {
    rig.svc.outbox.clear();
    rig.svc.engine.on_timeout().expect("ok");
    within(rig.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
    rig.svc.outbox.iter().any(|m| matches!(m, Msg::Timeout(_)))
}

/// The restart falls between the INVALID and the commit, and the Decide comes
/// before or after the body.
#[tokio::test]
async fn a_restart_between_the_refusal_and_the_commit_still_halts() {
    for body_first in [true, false] {
        let (mut rig, view) = restarted(invalid("state root mismatch")).await;
        let (block, rlp) = block_of_view(view, &[], &[]);
        if body_first {
            body_arrives(&mut rig, &rlp);
            settle(&mut rig).await;
            assert_eq!(rig.svc.voting_halted(), None, "an INVALID alone does not halt");
        }
        decided(&mut rig, view, block).await;
        if !body_first {
            assert_eq!(rig.svc.voting_halted(), None, "nor does a commit alone");
        }
        body_arrives(&mut rig, &rlp);
        settle(&mut rig).await;
        assert!(executions(&rig, block) >= 1, "executed again after the restart");
        assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "body first {body_first}");
        assert!(!signs_a_timeout(&mut rig).await, "nothing is signed after the halt");
    }
}

/// The two orders of a wrong INVALID, and a restart after each: a VALID
/// execution lets the restarted node run as any member, another INVALID halts
/// it (again).
#[tokio::test]
async fn a_restart_executes_the_block_again_and_only_a_second_invalid_halts_it() {
    for commit_first in [true, false] {
        let (mut rig, view) = restarted(invalid("state root mismatch")).await;
        let (block, rlp) = block_of_view(view, &[], &[]);
        body_arrives(&mut rig, &rlp);
        settle(&mut rig).await;
        assert!(rig.svc.engine.own_block_refused(&block));
        rig.el.set_behaviour(answering(PayloadStatusEnum::Valid));
        if commit_first {
            decided(&mut rig, view, block).await;
        }
        body_arrives(&mut rig, &rlp);
        within(rig.svc.handle_output(EngineOutput::ExecuteBlock(block), &mut Vec::new())).await.expect("asked");
        settle(&mut rig).await;
        if !commit_first {
            decided(&mut rig, view, block).await;
        }
        assert!(rig.svc.imported.contains(&block), "VALID the second time");
        assert_eq!(rig.svc.voting_halted(), commit_first.then_some("commit_invalid"));

        for (behaviour, halt) in [(MockBehaviour::default(), None), (invalid("state root mismatch"), Some("commit_invalid"))] {
            let (mut rig, view) = restarted(behaviour).await;
            decided(&mut rig, view, block).await;
            body_arrives(&mut rig, &rlp);
            settle(&mut rig).await;
            assert_eq!(rig.svc.voting_halted(), halt, "commit first {commit_first}, after the restart");
            assert_eq!(signs_a_timeout(&mut rig).await, halt.is_none());
        }
    }
}

/// The committed own block is in the journal and the layer lost it: the
/// replay at start refuses it, and the node halts before it serves or votes.
#[tokio::test]
async fn a_restart_after_the_commit_halts_in_the_journal_replay() {
    let dir = std::env::temp_dir().join(format!("n42-refused-own-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (mut rig, view) = restarted(invalid("state root mismatch")).await;
    let (block, rlp) = block_of_view(view, &[], &[]);
    let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
    journal.append(1, block, ID.genesis_hash, &rlp).expect("append");
    rig.svc = rig.svc.with_vote_rules(VoteRules::PROFILE1).with_block_journal(journal);
    decided(&mut rig, view, block).await;
    assert_eq!(rig.svc.voting_halted(), None);
    assert_eq!(within(rig.svc.restore_block_journal()).await.expect("restore"), 0);
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"));
    assert!(!signs_a_timeout(&mut rig).await);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The replay refuses an own block the checkpoint does not show committed; a
/// source of the committed head read after it, a recorded lock, does. The marker
/// and a bundle's anchor are known to the replay itself.
#[tokio::test]
async fn a_commit_found_after_the_journal_replay_halts_before_a_signature() {
    use n42_h2_consensus::committed_head_marker::{self, Marker};
    for source in ["lock", "marker", "anchor"] {
        let dir = std::env::temp_dir().join(format!("n42-refused-own-journal-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (mut rig, view) = restarted(invalid("state root mismatch")).await;
        let (block, rlp) = block_of_view(view, &[], &[]);
        let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
        journal.append(1, block, ID.genesis_hash, &rlp).expect("append");
        let qc = commit_qc_for(&rig, &[1, 2, 3], view, block);
        rig.svc = rig.svc.with_vote_rules(VoteRules::PROFILE1).with_block_journal(journal);
        rig.svc = if source == "lock" {
            rig.svc.with_recorded_locks(vec![qc])
        } else if source == "anchor" {
            rig.svc.with_start_anchor(qc, Vec::new())
        } else {
            let file = committed_head_marker::marker_path(&dir);
            let qc = n42_h2_wire::h2_wire::encode_h2_qc(&wire_bridge::qc_to_wire(&qc).expect("wire")).expect("encodes");
            committed_head_marker::write(&file, &Marker { hash: block, height: Some(1), qc }).expect("the marker");
            rig.svc.with_committed_head_file(file)
        };
        assert_eq!(within(rig.svc.restore_block_journal()).await.expect("restore"), 0);
        assert!(rig.svc.engine.own_block_refused(&block));
        assert_eq!(rig.svc.voting_halted(), (source != "lock").then_some("commit_invalid"), "{source}");
        within(rig.svc.start_committed_head()).await;
        settle(&mut rig).await;
        assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "{source}");
        assert!(!signs_a_timeout(&mut rig).await);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What must not halt: no verdict, another member's block, a forged body
/// under the own block's hash, and a VALID the second time.
#[tokio::test]
async fn a_restart_does_not_halt_without_an_invalid_on_the_own_block() {
    let unknown = format!("{} parent 0x7e's result", n42_h2_consensus::NO_VERDICT_PARENT_UNKNOWN);
    let tx = [Bytes::from_static(&[0x02, 0xc0])];
    for (case, behaviour, others_view, txs) in [
        ("unknown parent", invalid(&unknown), false, &[][..]),
        ("syncing", answering(PayloadStatusEnum::Syncing), false, &[]),
        ("valid", MockBehaviour::default(), false, &[]),
        ("another member's block", invalid("state root mismatch"), true, &[]),
        ("a forged body", invalid("block hash mismatch"), false, &tx[..]),
    ] {
        let (mut rig, view) = restarted(behaviour).await;
        let view = if others_view { view + 1 } else { view };
        let (block, rlp) = block_of_view(view, &[], txs);
        decided(&mut rig, view, block).await;
        body_arrives(&mut rig, &rlp);
        settle(&mut rig).await;
        assert!(executions(&rig, block) >= 1, "{case}: executed");
        assert_eq!(rig.svc.voting_halted(), None, "{case}");
        assert!(signs_a_timeout(&mut rig).await, "{case}: still a voter");
    }
}

/// A member that halts on a refused commit, with its files in `dir`.
async fn halts_in(dir: &std::path::Path, persist: Option<execution_halt::Persist>) -> (Rig, B256) {
    let (mut rig, view) = restarted(invalid("state root mismatch")).await;
    rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir));
    if let Some(persist) = persist {
        rig.svc = rig.svc.with_execution_halt_persist_for_tests(persist).with_halt_persist_retry_for_tests(Duration::from_millis(1));
    }
    assert!(!rig.svc.execution_halted());
    let (block, rlp) = block_of_view(view, &[], &[]);
    decided(&mut rig, view, block).await;
    body_arrives(&mut rig, &rlp);
    settle(&mut rig).await;
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"));
    assert!(rig.svc.execution_halted() && rig.svc.safety_halt().is_none() && !rig.svc.driver.is_halted());
    (rig, block)
}

/// The halt is on the disk with its block and certificate, and a member that
/// starts with any of its files signs nothing, also with the halt turned off.
#[tokio::test]
async fn the_halt_on_a_refused_commit_outlives_a_restart() {
    use crate::execution_halt::{refused, HALT_FILE, RECORD_FILE};
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, block) = halts_in(dir.path(), None).await;
    let found = refused(dir.path(), &rig.svc.halt_holder()).expect("on the disk");
    assert_eq!((found.block, found.number, found.own_block), (block, Some(1), true));
    assert_eq!(found.commit_qc.map(|qc| qc.block_hash), Some(block));
    assert!(!signs_a_timeout(&mut rig).await);
    assert!(!dir.path().join("safety-halt.json").exists() && !dir.path().join("fork-evidence.json").exists());
    drop(rig);

    for left in [&[HALT_FILE, RECORD_FILE][..], &[HALT_FILE], &[RECORD_FILE]] {
        for on in [true, false] {
            let copy = tempfile::tempdir().expect("a dir");
            for file in left {
                std::fs::copy(dir.path().join(file), copy.path().join(file)).expect("copied");
            }
            let (mut rig, _) = restarted(MockBehaviour::default()).await;
            rig.svc.halt_on_commit_invalid = on;
            rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(copy.path()));
            assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "{left:?}, on {on}");
            assert!(!signs_a_timeout(&mut rig).await, "{left:?}, on {on}");
            assert!(!rig.svc.driver.is_halted(), "it follows on");
        }
    }
}

/// A member restarted into the halt in `dir`, its execution layer answering
/// `behaviour`.
async fn into_the_halt(dir: &std::path::Path, behaviour: MockBehaviour) -> (Rig, u64) {
    let (mut rig, view) = restarted(behaviour).await;
    rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir));
    (rig, view)
}

fn on_record(rig: &Rig, dir: &std::path::Path) -> crate::execution_halt::RefusedCommit {
    crate::execution_halt::refused(dir, &rig.svc.halt_holder()).expect("on the disk")
}

/// The halted member notes that its layer has executed the block since. An
/// execution before the halt was found and a VALID without one are none. The note
/// ends nothing in the running member, and a restart keeps it.
#[tokio::test]
async fn an_execution_since_the_halt_is_noted_on_the_disk() {
    let dir = tempfile::tempdir().expect("a dir");
    let (rig, block) = halts_in(dir.path(), None).await;
    let first = on_record(&rig, dir.path());
    assert_eq!(first.executed_at_ms, None);
    drop(rig);
    let (rig, view) = restarted(MockBehaviour { valid_without_execution: true, ..Default::default() }).await;
    rig.el.note_executed(block);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut rig = Rig { svc: rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path())), ..rig };
    let (_, rlp) = block_of_view(view, &[], &[]);
    body_arrives(&mut rig, &rlp);
    settle(&mut rig).await;
    within(rig.svc.look_at_execution_halt()).await;
    assert_eq!(on_record(&rig, dir.path()), first, "an execution from before");
    rig.el.note_executed(block);
    within(rig.svc.look_at_execution_halt()).await;
    assert_eq!(on_record(&rig, dir.path()), first, "not asked again at once");
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    // People have moved the halt file away meanwhile.
    std::fs::remove_file(crate::execution_halt::halt_path(dir.path())).expect("moved");
    within(rig.svc.look_at_execution_halt()).await;
    let noted = on_record(&rig, dir.path());
    assert!(noted.executed_at_ms.is_some());
    assert!(!crate::execution_halt::halt_path(dir.path()).exists(), "a note does not bring it back");
    assert_eq!(crate::execution_halt::RefusedCommit { executed_at_ms: None, ..noted.clone() }, first);
    assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"));
    assert!(!signs_a_timeout(&mut rig).await);
    drop(rig);
    let (mut rig, _) = into_the_halt(dir.path(), MockBehaviour::default()).await;
    within(rig.svc.look_at_execution_halt()).await;
    assert_eq!(on_record(&rig, dir.path()), noted, "it counts over a restart");
}

/// The layer refuses the block again after it was noted as executed: the note is
/// taken back.
#[tokio::test]
async fn a_refusal_after_the_note_takes_it_back() {
    let dir = tempfile::tempdir().expect("a dir");
    let (rig, block) = halts_in(dir.path(), None).await;
    let first = on_record(&rig, dir.path());
    let noted = crate::execution_halt::RefusedCommit { executed_at_ms: Some(5), ..first.clone() };
    crate::execution_halt::note(dir.path(), &noted).expect("written");
    drop(rig);
    let (mut rig, view) = into_the_halt(dir.path(), invalid("state root mismatch")).await;
    settle(&mut rig).await;
    assert_eq!(on_record(&rig, dir.path()), noted, "a start alone changes nothing");
    let (_, rlp) = block_of_view(view, &[], &[]);
    decided(&mut rig, view, block).await;
    body_arrives(&mut rig, &rlp);
    settle(&mut rig).await;
    assert_eq!(on_record(&rig, dir.path()), first);
}

/// Another committed block is refused while the member is halted. It takes the
/// first one's place once that has been executed; before, it may be refused only
/// for the first one's sake.
#[tokio::test]
async fn another_refused_block_takes_the_place_of_an_executed_one() {
    for executed in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (rig, block) = halts_in(dir.path(), None).await;
        let first = on_record(&rig, dir.path());
        let held = crate::execution_halt::RefusedCommit { executed_at_ms: executed.then_some(5), ..first };
        crate::execution_halt::note(dir.path(), &held).expect("written");
        std::fs::remove_file(crate::execution_halt::halt_path(dir.path())).expect("moved");
        drop(rig);
        let (mut rig, view) = into_the_halt(dir.path(), invalid("state root mismatch")).await;
        let (other, rlp) = block_on(2, block, view, &[], &[]);
        rig.svc.remember_imported(block);
        decided(&mut rig, view, other).await;
        body_arrives(&mut rig, &rlp);
        settle(&mut rig).await;
        let now = on_record(&rig, dir.path());
        assert_eq!((now.block, now.executed_at_ms), (if executed { other } else { block }, None));
        assert_eq!(crate::execution_halt::halt_path(dir.path()).exists(), executed, "a new halt writes both files");
        assert!(!signs_a_timeout(&mut rig).await);
    }
}

/// The certificate that names the block may come after the halt, or be followed by
/// others: the record gets it all the same, and not one of another block.
#[tokio::test]
async fn the_record_gets_the_blocks_certificate_later() {
    for followed in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let (rig, view) = restarted(MockBehaviour::default()).await;
        let mut rig = Rig { svc: rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path())), ..rig };
        let (block, _) = block_of_view(view, &[], &[]);
        rig.svc.halt_commit_invalid(block, Some(1), "refused".to_owned(), false);
        assert_eq!(on_record(&rig, dir.path()).commit_qc, None);
        let (other, _) = block_on(2, block, view + 1, &[], &[]);
        if followed {
            decided(&mut rig, view, block).await;
        }
        decided(&mut rig, view + 1, other).await;
        assert_eq!(rig.svc.commit_certificate_of(block).map(|qc| (qc.view, qc.block_hash)), followed.then_some((view, block)));
        assert_eq!(rig.svc.commit_certificate_of(other).map(|qc| qc.view), Some(view + 1));
        within(rig.svc.look_at_execution_halt()).await;
        assert_eq!(on_record(&rig, dir.path()).commit_qc.map(|qc| qc.block_hash), followed.then_some(block));
    }
}

/// The halt is over and the chain goes on: the member votes for the next block only
/// after its execution layer has executed that block and compared it with its
/// header, which names the result of the block before.
#[tokio::test]
async fn after_the_halt_the_next_block_is_voted_for_only_once_it_is_executed() {
    use super::checks_tests::{arrives, member, proposal, qc};
    use crate::execution_halt::{halt_path, note, RefusedCommit, Settled};
    let unknown = format!("{} parent 0x7e's result", n42_h2_consensus::NO_VERDICT_PARENT_UNKNOWN);
    for (case, behaviour, votes) in [
        ("executed", MockBehaviour::default(), true),
        ("another result", invalid("state root mismatch"), false),
        ("the parent's result is not known", invalid(&unknown), false),
    ] {
        let dir = tempfile::tempdir().expect("a dir");
        let (rig, block) = halts_in(dir.path(), None).await;
        let noted = RefusedCommit { executed_at_ms: Some(5), ..on_record(&rig, dir.path()) };
        note(dir.path(), &noted).expect("written");
        std::fs::remove_file(halt_path(dir.path())).expect("moved");
        drop(rig);
        let (mut rig, view) = restarted(MockBehaviour::default()).await;
        let (_, rlp) = block_of_view(view, &[], &[]);
        decided(&mut rig, view, block).await;
        body_arrives(&mut rig, &rlp);
        settle(&mut rig).await;
        let store = crate::persistence::ConsensusStore::open(dir.path()).expect("open");
        let settled = store.settle_execution_halt(&rig.svc.halt_holder(), &rig.el).await.expect("decided");
        assert!(matches!(settled, Settled::Agrees(_)), "{settled:?}");
        rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path()));
        assert_eq!(rig.svc.voting_halted(), None);

        let next = rig.svc.engine.current_view();
        let leader = rig.svc.engine.leader_of_view(next);
        assert_ne!(leader, rig.svc.engine.my_index());
        let (child, child_rlp) = block_on(2, block, next, &[], &[]);
        rig.svc.engine.remember_header_view(child, next);
        let mut envelope = proposal(&rig, next, qc(&rig, view, block), None);
        let n42_h2_wire::h2_wire::H2Message::Proposal(message) = &mut envelope.message else { unreachable!("a Proposal") };
        (message.block_hash, message.proposer) = (child, leader);
        let signed = n42_h2_wire::h2_v4::proposal_signing_message(ID, next, child, B256::ZERO);
        message.signature = rig.keys[leader as usize].sign_h2_v4(&signed);
        let peer = member(&mut rig);
        arrives(&mut rig, peer, envelope).await;
        settle(&mut rig).await;
        assert!(rig.svc.engine.last_voted_view() < next, "{case}: nothing is executed yet");
        rig.el.set_behaviour(behaviour);
        body_arrives(&mut rig, &child_rlp);
        settle(&mut rig).await;
        assert!(executions(&rig, child) >= 1, "{case}: asked for");
        assert_eq!(rig.svc.engine.last_voted_view() == next, votes, "{case}");
        assert!(rig.svc.engine.last_commit_voted_view() < next, "{case}: no commit vote");
    }
}

/// Files that cannot be read halt the member all the same, and the log says so.
#[tokio::test]
async fn an_unread_halt_on_a_refused_commit_is_named_in_the_log() {
    for unread in [false, true] {
        let dir = tempfile::tempdir().expect("a dir");
        let file = crate::execution_halt::halt_path(dir.path());
        if unread {
            // The read of a directory fails.
            std::fs::create_dir(&file).expect("in its place");
        } else {
            std::fs::write(&file, b"{").expect("cut");
        }
        let (mut rig, _) = restarted(MockBehaviour::default()).await;
        let log = super::entry_lock_tests::Recording::start();
        rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path()));
        assert_eq!(rig.svc.voting_halted(), Some("commit_invalid"), "unread {unread}");
        assert!(log.take().contains("the files of the halt cannot be read"), "unread {unread}");
    }
}

/// The disk refuses the halt: the member is halted all the same, tries again,
/// and says at a stop that it is not written.
#[tokio::test]
async fn a_halt_on_a_refused_commit_that_cannot_be_written_is_tried_again() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, _) = halts_in(dir.path(), Some(|_, _| Err(std::io::Error::other("the disk")))).await;
    assert!(!crate::execution_halt::stands(dir.path()));
    assert!(rig.svc.execution_halt_retry_at().is_some());
    assert!(rig.svc.write_lock_at_stop().is_err());
    assert!(!signs_a_timeout(&mut rig).await);
    rig.svc = rig.svc.with_execution_halt_persist_for_tests(crate::execution_halt::persist);
    tokio::time::sleep(Duration::from_millis(5)).await;
    rig.svc.retry_halt_persist();
    assert!(crate::execution_halt::stands(dir.path()) && rig.svc.execution_halt_retry_at().is_none());
    rig.svc.write_lock_at_stop().expect("written");
}

/// Voting that stopped for another reason keeps that reason, and the refused
/// commit is recorded beside it.
#[tokio::test]
async fn a_refused_commit_is_recorded_beside_another_halt() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut rig, view) = restarted(invalid("state root mismatch")).await;
    rig.svc = rig.svc.with_safety_halt_file(crate::safety_halt::evidence_path(dir.path()));
    rig.svc.engine.halt_voting("own_key");
    let (block, rlp) = block_of_view(view, &[], &[]);
    decided(&mut rig, view, block).await;
    body_arrives(&mut rig, &rlp);
    settle(&mut rig).await;
    assert_eq!(rig.svc.voting_halted(), Some("own_key"));
    assert!(crate::execution_halt::stands(dir.path()));
}
