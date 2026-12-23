// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AM37: a restart whose block journal holds a lock the set never committed.
//! The lock is executed back in as a side block, the head stays on the
//! committed block, and the committed sibling at the lock's height and its
//! children import and commit at once (run am35-am37rs4 kill 2: the lock was
//! made the head and the node imported nothing for 4 m 45 s).

use super::halt_tests::commit_qc_for;
use super::*;
use n42_h2_execution::ElCall;
use n42_h2_primitives::consensus::{ConsensusMessage, Decide};

/// Block `number` on `parent`, told apart from [`block`]'s by `extra`.
fn block_with_extra(number: u64, parent: B256, extra: u8) -> (B256, Header, alloy_primitives::Bytes) {
    let built = MockExecutionLayer::built_block_on(number, parent);
    let mut raw = built.execution_data.into_block_raw().expect("raw block").header;
    raw.extra_data = alloy_primitives::Bytes::from(vec![extra]);
    let header = n42_h2_consensus::N42Header::from(raw);
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, alloy_primitives::Bytes::from(rlp))
}

async fn decide(rig: &mut Rig, view: u64, hash: B256) {
    let qc = commit_qc_for(rig, &[1, 2, 3], view, hash);
    let message = ConsensusMessage::Decide(Decide {
        view: qc.view,
        block_hash: qc.block_hash,
        commit_qc: qc,
        validator_changes_hash: B256::ZERO,
    });
    let _ = rig.svc.engine.process_event(ConsensusEvent::Message(message));
    drain(rig).await;
}

/// A body as the block topic delivers it: unsolicited.
fn gossip(rig: &mut Rig, rlp: &alloy_primitives::Bytes) {
    let data = compress_block_rlp(rlp).expect("snappy");
    rig.svc.handle_transport_event(TransportEvent::Block { from: None, data }).expect("ok");
}

async fn drain(rig: &mut Rig) {
    let mut events = Vec::new();
    for _ in 0..4 {
        within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    }
}

fn new_payloads(rig: &Rig, hash: B256) -> usize {
    rig.el.calls().iter().filter(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == hash)).count()
}

fn headed_to(rig: &Rig, hash: B256) -> bool {
    rig.el.calls().iter().any(|c| matches!(c, ElCall::ForkchoiceUpdated(state) if state.head_block_hash == hash))
}

#[tokio::test]
async fn a_restored_uncommitted_lock_is_a_side_block_and_its_committed_sibling_imports() {
    let dir = std::env::temp_dir().join(format!("n42-am37-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // A (1) committed, B (2) the lock: both journalled, both lost by the layer.
    let (a, _, body_a) = block(1, ID.genesis_hash);
    let (b, _, body_b) = block(2, a);
    {
        let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
        journal.append(1, a, ID.genesis_hash, &body_a).expect("append a");
        journal.append(2, b, a, &body_b).expect("append b");
    }
    let mut rig = node(4, 0, None).await;
    let svc = rig.svc;
    rig.svc = svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    // The checkpoint's commit: A at view 1.
    decide(&mut rig, 1, a).await;
    assert_eq!(rig.svc.engine.last_committed_qc().block_hash, a);

    assert_eq!(within(rig.svc.restore_block_journal()).await.expect("restore"), 2);
    assert_eq!(new_payloads(&rig, b), 1, "the lock is executed back in");
    assert!(headed_to(&rig, a), "the committed block is the head: {:?}", rig.el.calls());
    assert!(!headed_to(&rig, b), "the uncommitted lock is not made the head: {:?}", rig.el.calls());
    assert_eq!(rig.svc.driver.head(), a);
    assert!(rig.svc.engine.has_imported_block(&b), "the engine's gates still see the lock imported");
    assert!(rig.svc.block_journal().expect("journal").contains(&b), "and it is kept to serve");

    // The set committed S, B's sibling, and C on it.
    let (s, _, body_s) = block_with_extra(2, a, 0x5a);
    let (c, _, body_c) = block_with_extra(3, s, 0x5a);
    assert_ne!(s, b);
    gossip(&mut rig, &body_s);
    drain(&mut rig).await;
    decide(&mut rig, 3, s).await;
    assert!(new_payloads(&rig, s) >= 1, "the committed sibling reached the layer: {:?}", rig.el.calls());
    assert!(headed_to(&rig, s), "and was committed: {:?}", rig.el.calls());

    gossip(&mut rig, &body_c);
    drain(&mut rig).await;
    decide(&mut rig, 4, c).await;
    assert!(new_payloads(&rig, c) >= 1, "its child too: {:?}", rig.el.calls());
    assert!(headed_to(&rig, c), "committed: {:?}", rig.el.calls());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Ruling 54, the restart: the layer comes back at X, which it persisted; the
/// lock is on L, X's sibling, whose result went with the process; then a child
/// of L is proposed. `with_journal`: L is in the block journal, as a block
/// this node voted to commit is. Without it L's body comes later.
async fn a_child_of_the_side_lock_is_proposed(with_journal: bool) {
    let dir = std::env::temp_dir().join(format!("n42-r54-side-lock-{with_journal}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (a, _, body_a) = block_with_extra(1, ID.genesis_hash, 0x51);
    let (_, _, body_x) = block_with_extra(2, a, 0x52);
    let (l, _, body_l) = block_with_extra(2, a, 0x53);
    let (c, _, body_c) = block_with_extra(3, l, 0x54);
    let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
    journal.append(1, a, ID.genesis_hash, &body_a).expect("append a");
    if with_journal {
        journal.append(2, l, a, &body_l).expect("append l");
    }
    let (keys, set) = keys(4);
    let mut rig = node_in(&keys, &set, 0, None).await;
    rig.el.set_behaviour(n42_h2_execution::MockBehaviour { needs_parent_result: true, ..Default::default() });
    for body in [&body_a, &body_x] {
        let block = n42_h2_net::decode_block_rlp_raw(body, HeaderProfile::Ethereum).expect("decodes");
        n42_h2_execution::ExecutionDriver::pulled_new_payload(&rig.el, block.execution_data()).await.expect("persisted");
    }
    rig.svc = rig.svc.with_block_journal(journal);
    // The first view this node does not lead, after the restored commit of A.
    decide(&mut rig, 1, a).await;
    while rig.svc.engine.current_leader_index() == 0 {
        let view = rig.svc.engine.current_view();
        decide(&mut rig, view, a).await;
    }
    let replayed = within(rig.svc.restore_block_journal()).await.expect("restore");
    assert_eq!(replayed, usize::from(with_journal));
    // The layer's height is known: X, at the lock's height.
    rig.svc.note_imported(2);

    let view = rig.svc.engine.current_view();
    let leader = rig.svc.engine.current_leader_index();
    // L is certified (the lock) in the view before; C is built on it.
    let wire = super::net_tests::prepare_qc(&rig.svc, &keys, &[1, 2, 3], view - 1, l);
    let decoded = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
    let justify = n42_h2_consensus::wire_bridge::qc_to_engine(&decoded, 4, "test").expect("an engine QC");
    let message = n42_h2_primitives::consensus::h2_v4_proposal_signing_message(ID, view, c, B256::ZERO);
    let proposal = n42_h2_primitives::consensus::Proposal {
        view,
        block_hash: c,
        justify_qc: justify,
        proposer: leader,
        signature: keys[leader as usize].sign_h2_v4(&message),
        prepare_qc: None,
        tx_root_hash: None,
        validator_changes: None,
    };
    rig.svc.engine.process_event(ConsensusEvent::Message(ConsensusMessage::Proposal(proposal))).expect("the proposal");
    gossip(&mut rig, &body_c);
    drain(&mut rig).await;
    if !with_journal {
        // No vote on a block that could not be checked; the log says why, and
        // the import is tried again on a timer of its own.
        for _ in 0..20 {
            drain(&mut rig).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(rig.svc.engine.last_voted_view() < view, "no vote without the lock's result");
        assert!(
            rig.svc.driver.no_verdict_said().any(|(block, why)| *block == c && why.contains(&l.to_string())),
            "the reason names the lock: {:?}", rig.svc.driver.no_verdict_said().collect::<Vec<_>>()
        );
        assert_eq!(new_payloads(&rig, l), 0);
        // The body comes, as an answer to a request by hash.
        rig.svc.await_body(l);
        rig.svc.handle_direct_body(body_l.clone().into());
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while rig.svc.engine.last_voted_view() < view {
        assert!(std::time::Instant::now() < deadline, "the child is voted for: {:?}", rig.el.calls());
        drain(&mut rig).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let calls = rig.el.calls();
    let first = |hash: B256| calls.iter().position(|c| matches!(c, ElCall::NewPayload(h) if *h == hash));
    let last = calls.iter().rposition(|call| matches!(call, ElCall::NewPayload(h) if *h == c));
    assert!(first(l).expect("L executed again") < last.expect("C executed"), "the lock first: {calls:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_child_of_a_journalled_side_lock_is_voted_for_after_a_restart() {
    a_child_of_the_side_lock_is_proposed(true).await;
}

#[tokio::test]
async fn a_child_of_a_side_lock_without_its_body_waits_with_a_reason_until_the_body_comes() {
    a_child_of_the_side_lock_is_proposed(false).await;
}

/// The committed sibling whose body is here but which nothing named
/// (its proposal refused by the lock, the body outside the tip's window)
/// is imported when its commit lands.
#[tokio::test]
async fn a_commit_imports_a_held_body_nothing_else_asked_for() {
    let mut rig = node(4, 0, None).await;
    let (a, header_a, body_a) = block(1, ID.genesis_hash);
    // A is imported and the head.
    rig.svc.handle_direct_body(body_a.into());
    drain(&mut rig).await;
    decide(&mut rig, 1, a).await;
    assert!(headed_to(&rig, a));
    // The tip is read as 2 (a lock on another branch): S at 2 is outside the
    // unsolicited window and waits.
    rig.svc.note_imported(header_a.number + 1);
    let (s, _, body_s) = block_with_extra(2, a, 0x77);
    gossip(&mut rig, &body_s);
    drain(&mut rig).await;
    assert_eq!(new_payloads(&rig, s), 0, "outside the window, unsolicited: not imported");
    decide(&mut rig, 2, s).await;
    assert!(new_payloads(&rig, s) >= 1, "the commit started its import: {:?}", rig.el.calls());
    assert!(headed_to(&rig, s), "and it was committed: {:?}", rig.el.calls());
}

/// A held child at `tip + 1` whose parent is not the head: the parent's
/// body is here, so it is imported.
#[tokio::test]
async fn a_held_child_at_tip_plus_one_on_another_branch_imports_its_parent() {
    let mut rig = node(4, 0, None).await;
    let (a, _, body_a) = block(1, ID.genesis_hash);
    rig.svc.handle_direct_body(body_a.into());
    drain(&mut rig).await;
    decide(&mut rig, 1, a).await;
    rig.svc.note_imported(2);
    let (s, _, body_s) = block_with_extra(2, a, 0x33);
    let (c, header_c, _) = block_with_extra(3, s, 0x33);
    gossip(&mut rig, &body_s);
    drain(&mut rig).await;
    assert_eq!(new_payloads(&rig, s), 0);
    rig.svc.remember_block(c, &header_c);
    rig.svc.held_bodies.push(c);
    let mut events = Vec::new();
    rig.svc.request_missing_held_parent(&mut events);
    drain(&mut rig).await;
    assert!(new_payloads(&rig, s) >= 1, "the parent was imported: {:?}", rig.el.calls());
}

/// The same with a parent the execution layer gives no verdict on (it cannot
/// name a hash the block asks for): however often the loop comes round, the
/// parent is executed once and then once per pause of the driver's backoff,
/// also when a commit names it. Once the layer can execute it, the next
/// pause's end imports it.
#[tokio::test]
async fn a_held_childs_parent_without_a_verdict_keeps_to_the_backoff() {
    let mut rig = node(4, 0, None).await;
    let (a, _, body_a) = block(1, ID.genesis_hash);
    rig.svc.handle_direct_body(body_a.into());
    drain(&mut rig).await;
    decide(&mut rig, 1, a).await;
    let (s, _, body_s) = block_with_extra(2, a, 0x34);
    let (c, header_c, _) = block_with_extra(3, s, 0x34);
    rig.el.set_behaviour(MockBehaviour { new_payload_error: Some("no header found".to_owned()), ..Default::default() });
    let pause = std::time::Duration::from_millis(250);
    rig.svc.driver.set_import_retry_backoff(vec![pause; 64]);
    rig.svc.remember_block(c, &header_c);
    rig.svc.held_bodies.push(c);
    let started = std::time::Instant::now();
    gossip(&mut rig, &body_s);
    let mut passes = 0;
    while started.elapsed() < pause * 3 {
        drain(&mut rig).await;
        if passes == 20 {
            decide(&mut rig, 2, s).await;
        }
        passes += 1;
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    let sent = new_payloads(&rig, s);
    // One, and one per pause that has passed (more on a slow machine).
    let most = 1 + (started.elapsed().as_millis() / pause.as_millis()) as usize;
    assert!(passes > 2 * most, "the loop came round often enough: {passes}");
    assert!(rig.svc.held_bodies.contains(&c), "the child is held all along");
    assert!((2..=most).contains(&sent), "{passes} passes sent {sent} imports, at most {most}");
    rig.el.set_behaviour(MockBehaviour::default());
    tokio::time::sleep(pause).await;
    drain(&mut rig).await;
    assert!(rig.svc.imported.contains(&s), "the driver's own retry imported it");
}

/// A profile-1 block on a 2 s slot grid, sealed by its view's proposer under
/// `schedule` (the rig's keys in order, tenure 1). `time` is on the grid.
fn profile1_block(
    rig: &Rig,
    schedule: &n42_h2_consensus::ProposerSchedule,
    parent: Option<&Header>,
    number: u64,
    view: u64,
    time: u64,
) -> (B256, Header, alloy_primitives::Bytes) {
    let proposer = schedule.proposer(view).expect("a proposer").clone();
    let key = rig.keys.iter().find(|k| k.public_key() == proposer.bls_public_key).expect("the proposer's key");
    let mut header = n42_h2_consensus::N42Header::from(alloy_consensus::Header {
        parent_hash: parent.map_or(ID.genesis_hash, Header::hash_slow),
        number,
        beneficiary: proposer.address,
        gas_limit: P1_GAS_LIMIT,
        timestamp: time,
        base_fee_per_gas: Some(parent.map_or(1_000_000_000, n42_h2_consensus::profile1_base_fee)),
        ommers_hash: B256::ZERO,
        withdrawals_root: Some(n42_h2_consensus::GOV5_NIL_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::repeat_byte(0x0b)),
        requests_hash: Some(n42_h2_consensus::PROFILE1_REQUESTS_HASH),
        extra_data: n42_h2_consensus::HeaderExtra::for_view(view).encode(),
        ..Default::default()
    });
    header.slot_number = Some(number);
    header.mobile_registry_root = Some(B256::ZERO);
    n42_h2_consensus::seal_header(&mut header, key).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, alloy_primitives::Bytes::from(rlp))
}

const P1_GAS_LIMIT: u64 = 480_000_000;

/// B4 (clarified 2026-11-29) on AM35's restart: a node down far longer than
/// any window -- its journalled lock stamped three years before this run's
/// clock, on a 2 s slot grid, and the engine's view tens of thousands of
/// views past the block's -- replays the journal, and the vote and import
/// gates take the replayed blocks. Historical blocks are judged against
/// their parent and their own slot, never against now or the current view
/// (n42-26's "journalled locked block could not be replayed" panic).
#[tokio::test]
async fn a_journalled_lock_replays_after_a_long_down_and_a_far_view() {
    let dir = std::env::temp_dir().join(format!("n42-am35-long-down-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut rig = node(4, 0, None).await;
    let schedule = n42_h2_consensus::ProposerSchedule {
        validators: rig
            .keys
            .iter()
            .enumerate()
            .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(0x10 + i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect(),
        leader_tenure: 1,
    };
    // Genesis at 2023-11-14 on a 2 s grid: block 1 in slot 1, block 2 in slot 2.
    let genesis_time = 1_700_000_000;
    let grid = n42_h2_consensus::SlotGrid { genesis_time, interval_ms: 2_000 };
    let rules = n42_h2_consensus::HeaderRules::profile1(
        P1_GAS_LIMIT,
        n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES,
        Some(schedule.clone()),
    )
    .with_slot_grid(Some(grid));
    let (a, header_a, body_a) = profile1_block(&rig, &schedule, None, 1, 1, genesis_time + 2);
    let (b, header_b, body_b) = profile1_block(&rig, &schedule, Some(&header_a), 2, 2, genesis_time + 4);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
    assert!(now > header_b.timestamp + 365 * 24 * 3600, "the lock is stamped years before this run");
    {
        let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
        journal.append(1, a, ID.genesis_hash, &body_a).expect("append a");
        journal.append(2, b, a, &body_b).expect("append b");
    }
    let svc = rig.svc;
    rig.svc = svc
        .with_header_profile(HeaderProfile::Gov5H2)
        .with_header_rules(rules)
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    // The restored commit: A, certified at a view far past both headers'.
    let far = 50_000;
    decide(&mut rig, far, a).await;
    assert_eq!(rig.svc.engine.last_committed_qc().block_hash, a);
    assert!(rig.svc.engine.current_view() > far, "the view is far past the blocks'");

    assert_eq!(within(rig.svc.restore_block_journal()).await.expect("restore"), 2);
    assert_eq!(new_payloads(&rig, a), 1, "the committed block is imported again");
    assert_eq!(new_payloads(&rig, b), 1, "the lock is executed back in");
    for (hash, header, body) in [(a, &header_a, &body_a), (b, &header_b, &body_b)] {
        assert!(rig.svc.engine.has_imported_block(&hash), "the engine's gates see it imported");
        assert_eq!(rig.svc.profile1_import_refusal(header, Some(body.len())), None, "import: no clock, no view");
        assert_eq!(rig.svc.vote_refusal(&hash), None, "the vote gate's clock bound is an upper bound only");
    }
    // The rules are live: the same lock one second off its slot is refused.
    let (_, off_grid, off_body) = profile1_block(&rig, &schedule, Some(&header_a), 2, 2, genesis_time + 5);
    assert!(rig.svc.profile1_import_refusal(&off_grid, Some(off_body.len())).is_some(), "B4 off the grid");
    let _ = std::fs::remove_dir_all(&dir);
}

/// n42-26's seeding gap, checked here: the lock's parent was imported but
/// not canonical when the process died (a sibling of the layer's canonical
/// block, at a height the layer had persisted). The durability walk judges
/// "persisted" by hash, so that parent is journalled with the lock; the
/// restart replays both, parent first, and asks no canonical ancestry of
/// either (the layer lost the side parent, as reth does, which keeps only
/// its canonical chain on disk).
#[tokio::test]
async fn a_lock_whose_parent_was_persisted_but_not_canonical_replays_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("n42-am35-side-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // The layer's canonical, persisted block 1, and the side branch P -> B.
    let canonical = MockExecutionLayer::built_block_on(1, ID.genesis_hash).execution_data;
    let (p, header_p, body_p) = block_with_extra(1, ID.genesis_hash, 0x5e);
    let (b, header_b, body_b) = block_with_extra(2, p, 0x5e);
    assert_ne!(canonical.block_hash(), p);

    // Before the kill: B is the lock, its commit vote waits on durability.
    {
        let rig = node(4, 0, None).await;
        let el = rig.el.clone();
        n42_h2_execution::ExecutionDriver::pulled_new_payload(&el, canonical.clone()).await.expect("canonical 1");
        let mut svc = rig
            .svc
            .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
            .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
        svc.driver.set_persisted_height(Arc::new(|| n42_h2_execution::PersistedHeight::Known(1)));
        svc.remember_block(p, &header_p);
        svc.remember_body(p, body_p.clone());
        svc.remember_block(b, &header_b);
        svc.remember_body(b, body_b.clone());
        svc.make_durable(b).await;
        let journal = svc.block_journal().expect("journal");
        assert_eq!(journal.get(&b), Some((2, p)), "the lock is journalled");
        assert_eq!(journal.get(&p), Some((1, ID.genesis_hash)), "its side parent at a persisted height too: by hash, not height");
    }

    // The restart: the layer holds only its canonical chain.
    let mut rig = node(4, 0, None).await;
    n42_h2_execution::ExecutionDriver::pulled_new_payload(&rig.el, canonical).await.expect("canonical 1");
    let before = rig.el.calls().len();
    let svc = rig.svc;
    rig.svc = svc
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    assert_eq!(within(rig.svc.restore_block_journal()).await.expect("restore"), 2);
    let calls = rig.el.calls()[before..].to_vec();
    let at = |hash: B256| {
        calls
            .iter()
            .position(|c| matches!(c, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == hash))
            .unwrap_or_else(|| panic!("{hash} was not replayed: {calls:?}"))
    };
    assert!(at(p) < at(b), "the parent is replayed before the lock: {calls:?}");
    assert!(rig.svc.engine.has_imported_block(&p));
    assert!(rig.svc.engine.has_imported_block(&b), "the lock's vote gate sees it imported");
    assert!(rig.svc.block_journal().expect("journal").contains(&b), "kept to serve");
    let _ = std::fs::remove_dir_all(&dir);
}

/// n42-26's root cause, checked here as a regression guard: the layer
/// persisted P (it survives the kill) and the journal holds P and the lock B
/// on it. The replay does not import P again, but still admits it: its
/// header is held (the profile-1 gate judges B against it), the engine
/// knows it imported, and B replays and passes the import and vote gates.
/// A block skipped as already known is never left unadmitted.
#[tokio::test]
async fn a_journalled_block_the_layer_persisted_is_admitted_and_its_child_replays() {
    let dir = std::env::temp_dir().join(format!("n42-am35-persisted-parent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut rig = node(4, 0, None).await;
    let schedule = n42_h2_consensus::ProposerSchedule {
        validators: rig
            .keys
            .iter()
            .enumerate()
            .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(0x10 + i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect(),
        leader_tenure: 1,
    };
    let genesis_time = 1_700_000_000;
    let rules = n42_h2_consensus::HeaderRules::profile1(
        P1_GAS_LIMIT,
        n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES,
        Some(schedule.clone()),
    )
    .with_slot_grid(Some(n42_h2_consensus::SlotGrid { genesis_time, interval_ms: 2_000 }));
    let (p, header_p, body_p) = profile1_block(&rig, &schedule, None, 1, 1, genesis_time + 2);
    let (b, header_b, body_b) = profile1_block(&rig, &schedule, Some(&header_p), 2, 2, genesis_time + 4);
    {
        let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
        journal.append(1, p, ID.genesis_hash, &body_p).expect("append p");
        journal.append(2, b, p, &body_b).expect("append b");
    }
    // The layer persisted P before the kill; B was lost.
    let p_data = n42_h2_net::decode_block_rlp_raw(&body_p, HeaderProfile::Gov5H2).expect("p decodes");
    assert_eq!(p_data.block_hash, p);
    n42_h2_execution::ExecutionDriver::pulled_new_payload(&rig.el, p_data.execution_data()).await.expect("persisted p");
    let before = new_payloads(&rig, p);
    let svc = rig.svc;
    rig.svc = svc
        .with_header_profile(HeaderProfile::Gov5H2)
        .with_header_rules(rules)
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
        .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    // The restored commit is P.
    decide(&mut rig, 1, p).await;

    assert_eq!(within(rig.svc.restore_block_journal()).await.expect("restore"), 1, "only the lost lock is imported");
    assert_eq!(new_payloads(&rig, p), before, "the persisted parent is not imported again");
    assert_eq!(new_payloads(&rig, b), 1, "the lock is");
    assert_eq!(rig.svc.block_headers.get(&p), Some(&header_p), "the skipped parent's header is admitted");
    assert!(rig.svc.engine.has_imported_block(&p), "and the engine sees it imported");
    assert!(rig.svc.engine.has_imported_block(&b));
    assert_eq!(rig.svc.profile1_import_refusal(&header_b, Some(body_b.len())), None, "B against its admitted parent");
    assert_eq!(rig.svc.vote_refusal(&b), None);
    // The parent rules do run against the admitted header: B one slot early is refused.
    let (_, early, early_body) = profile1_block(&rig, &schedule, Some(&header_p), 2, 2, genesis_time + 2);
    assert!(rig.svc.profile1_import_refusal(&early, Some(early_body.len())).is_some(), "B4 against the parent");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `rlp` (a four-item gov5 body) with its verifiers list payload replaced by
/// `verifiers` and `slot5` appended as a fifth item when given.
fn reshaped_body(rlp: &[u8], verifiers: &[u8], slot5: Option<&[u8]>) -> alloy_primitives::Bytes {
    let mut payload = rlp;
    let outer = alloy_rlp::Header::decode(&mut payload).expect("a list");
    assert!(outer.list);
    let header = n42_h2_consensus::block_body::take_rlp_item(&mut payload).expect("header");
    let txs = n42_h2_consensus::block_body::take_rlp_item(&mut payload).expect("txs");
    let _ = n42_h2_consensus::block_body::take_rlp_item(&mut payload).expect("verifiers");
    let rewards = n42_h2_consensus::block_body::take_rlp_item(&mut payload).expect("rewards");
    let mut items = Vec::new();
    items.extend_from_slice(header);
    items.extend_from_slice(txs);
    alloy_rlp::Header { list: true, payload_length: verifiers.len() }.encode(&mut items);
    items.extend_from_slice(verifiers);
    items.extend_from_slice(rewards);
    if let Some(raw) = slot5 {
        items.extend_from_slice(raw);
    }
    let mut out = Vec::new();
    alloy_rlp::Header { list: true, payload_length: items.len() }.encode(&mut out);
    out.extend_from_slice(&items);
    out.into()
}

/// Stage H's body shape at the validator's intake (`body_verifiers`,
/// `body_zkproof`, `docs/P1_INCLUDABILITY_DRAFT.md` 3.2): on profile 1 a
/// body with a verifier entry, or with a fifth item (an explicit `0x80`
/// included), is refused before it is kept or imported; the four-item body
/// of the same block is taken. Every road decodes the same way
/// (`Service::decode_body`).
#[tokio::test]
async fn profile1_intake_refuses_verifiers_and_a_fifth_item() {
    let mut rig = node(4, 0, None).await;
    let schedule = n42_h2_consensus::ProposerSchedule {
        validators: rig
            .keys
            .iter()
            .enumerate()
            .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(0x10 + i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect(),
        leader_tenure: 1,
    };
    let rules = n42_h2_consensus::HeaderRules::profile1(
        P1_GAS_LIMIT,
        n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES,
        Some(schedule.clone()),
    );
    let (hash, _, body) = profile1_block(&rig, &schedule, None, 1, 1, 1_700_000_002);
    let svc = rig.svc;
    rig.svc = svc.with_header_profile(HeaderProfile::Gov5H2).with_header_rules(rules);
    let bls = {
        let mut out = Vec::new();
        alloy_rlp::Encodable::encode(&alloy_primitives::Bytes::from(vec![0xa5u8; 48]), &mut out);
        out
    };
    for (what, bad) in [
        ("a well-formed verifier", reshaped_body(&body, &bls, None)),
        ("a malformed verifier", reshaped_body(&body, &[0xb8, 0x40, 0x01], None)),
        ("an explicit empty fifth item", reshaped_body(&body, &[], Some(&[0x80]))),
        ("a non-empty fifth item", reshaped_body(&body, &[], Some(&[0x84, 1, 2, 3, 4]))),
    ] {
        let err = rig.svc.accept_body_once(bad.clone(), None).expect_err(what);
        assert!(
            matches!(err, n42_h2_consensus::BlockBodyError::Profile1Verifiers(_) | n42_h2_consensus::BlockBodyError::Profile1SlotFive),
            "{what}: {err}"
        );
        assert!(rig.svc.decode_body(&bad).is_err(), "{what}: every road's decode refuses it");
        assert!(!rig.svc.body_store.contains_key(&hash), "{what}: not kept");
    }
    let (got, _, fresh) = rig.svc.accept_body_once(body.clone(), None).expect("the four-item body");
    assert_eq!((got, fresh), (hash, true));
    rig.svc.decode_body(&body).expect("the four-item body decodes");
}

/// `vote_gate_executed`, fail-closed across a restart: a journalled block
/// restored on profile 1 releases Round 1 only with a passed includability
/// verdict from the execution layer; with none (the layer did not execute
/// it in this run, or refused it) it is import evidence only, and a pending
/// proposal of it gets no Round-1 vote.
#[tokio::test]
async fn a_restored_block_releases_round1_only_with_a_passed_verdict() {
    for (verdict, released) in [(None, false), (Some(Err("sender_code".to_owned())), false), (Some(Ok(())), true)] {
        let dir = std::env::temp_dir().join(format!("n42-p1-restore-verdict-{}-{released}-{}", std::process::id(), verdict.is_none()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut rig = node(4, 0, None).await;
        rig.el.set_behaviour(n42_h2_execution::MockBehaviour { includability: verdict.clone(), ..Default::default() });
        let schedule = n42_h2_consensus::ProposerSchedule {
            validators: rig
                .keys
                .iter()
                .enumerate()
                .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
                    address: alloy_primitives::Address::with_last_byte(0x10 + i as u8),
                    bls_public_key: key.public_key(),
                    p2p_peer_id: None,
                })
                .collect(),
            leader_tenure: 1,
        };
        let genesis_time = 1_700_000_000;
        let grid = n42_h2_consensus::SlotGrid { genesis_time, interval_ms: 2_000 };
        let rules = n42_h2_consensus::HeaderRules::profile1(
            P1_GAS_LIMIT,
            n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES,
            Some(schedule.clone()),
        )
        .with_slot_grid(Some(grid));
        let (a, _, body_a) = profile1_block(&rig, &schedule, None, 1, 1, genesis_time + 2);
        {
            let mut journal = crate::block_journal::BlockJournal::open(&dir).expect("journal");
            journal.append(1, a, ID.genesis_hash, &body_a).expect("append a");
        }
        let svc = rig.svc;
        rig.svc = svc
            .with_header_profile(HeaderProfile::Gov5H2)
            .with_header_rules(rules)
            .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1)
            .with_block_journal(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
        within(rig.svc.restore_block_journal()).await.expect("restore");
        assert!(rig.svc.engine.has_imported_block(&a), "{verdict:?}: import evidence either way");
        assert_eq!(rig.svc.engine.round1_released(&a), released, "{verdict:?}: Round 1 only with a passed verdict");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A profile-1 rig whose execution layer answers `verdict`, and block 1
/// (header and body) valid under its rules.
async fn p1_rig(verdict: Option<Result<(), String>>) -> (Rig, B256, Header) {
    let mut rig = node(4, 0, None).await;
    rig.el.set_behaviour(n42_h2_execution::MockBehaviour { includability: verdict, ..Default::default() });
    let schedule = n42_h2_consensus::ProposerSchedule {
        validators: rig
            .keys
            .iter()
            .enumerate()
            .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(0x10 + i as u8),
                bls_public_key: key.public_key(),
                p2p_peer_id: None,
            })
            .collect(),
        leader_tenure: 1,
    };
    let genesis_time = 1_700_000_000;
    let grid = n42_h2_consensus::SlotGrid { genesis_time, interval_ms: 2_000 };
    let rules =
        n42_h2_consensus::HeaderRules::profile1(P1_GAS_LIMIT, n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES, Some(schedule.clone()))
            .with_slot_grid(Some(grid));
    let (a, header_a, _) = profile1_block(&rig, &schedule, None, 1, 1, genesis_time + 2);
    let svc = rig.svc;
    rig.svc = svc
        .with_header_profile(HeaderProfile::Gov5H2)
        .with_header_rules(rules)
        .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
    (rig, a, header_a)
}

/// Finding (1): a block some other road already imported (`imported`, no
/// verdict asked) answers the engine's `ExecuteBlock` through the driver: on
/// profile 1 Round 1 is released only by a passed includability verdict.
#[tokio::test]
async fn an_already_imported_block_releases_round1_only_with_a_passed_verdict() {
    for (verdict, released) in [(None, false), (Some(Err("balance".to_owned())), false), (Some(Ok(())), true)] {
        let (mut rig, a, header_a) = p1_rig(verdict.clone()).await;
        rig.svc.remember_block(a, &header_a);
        rig.svc.engine.remember_parent(a, header_a.parent_hash);
        rig.svc.remember_imported(a);
        assert_eq!(rig.svc.vote_refusal(&a), None, "the header is acceptable");
        let mut events = Vec::new();
        within(rig.svc.handle_output(EngineOutput::ExecuteBlock(a), &mut events)).await.expect("handled");
        assert!(rig.svc.engine.has_imported_block(&a), "{verdict:?}: import evidence");
        assert_eq!(rig.svc.engine.round1_released(&a), released, "{verdict:?}");
    }
}

/// Finding (4): a block whose header this node refuses gives no import
/// evidence, whichever import event the driver sends.
#[tokio::test]
async fn a_header_refused_block_gives_no_import_evidence_when_not_includable() {
    let (mut rig, _, _) = p1_rig(None).await;
    let unknown = B256::repeat_byte(0x5A);
    assert!(rig.svc.vote_refusal(&unknown).is_some(), "no header held: refused on profile 1");
    let mut events = Vec::new();
    rig.svc
        .apply_driver_action(DriverAction::Consensus(Box::new(ConsensusEvent::BlockNotIncludable(unknown))), &mut events)
        .expect("ok");
    assert!(!rig.svc.engine.has_imported_block(&unknown), "no import evidence for a refused header");
}

/// A committed child waits out its pause because the layer lacks its parent,
/// whose body is here with its own parent imported: the parent is started by
/// the commit, not when the child's pause is over.
#[tokio::test]
async fn a_paused_childs_importable_parent_is_started_at_once() {
    let mut rig = node(4, 0, None).await;
    let (a, _, body_a) = block(1, ID.genesis_hash);
    rig.svc.handle_direct_body(body_a.into());
    drain(&mut rig).await;
    decide(&mut rig, 1, a).await;
    // The tip is a restored lock at 2 on another branch (AM37).
    rig.svc.note_imported(2);
    let (s, _, body_s) = block_with_extra(2, a, 0x61);
    let (c, _, body_c) = block_with_extra(3, s, 0x61);
    gossip(&mut rig, &body_s);
    drain(&mut rig).await;
    assert_eq!(new_payloads(&rig, s), 0, "S waits, unsolicited at the tip's height");
    let pause = std::time::Duration::from_secs(600);
    rig.svc.driver.set_import_retry_backoff(vec![pause; 5]);
    rig.el.set_behaviour(MockBehaviour { new_payload_status: alloy_rpc_types_engine::PayloadStatusEnum::Syncing, ..Default::default() });
    gossip(&mut rig, &body_c);
    drain(&mut rig).await;
    assert_eq!(new_payloads(&rig, c), 1);
    assert!(rig.svc.driver.import_retry_pending(&c), "C is paused");
    decide(&mut rig, 3, c).await;
    // Far within the pause, however slow the machine.
    let started = std::time::Instant::now();
    while new_payloads(&rig, s) == 0 && started.elapsed() < std::time::Duration::from_secs(5) {
        drain(&mut rig).await;
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(new_payloads(&rig, s) > 0, "the commit of C starts S");
    assert_eq!(new_payloads(&rig, c), 1, "C keeps to its pause");
}
