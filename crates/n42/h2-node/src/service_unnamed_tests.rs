// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Blocks nobody has named on a Profile-1 node ([`super::unnamed`]): how many
//! of them one leader gets executed, and that every named one is.

use std::time::Instant;

use super::net_tests::pump;
use super::*;
use n42_h2_consensus::ProposerSchedule;
use n42_h2_primitives::bls::AggregateSignature;
use n42_h2_primitives::consensus::{EntryCertificate, QcDomain};
use n42_h2_wire::h2_v4::{commit_signing_message, proposal_signing_message, timeout_signing_message, vote_signing_message};
use n42_h2_wire::h2_wire::{H2Proposal, H2QuorumCertificate, H2Timeout, H2TimeoutCertificate};

const GAS_LIMIT: u64 = 480_000_000;
const GENESIS_TIME: u64 = 1_700_000_000;
/// The rig's member: no leader of the views the tests use.
const ME: usize = 3;

type Block = (B256, Header, alloy_primitives::Bytes);

/// How a body gets to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Road {
    Topic,
    Push,
    Fetch,
    Direct,
}

const ROADS: [Road; 4] = [Road::Topic, Road::Push, Road::Fetch, Road::Direct];

/// One member of four with block 1 (`base`, view 1) imported.
pub(super) struct Stage {
    pub(super) rig: Rig,
    pub(super) schedule: ProposerSchedule,
    pub(super) base: Block,
}

impl Stage {
    async fn new(tenure: u64) -> Self {
        let (keys, set) = keys(4);
        Self::with(&keys, &set, tenure).await
    }

    async fn with(keys: &[BlsSecretKey], set: &ValidatorSet, tenure: u64) -> Self {
        let mut rig = node_in(keys, set, ME, None).await;
        let (schedule, rules) = chain_rules(keys, tenure);
        rig.svc = rig
            .svc
            .with_header_profile(HeaderProfile::Gov5H2)
            .with_header_rules(rules)
            .with_vote_rules(n42_h2_consensus::VoteRules::PROFILE1);
        rig.svc.engine.set_leader_tenure(tenure);
        rig.svc.body_grace = Duration::ZERO;
        rig.svc.start_committed_head().await;
        let base = sealed(&keys[schedule_index(&schedule, 1)], &schedule, ID.genesis_hash, None, 1, 0);
        rig.svc.remember_block(base.0, &base.1);
        rig.svc.engine.remember_parent(base.0, ID.genesis_hash);
        rig.svc.remember_imported(base.0);
        rig.svc.note_imported(1);
        let mut stage = Self { rig, schedule, base };
        // Committed, so that a vote for a block on it may leave.
        let mut commit = stage.qc(1, stage.base.0);
        commit.aggregate_signature = stage.quorum(&commit_signing_message(ID, 1, stage.base.0, B256::ZERO));
        let commit = wire_bridge::qc_to_engine(&commit, 4, "test").expect("a QC");
        stage.rig.svc.engine.note_verified_commit(stage.base.0, commit).expect("committed");
        stage
    }

    /// At view 2, the base certified.
    pub(super) async fn at_view_2(tenure: u64) -> Self {
        let mut stage = Self::new(tenure).await;
        stage.certify(1, stage.base.0).await;
        assert_eq!(stage.rig.svc.engine.current_view(), 2);
        stage
    }

    pub(super) fn block_on(&self, parent: &Header, view: u64, salt: u64) -> Block {
        let key = &self.rig.keys[schedule_index(&self.schedule, view)];
        sealed(key, &self.schedule, parent.hash_slow(), Some(parent), view, salt)
    }

    /// Different blocks of `view` on the base.
    fn siblings(&self, view: u64, count: u64) -> Vec<Block> {
        (0..count).map(|salt| self.block_on(&self.base.1, view, salt)).collect()
    }

    fn arrive(&mut self, road: Road, block: &Block) {
        let peer = PeerId::random();
        let event = match road {
            Road::Topic => {
                TransportEvent::Block { from: Some(peer), data: compress_block_rlp(&block.2).expect("snappy") }
            }
            Road::Push => TransportEvent::BlockPushed { peer, chunk: chunk(&block.2) },
            Road::Fetch => TransportEvent::BlockFetched { peer, hash: block.0, reply: Ok(chunk(&block.2)) },
            Road::Direct => return self.rig.svc.handle_direct_body(block.2.clone().into()),
        };
        self.rig.svc.handle_transport_event(event).expect("handled");
    }

    pub(super) async fn drain(&mut self) {
        let mut events = Vec::new();
        within(self.rig.svc.drain_outputs(&mut events)).await.expect("drained");
    }

    pub(super) async fn deliver(&mut self, block: &Block) {
        self.arrive(Road::Push, block);
        self.drain().await;
    }

    fn qc(&self, view: u64, block_hash: B256) -> H2QuorumCertificate {
        let message = vote_signing_message(ID, view, block_hash);
        H2QuorumCertificate {
            view,
            block_hash,
            aggregate_signature: self.quorum(&message),
            signers_bitmap: vec![4, 0, 0b0111],
        }
    }

    fn quorum(&self, message: &[u8]) -> Vec<u8> {
        let signatures: Vec<_> = self.rig.keys[..3].iter().map(|key| key.sign_h2_v4(message)).collect();
        let aggregate = AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).expect("aggregate");
        aggregate.to_bytes().to_vec()
    }

    async fn message(&mut self, message: H2Message) {
        let envelope = H2V4Envelope { identity: ID, changes_hash: B256::ZERO, message };
        self.rig.svc.accept_envelope(&envelope);
        self.drain().await;
    }

    /// A certificate for `block` at `view` arrives beside member 1's timeout.
    async fn certify(&mut self, view: u64, block: B256) {
        let high_qc = self.qc(view, block);
        let at = view + 1;
        let signature = self.rig.keys[1].sign_h2_v4(&timeout_signing_message(ID, at));
        self.message(H2Message::Timeout(H2Timeout { view: at, high_qc, sender: 1, signature, high_tc: None })).await;
    }

    /// The leader of `view` proposes `block`, justified by (view, block).
    pub(super) async fn propose(&mut self, view: u64, block: B256, justify: (u64, B256)) {
        let proposer = schedule_index(&self.schedule, view);
        let proposal = self.proposal(view, block, justify, proposer);
        self.message(proposal).await;
    }

    /// Member `proposer`'s own proposal of `block` at `view`, whoever leads it.
    fn proposal(&self, view: u64, block: B256, justify: (u64, B256), proposer: usize) -> H2Message {
        H2Message::Proposal(H2Proposal {
            view,
            block_hash: block,
            justify_qc: self.qc(justify.0, justify.1),
            proposer: proposer as u32,
            signature: self.rig.keys[proposer].sign_h2_v4(&proposal_signing_message(ID, view, block, B256::ZERO)),
            prepare_qc: None,
            tx_root_hash: B256::ZERO,
        })
    }

    /// `message` by the road that checks its signatures before the engine
    /// sees it.
    async fn checked_message(&mut self, message: H2Message) {
        let envelope = H2V4Envelope { identity: ID, changes_hash: B256::ZERO, message };
        self.rig.svc.message_arrived(PeerId::random(), super::super::checks::Road::Direct, envelope);
        while !self.rig.svc.checks.under_way.is_empty() {
            let checked = within(self.rig.svc.checks.back.1.recv()).await.expect("open");
            self.rig.svc.settle_check(checked);
        }
    }

    /// The commit of `block` in `view` arrives.
    async fn decide(&mut self, view: u64, block_hash: B256) {
        let mut commit_qc = self.qc(view, block_hash);
        commit_qc.aggregate_signature = self.quorum(&commit_signing_message(ID, view, block_hash, B256::ZERO));
        self.checked_message(H2Message::Decide(n42_h2_wire::h2_wire::H2Decide { view, block_hash, commit_qc })).await;
        self.drain().await;
    }

    /// Another block 1 is committed: the halt.
    async fn halt(&mut self) {
        let other = sealed(&self.rig.keys[schedule_index(&self.schedule, 1)], &self.schedule, ID.genesis_hash, None, 1, 7);
        self.rig.svc.remember_block(other.0, &other.1);
        self.decide(3, other.0).await;
        assert!(self.rig.svc.safety_halt().is_some());
    }

    /// The fleet timed out of `view`, its highest certificate the base's.
    pub(super) async fn time_out(&mut self, view: u64, high: (u64, B256)) {
        let tc = H2TimeoutCertificate {
            view,
            aggregate_signature: self.quorum(&timeout_signing_message(ID, view)),
            signers_bitmap: vec![4, 0, 0b0111],
            high_qc: self.qc(high.0, high.1),
        };
        let tc = wire_bridge::tc_to_engine(&tc, 4).expect("a TC");
        self.rig.svc.engine.adopt_embedded_tc(&tc).expect("adopted");
        self.drain().await;
        assert_eq!(self.rig.svc.engine.current_view(), view + 1);
    }

    /// The blocks handed to the execution layer, each once, in order.
    fn executed(&self) -> Vec<B256> {
        let mut seen = Vec::new();
        for call in self.rig.el.calls() {
            if let ElCall::NewPayload(hash) | ElCall::NewPayloadBody(hash) = call
                && !seen.contains(&hash)
            {
                seen.push(hash);
            }
        }
        seen
    }

    fn waits(&self, block: &Block) -> bool {
        self.rig.svc.unnamed.is_waiting(&block.0)
    }

    /// Whether anything was or will be asked of a peer for `hash`.
    fn asks_for(&self, hash: &B256) -> bool {
        self.rig.svc.unnamed.wanted().contains(hash)
            || self.rig.svc.awaiting_bodies.contains(hash)
            || self.rig.svc.body_wait.contains_key(hash)
            || self.rig.svc.body_requested_at.contains_key(hash)
    }
}

pub(super) fn schedule_index(schedule: &ProposerSchedule, view: u64) -> usize {
    (view / schedule.leader_tenure) as usize % schedule.validators.len()
}

/// A Profile-1 block sealed by `key` for `view`; `salt` makes it another one.
fn sealed(
    key: &BlsSecretKey,
    schedule: &ProposerSchedule,
    parent_hash: B256,
    parent: Option<&Header>,
    view: u64,
    salt: u64,
) -> Block {
    let mut header = unsealed(schedule, parent_hash, parent, view, salt);
    n42_h2_consensus::seal_header(&mut header, key).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, alloy_primitives::Bytes::from(rlp))
}

pub(super) fn unsealed(schedule: &ProposerSchedule, parent_hash: B256, parent: Option<&Header>, view: u64, salt: u64) -> Header {
    let number = parent.map_or(1, |parent| parent.number + 1);
    let mut header = Header::from(alloy_consensus::Header {
        parent_hash,
        number,
        beneficiary: schedule.proposer(view).expect("a proposer").address,
        gas_limit: GAS_LIMIT,
        timestamp: GENESIS_TIME + 2 * number,
        base_fee_per_gas: Some(parent.map_or(1_000_000_000, n42_h2_consensus::profile1_base_fee)),
        ommers_hash: B256::ZERO,
        state_root: B256::from(alloy_primitives::U256::from(salt)),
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
    header
}

/// A peer that serves `blocks` by hash, connected to `stage`.
async fn server(stage: &mut Stage, blocks: &[Block]) -> Rig {
    let mut server = Box::pin(node(4, 0, None)).await;
    for (hash, _, rlp) in blocks {
        server.svc.remember_body(*hash, rlp.clone());
    }
    stage.rig.svc.transport.dial(server.addr.clone()).expect("dial");
    // Boxed: these futures are large, and a test holds several.
    Box::pin(pump(&mut stage.rig, &mut server, (false, false), &mut Vec::new(), |a, b, _| {
        !b.svc.transport.connected_peer_ids().is_empty()
            && a.svc.transport.connected_peer_ids().contains(b.svc.transport.local_peer_id())
    }))
    .await;
    server
}

/// Runs both until `stage` has imported `hash`.
async fn until_imported(stage: &mut Stage, server: &mut Rig, hash: B256) {
    pump(&mut stage.rig, server, (true, false), &mut Vec::new(), |a, _, _| a.svc.imported.contains(&hash)).await;
}

/// A hundred sealed blocks of one view, on every road and on two at once:
/// one is executed. The last, dropped long since, is fetched and executed when
/// the proposal names it, and no list of refused blocks stands in its way.
#[tokio::test]
async fn a_hundred_blocks_of_a_view_are_one_execution_and_the_proposed_one_is_fetched() {
    let (keys, set) = keys(4);
    let blocks = Stage::with(&keys, &set, 8).await.siblings(2, 100);
    let mixes = ROADS.iter().map(|road| vec![*road]).chain([vec![Road::Topic, Road::Push]]);
    for roads in mixes {
        let mut stage = Stage::with(&keys, &set, 8).await;
        stage.certify(1, stage.base.0).await;
        for (at, block) in blocks.iter().enumerate() {
            stage.arrive(roads[at % roads.len()], block);
            stage.drain().await;
        }
        assert_eq!(stage.executed(), [blocks[0].0], "{roads:?}: the first");
        assert_eq!(stage.rig.svc.unnamed.waiting().count(), 2, "{roads:?}");
        let last = &blocks[99];
        assert!(!stage.waits(last) && !stage.asks_for(&last.0), "{roads:?}: dropped, and nobody is asked");

        let mut peer = server(&mut stage, &blocks[99..]).await;
        stage.propose(2, last.0, (1, stage.base.0)).await;
        until_imported(&mut stage, &mut peer, last.0).await;
        assert_eq!(stage.executed(), [blocks[0].0, last.0], "{roads:?}");
        assert_eq!(stage.rig.svc.engine.last_voted_view(), 2, "{roads:?}: the vote left");
    }
}

/// An unnamed block of a view beyond the near ones, or below the engine's,
/// is not executed; named by a certificate it is.
#[tokio::test]
async fn only_near_views_run_unnamed_and_a_certificate_runs_any() {
    let mut stage = Stage::at_view_2(1).await;
    assert_eq!(stage.rig.svc.engine.near_views(), 2..=3);
    let below = stage.block_on(&stage.base.1, 1, 7);
    let beyond = stage.block_on(&stage.base.1, 5, 0);
    stage.deliver(&below).await;
    stage.deliver(&beyond).await;
    assert!(stage.executed().is_empty(), "neither");
    assert!(stage.waits(&below) && stage.waits(&beyond));
    stage.certify(2, below.0).await;
    assert_eq!(stage.executed(), [below.0]);
    stage.certify(5, beyond.0).await;
    assert_eq!(stage.executed(), [below.0, beyond.0]);
}

/// A block proposed again after a timeout keeps the view it was built in,
/// below the engine's: the proposal names it and it is executed.
#[tokio::test]
async fn a_block_proposed_again_with_an_older_header_view_is_executed() {
    let mut stage = Stage::at_view_2(8).await;
    let base = (1, stage.base.0);
    stage.time_out(2, base).await;
    stage.time_out(3, base).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    stage.deliver(&block).await;
    assert!(stage.executed().is_empty() && stage.waits(&block), "its view is over");
    stage.propose(4, block.0, base).await;
    assert_eq!(stage.executed(), [block.0]);
    assert_eq!(stage.rig.svc.engine.last_voted_view(), 4);
}

/// Blocks that fail the gate take no place: the true one after them runs
/// at once.
#[tokio::test]
async fn a_block_that_fails_the_gate_takes_no_place() {
    let mut stage = Stage::at_view_2(8).await;
    let base = stage.base.1.clone();
    let foreign = sealed(&stage.rig.keys[2], &stage.schedule, base.hash_slow(), Some(&base), 2, 1);
    let mut wrong_fee = unsealed(&stage.schedule, base.hash_slow(), Some(&base), 2, 2);
    wrong_fee.base_fee_per_gas = Some(1);
    n42_h2_consensus::seal_header(&mut wrong_fee, &stage.rig.keys[0]).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&wrong_fee, &[], &[], None);
    stage.deliver(&foreign).await;
    stage.deliver(&(wrong_fee.hash_slow(), wrong_fee, rlp.into())).await;
    assert!(stage.executed().is_empty() && stage.rig.svc.unnamed.waiting().next().is_none());
    let real = stage.block_on(&base, 2, 0);
    stage.deliver(&real).await;
    assert_eq!(stage.executed(), [real.0]);
}

/// The same where the parent, and with it the rule that fails, comes later:
/// the block waited, and takes no place when its turn would come.
#[tokio::test]
async fn a_block_whose_parent_shows_it_false_takes_no_place() {
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let mut false_child = unsealed(&stage.schedule, parent.0, Some(&parent.1), 3, 0);
    false_child.base_fee_per_gas = Some(1);
    n42_h2_consensus::seal_header(&mut false_child, &stage.rig.keys[0]).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&false_child, &[], &[], None);
    let false_child: Block = (false_child.hash_slow(), false_child, rlp.into());
    stage.deliver(&false_child).await;
    assert!(stage.waits(&false_child), "nothing to check it against yet");
    stage.deliver(&parent).await;
    let child = stage.block_on(&parent.1, 3, 1);
    stage.deliver(&child).await;
    assert_eq!(stage.executed(), [parent.0, child.0]);
}

/// One slot, an unnamed block in it, every waiting place full: a named
/// block is next, whatever else waits.
#[tokio::test]
async fn a_named_block_waits_for_no_more_than_one_execution() {
    let mut stage = Stage::at_view_2(8).await;
    stage.rig.svc.driver.set_spawn_imports(true);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    stage.rig.el.set_behaviour(MockBehaviour { new_payload_gate: Some(Arc::clone(&gate)), ..Default::default() });
    let mut blocks = Vec::new();
    for view in 2..=10 {
        for block in stage.siblings(view, 2) {
            stage.deliver(&block).await;
            blocks.push(block);
        }
    }
    assert_eq!(stage.rig.svc.driver.importing().copied().collect::<Vec<_>>(), [blocks[0].0], "one unnamed block runs");
    assert_eq!(stage.rig.svc.unnamed.waiting().count(), crate::unnamed_gate::WAITING_MAX);
    let named = blocks[1].0;
    stage.propose(2, named, (1, stage.base.0)).await;
    assert!(stage.rig.svc.driver.is_importing(&named), "queued behind the one");
    assert_eq!(blocks.iter().filter(|block| stage.rig.svc.driver.is_importing(&block.0)).count(), 2, "and nothing else is");
    gate.add_permits(2);
    within(async {
        while !stage.rig.svc.imported.contains(&named) {
            tokio::time::sleep(Duration::from_millis(2)).await;
            let mut events = Vec::new();
            stage.rig.svc.drain_own_reports(&mut events).await.expect("reports");
            stage.drain().await;
        }
    })
    .await;
    assert_eq!(stage.executed()[..2], [blocks[0].0, named]);
}

/// After a timeout the next leader's block starts at once.
#[tokio::test]
async fn the_next_leaders_block_after_a_timeout_starts_at_once() {
    let mut stage = Stage::at_view_2(1).await;
    let first = stage.block_on(&stage.base.1, 2, 0);
    stage.deliver(&first).await;
    stage.time_out(2, (1, stage.base.0)).await;
    let next = stage.block_on(&stage.base.1, 3, 0);
    stage.deliver(&next).await;
    assert_eq!(stage.executed(), [first.0, next.0]);
}

/// A view sealed twice is evidence, one pair of it, and nothing more: the
/// vote for the named block leaves.
#[tokio::test]
async fn a_view_sealed_twice_is_kept_as_one_pair_and_the_vote_leaves() {
    let mut stage = Stage::at_view_2(8).await;
    let blocks = stage.siblings(2, 3);
    for block in &blocks {
        stage.deliver(block).await;
    }
    let pairs = stage.rig.svc.seal_pairs();
    assert_eq!(pairs.len(), 1);
    assert_eq!((pairs[0].view, pairs[0].first.hash, pairs[0].second.hash), (2, blocks[0].0, blocks[1].0));
    assert_eq!(pairs[0].second.header, blocks[1].1);
    assert!(pairs[0].first.at <= pairs[0].second.at);
    stage.propose(2, blocks[1].0, (1, stage.base.0)).await;
    assert_eq!(stage.executed(), [blocks[0].0, blocks[1].0]);
    assert_eq!(stage.rig.svc.engine.last_voted_view(), 2);
}

/// A hundred signed proposals of one view: two executions, and the second
/// proposal's block when a certificate names it.
#[tokio::test]
async fn a_hundred_signed_proposals_of_a_view_are_two_executions() {
    let mut stage = Stage::at_view_2(8).await;
    let blocks = stage.siblings(2, 101);
    for block in &blocks {
        stage.deliver(block).await;
    }
    let base = (1, stage.base.0);
    for block in &blocks[1..] {
        stage.propose(2, block.0, base).await;
        stage.deliver(block).await;
    }
    assert_eq!(stage.executed(), [blocks[0].0, blocks[1].0]);
    stage.certify(2, blocks[2].0).await;
    stage.deliver(&blocks[2]).await;
    assert_eq!(stage.executed(), [blocks[0].0, blocks[1].0, blocks[2].0]);
}

/// The signed proposal of a near later view names its block before the
/// engine is there: the second one of that view runs at once.
#[tokio::test]
async fn a_held_proposal_of_a_later_view_names_its_block() {
    let mut stage = Stage::at_view_2(8).await;
    let blocks = stage.siblings(4, 2);
    for block in &blocks {
        stage.deliver(block).await;
    }
    assert_eq!(stage.executed(), [blocks[0].0]);
    stage.propose(4, blocks[1].0, (1, stage.base.0)).await;
    assert_eq!(stage.rig.svc.engine.current_view(), 2, "the proposal is held");
    assert_eq!(stage.executed(), [blocks[0].0, blocks[1].0]);
}

/// A waiting block fetches nothing, its parent neither; named by a
/// certificate its parent is fetched and executed first.
#[tokio::test]
async fn a_waiting_block_fetches_no_parent_until_a_certificate_names_it() {
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let child = stage.block_on(&parent.1, 3, 0);
    let mut peer = server(&mut stage, std::slice::from_ref(&parent)).await;
    stage.deliver(&child).await;
    assert!(stage.waits(&child));
    assert!(!stage.asks_for(&parent.0) && !stage.asks_for(&child.0), "nothing is asked for");
    stage.certify(3, child.0).await;
    until_imported(&mut stage, &mut peer, child.0).await;
    let executed = stage.executed();
    let at = |hash| executed.iter().position(|ran| *ran == hash).expect("executed");
    assert!(at(parent.0) < at(child.0), "{executed:?}");
}

/// An honest chain over a change of leader, every body ahead of its
/// proposal: none waits, each runs before it is proposed and gets its vote.
#[tokio::test]
async fn no_block_of_an_honest_chain_waits() {
    let mut stage = Stage::at_view_2(8).await;
    let mut parent = stage.base.clone();
    for view in 2..=18 {
        let block = stage.block_on(&parent.1, view, 0);
        stage.deliver(&block).await;
        assert_eq!(stage.rig.svc.unnamed.waiting().count(), 0, "view {view}");
        assert_eq!(stage.executed().last(), Some(&block.0), "view {view}: ahead of its proposal");
        stage.propose(view, block.0, (view - 1, parent.0)).await;
        assert_eq!(stage.rig.svc.engine.last_voted_view(), view);
        parent = block;
    }
    assert!(stage.rig.svc.seal_pairs().is_empty());
}

/// The same with one slot and the named parent still in it: the next body
/// stands behind its parent and does not wait here for a name.
#[tokio::test]
async fn the_next_block_does_not_wait_while_its_named_parent_runs() {
    let mut stage = Stage::at_view_2(8).await;
    stage.rig.svc.driver.set_spawn_imports(true);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    stage.rig.el.set_behaviour(MockBehaviour { new_payload_gate: Some(gate), ..Default::default() });
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let child = stage.block_on(&parent.1, 3, 0);
    stage.deliver(&parent).await;
    stage.propose(2, parent.0, (1, stage.base.0)).await;
    stage.deliver(&child).await;
    assert!(!stage.waits(&child) && stage.rig.svc.driver.is_importing(&child.0));
}

/// A chain of a hundred blocks of one view, the last proposed, the bodies
/// from the tip down: a proposal does not name its block's parent.
#[tokio::test]
async fn a_chain_in_one_view_behind_a_proposal_is_two_executions() {
    let mut stage = Stage::at_view_2(8).await;
    let mut chain = vec![stage.block_on(&stage.base.1, 2, 0)];
    while chain.len() < 100 {
        chain.push(stage.block_on(&chain[chain.len() - 1].1, 2, 0));
    }
    stage.propose(2, chain[99].0, (1, stage.base.0)).await;
    for block in chain.iter().rev() {
        stage.deliver(block).await;
    }
    for block in &chain {
        stage.deliver(block).await;
    }
    assert!(stage.executed().len() <= 2, "{} executions", stage.executed().len());
    assert!(chain[..99].iter().all(|block| !stage.asks_for(&block.0)), "no parent is asked for");
}

/// The same chain spread over the views of a tenure, each view's last
/// block proposed: at most two of a view.
#[tokio::test]
async fn a_chain_over_a_tenure_is_two_executions_a_view() {
    let mut stage = Stage::at_view_2(8).await;
    let view_of = |at: usize| 2 + at as u64 * 6 / 100;
    let mut chain = vec![stage.block_on(&stage.base.1, 2, 0)];
    while chain.len() < 100 {
        chain.push(stage.block_on(&chain[chain.len() - 1].1, view_of(chain.len()), 0));
    }
    for view in 2..=7 {
        let last = (0..100).rfind(|at| view_of(*at) == view).expect("a block");
        stage.propose(view, chain[last].0, (1, stage.base.0)).await;
    }
    for _ in 0..2 {
        for block in chain.iter().rev() {
            stage.deliver(block).await;
        }
        for block in &chain {
            stage.deliver(block).await;
        }
    }
    let executed = stage.executed();
    for view in 2..=7 {
        let ran = (0..100).filter(|at| view_of(*at) == view && executed.contains(&chain[*at].0)).count();
        assert!(ran <= 2, "view {view}: {ran}");
    }
}

/// A certificate for the last of ten blocks, none of them here: all ten
/// are fetched and executed.
#[tokio::test]
async fn a_certificate_brings_the_whole_chain_below_it() {
    let mut stage = Stage::at_view_2(8).await;
    let mut chain = vec![stage.block_on(&stage.base.1, 2, 0)];
    while chain.len() < 10 {
        chain.push(stage.block_on(&chain[chain.len() - 1].1, 2 + chain.len() as u64, 0));
    }
    let mut peer = server(&mut stage, &chain).await;
    let tip = chain[9].0;
    stage.certify(11, tip).await;
    until_imported(&mut stage, &mut peer, tip).await;
    assert!(chain.iter().all(|block| stage.rig.svc.imported.contains(&block.0)));
}

/// An honest proposal whose parent this node lacks: its justify names the
/// parent, which is fetched and executed, and the vote leaves.
#[tokio::test]
async fn an_honest_proposal_brings_its_missing_parent_and_gets_its_vote() {
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let block = stage.block_on(&parent.1, 3, 0);
    let mut peer = server(&mut stage, std::slice::from_ref(&parent)).await;
    stage.deliver(&block).await;
    assert!(!stage.asks_for(&parent.0));
    stage.propose(3, block.0, (2, parent.0)).await;
    until_imported(&mut stage, &mut peer, block.0).await;
    assert!(stage.executed().contains(&parent.0));
    assert_eq!(stage.rig.svc.engine.last_voted_view(), 3);
}

/// The same for a block proposed again after a timeout.
#[tokio::test]
async fn a_block_proposed_again_brings_its_missing_parent() {
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let block = stage.block_on(&parent.1, 3, 0);
    let mut peer = server(&mut stage, std::slice::from_ref(&parent)).await;
    stage.time_out(4, (1, stage.base.0)).await;
    stage.deliver(&block).await;
    stage.propose(5, block.0, (2, parent.0)).await;
    until_imported(&mut stage, &mut peer, block.0).await;
    assert!(stage.executed().contains(&parent.0));
    assert_eq!(stage.rig.svc.engine.last_voted_view(), 5);
}

/// A true certificate that moves nothing is checked before the engine sees it
/// and never by the engine: it names its block all the same.
#[tokio::test]
async fn a_certificate_the_engine_has_no_use_for_names_its_block() {
    let mut stage = Stage::at_view_2(8).await;
    stage.certify(5, B256::repeat_byte(0x55)).await;
    let block = stage.block_on(&stage.base.1, 3, 0);
    stage.deliver(&block).await;
    assert!(stage.waits(&block), "its view is over");
    let signature = stage.rig.keys[1].sign_h2_v4(&timeout_signing_message(ID, 6));
    let timeout = H2Timeout { view: 6, high_qc: stage.qc(3, block.0), sender: 1, signature, high_tc: None };
    stage.checked_message(H2Message::Timeout(timeout)).await;
    assert_eq!(stage.rig.svc.engine.locked_qc().view, 5, "the lock is above it");
    stage.drain().await;
    assert_eq!(stage.executed(), [block.0]);
}

/// Off Profile 1 the rule is off: siblings run as they did.
#[tokio::test]
async fn off_profile1_nothing_waits_here() {
    let mut rig = node(4, ME, None).await;
    for number in 1..=3 {
        let (hash, header, rlp) = block(number, B256::repeat_byte(number as u8));
        assert!(rig.svc.takes_body(hash, &header, &rlp, None) && rig.svc.may_execute(hash));
        assert!(rig.svc.may_fetch(&hash) && rig.svc.may_fetch_parent(&header.parent_hash));
    }
    assert!(rig.svc.unnamed.waiting().next().is_none() && rig.svc.seal_pairs().is_empty());
}

/// Unnamed blocks push no named body out of the store or the driver.
#[tokio::test]
async fn unnamed_blocks_take_no_room_from_the_named() {
    let mut stage = Stage::at_view_2(16).await;
    let mut named = vec![stage.block_on(&stage.base.1, 2, 0)];
    for view in 2..2 + remembered_bodies() as u64 {
        let block = named[named.len() - 1].clone();
        let parent = stage.rig.svc.block_headers[&block.1.parent_hash].clone();
        stage.deliver(&block).await;
        stage.propose(view, block.0, (view - 1, parent.hash_slow())).await;
        named.push(stage.block_on(&block.1, view + 1, 0));
    }
    named.pop();
    let tip = named[named.len() - 1].1.clone();
    let first = named.len() as u64 + 2;
    let unnamed: Vec<Block> = (first..first + 12).map(|view| stage.block_on(&tip, view, 9)).collect();
    for block in &unnamed {
        stage.deliver(block).await;
    }
    assert!(unnamed.iter().filter(|block| stage.executed().contains(&block.0)).count() > 8, "they ran");
    for block in &named {
        assert!(stage.rig.svc.body_store.contains_key(&block.0), "block {}", block.1.number);
        assert!(stage.rig.svc.driver.has_payload(&block.0) || n42_h2_execution::body_once());
    }
    assert!(stage.rig.svc.body_store.len() <= remembered_bodies() + n42_h2_execution::spare::SPARE_BODIES);
}

/// Whether the service holds anything of `hash`.
fn holds(stage: &Stage, hash: &B256) -> bool {
    let svc = &stage.rig.svc;
    svc.unnamed.is_waiting(hash)
        || svc.body_is_here(hash)
        || svc.block_headers.contains_key(hash)
        || svc.compact_bodies.contains_key(hash)
        || svc.imported.contains(hash)
}

/// `block` with transactions its header does not have: the same hash.
fn other_body(block: &Block) -> Block {
    let txs = [alloy_primitives::Bytes::from(vec![0x02, 0xc0])];
    (block.0, block.1.clone(), n42_h2_net::encode_block_rlp_raw(&block.1, &txs, &[], None).into())
}

/// `block` with a reward its header does not have: the same hash and the same
/// transactions.
fn other_rewards(block: &Block) -> Block {
    let rewards = [(Address::repeat_byte(9), alloy_primitives::U256::from(1_000_000_000u64))];
    (block.0, block.1.clone(), n42_h2_net::encode_block_rlp_raw(&block.1, &[], &rewards, None).into())
}

/// A wrong copy takes neither the view's place nor a waiting one from the
/// true body that comes after it, on any road; a second wrong one after the
/// true body does not replace it.
#[tokio::test]
async fn a_wrong_copy_keeps_nothing_from_the_true_body() {
    for road in ROADS {
        let mut stage = Stage::at_view_2(8).await;
        let blocks = stage.siblings(2, 2);
        for block in &blocks {
            for copy in [other_body(block), block.clone(), other_body(block)] {
                stage.arrive(road, &copy);
                stage.drain().await;
            }
        }
        assert_eq!(stage.executed(), [blocks[0].0], "{road:?}");
        assert_eq!(stage.rig.svc.body_store[&blocks[0].0][..], blocks[0].2[..], "{road:?}");
        let waiting = stage.rig.svc.unnamed.waiting().next().expect("the second waits");
        assert_eq!((waiting.hash, &waiting.rlp), (blocks[1].0, &blocks[1].2), "{road:?}");
    }
}

/// A certified block of which a wrong copy came first, and the true one after
/// it, with and without a sibling executed at its height: it is executed once
/// it is named, and its child after it.
#[tokio::test]
async fn a_certified_block_is_not_lost_to_a_wrong_copy() {
    for sibling in [false, true] {
        let mut stage = Stage::at_view_2(8).await;
        let first = stage.block_on(&stage.base.1, 2, 0);
        let block = stage.block_on(&stage.base.1, if sibling { 2 } else { 1 }, 1);
        let child = stage.block_on(&block.1, 3, 0);
        if sibling {
            stage.deliver(&first).await;
        }
        stage.deliver(&other_body(&block)).await;
        assert!(!holds(&stage, &block.0), "sibling {sibling}");
        stage.deliver(&block).await;
        assert!(stage.waits(&block), "sibling {sibling}");
        stage.certify(2, block.0).await;
        stage.deliver(&child).await;
        stage.propose(3, child.0, (2, block.0)).await;
        assert!(stage.rig.svc.imported.contains(&block.0), "sibling {sibling}");
        assert_eq!(stage.rig.svc.engine.last_voted_view(), 3, "sibling {sibling}");
    }
}

/// Runs `stage` and `peers` until `done` or for `time`; how often each peer
/// was asked for a block by hash.
async fn drive(
    stage: &mut Stage,
    peers: &mut [&mut Rig],
    time: Duration,
    mut done: impl FnMut(&Stage, &[usize]) -> bool,
) -> Vec<usize> {
    let mut asked = vec![0; peers.len()];
    let end = std::time::Instant::now() + time;
    while std::time::Instant::now() < end && !done(stage, &asked) {
        for (at, peer) in peers.iter_mut().enumerate() {
            let next = tokio::time::timeout(Duration::from_millis(3), peer.svc.transport.next_event()).await;
            if let Ok(Some(event)) = next {
                asked[at] += usize::from(matches!(event, TransportEvent::BlockRequest { .. }));
                peer.svc.handle_transport_event(event).expect("handled");
            }
            within(peer.svc.drain_outputs(&mut Vec::new())).await.expect("drained");
        }
        let next = tokio::time::timeout(Duration::from_millis(3), stage.rig.svc.transport.next_event()).await;
        if let Ok(Some(event)) = next {
            stage.rig.svc.handle_transport_event(event).expect("handled");
        }
        stage.drain().await;
    }
    asked
}

/// A peer answers every ask for a certified block with a wrong copy: the
/// asking goes on, and the next peer's true copy is executed.
#[tokio::test]
async fn the_asking_goes_on_past_a_peer_that_sends_wrong_copies() {
    let mut stage = Stage::at_view_2(8).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let mut wrong = server(&mut stage, &[other_body(&block)]).await;
    stage.certify(2, block.0).await;
    let asked = Box::pin(drive(&mut stage, &mut [&mut wrong], Duration::from_secs(20), |_, asked| asked[0] >= 2)).await;
    assert_eq!(asked, [2], "also while the pull its wrong height started runs");
    assert!(stage.executed().is_empty() && !holds(&stage, &block.0));
    let mut right = server(&mut stage, std::slice::from_ref(&block)).await;
    Box::pin(drive(&mut stage, &mut [&mut wrong, &mut right], Duration::from_secs(20), |stage, _| {
        stage.rig.svc.imported.contains(&block.0)
    }))
    .await;
    assert_eq!(stage.executed(), [block.0]);
}

/// The sender of a wrong copy is left out of the next ask when there is
/// another peer.
#[tokio::test]
async fn another_peer_than_the_sender_of_a_wrong_copy_is_asked() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let mut wrong = server(&mut stage, &[]).await;
    let mut other = server(&mut stage, &[]).await;
    let from = *wrong.svc.transport.local_peer_id();
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    let event = TransportEvent::BlockPushed { peer: from, chunk: chunk(&other_body(&block).2) };
    stage.rig.svc.handle_transport_event(event).expect("handled");
    let asked =
        Box::pin(drive(&mut stage, &mut [&mut wrong, &mut other], Duration::from_millis(500), |_, _| false)).await;
    assert_eq!(asked, [0, 1], "the other one");
    let asked =
        Box::pin(drive(&mut stage, &mut [&mut wrong, &mut other], Duration::from_secs(10), |_, asked| asked[0] > 0)).await;
    assert_eq!(asked[0], 1, "one that passed it on may have the true one later");
}

#[tokio::test]
async fn the_only_peer_is_asked_whatever_it_sent() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let mut wrong = server(&mut stage, &[]).await;
    let from = *wrong.svc.transport.local_peer_id();
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    let event = TransportEvent::BlockPushed { peer: from, chunk: chunk(&other_body(&block).2) };
    stage.rig.svc.handle_transport_event(event).expect("handled");
    let asked = Box::pin(drive(&mut stage, &mut [&mut wrong], Duration::from_millis(500), |_, asked| asked[0] > 0)).await;
    assert_eq!(asked, [1], "there is no other");
}

/// A running pull puts an ask off, not for good.
#[tokio::test]
async fn a_running_pull_puts_the_asking_off_and_does_not_end_it() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let mut peer = server(&mut stage, &[]).await;
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    stage.rig.svc.engine.take_newly_certified();
    let now = std::time::Instant::now();
    for (due, asks) in [(Duration::ZERO, 0), (crate::unnamed_gate::WANTED_PAUSE_MAX, 1)] {
        stage.rig.svc.unnamed.end_want(&block.0);
        stage.rig.svc.unnamed.want(block.0, now - due, BODY_REQUEST_INTERVAL, true);
        super::net_tests::catching_up(&mut stage.rig, PeerId::random(), 2, 9);
        let asked = Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_millis(400), |stage, _| {
            assert!(stage.rig.svc.catch_up.is_some(), "the pull runs");
            false
        }))
        .await;
        assert_eq!(asked, [asks], "due for {due:?}");
        assert!(stage.rig.svc.next_unnamed_wake().is_some_and(|at| at > now), "the loop wakes for it");
    }
}

fn qc_for(stage: &Stage, view: u64, block: B256) -> n42_h2_primitives::consensus::QuorumCertificate {
    wire_bridge::qc_to_engine(&stage.qc(view, block), 4, "test").expect("a QC")
}

/// A named block's copy the execution layer refused: another is asked for
/// when the copy was a wrong one, or is gone, and not when it was the block's
/// own, which every other copy would be too.
#[tokio::test]
async fn a_refused_wrong_copy_of_a_named_block_is_asked_for_again() {
    for (copy, again) in [(Some(true), true), (None, true), (Some(false), false)] {
        let mut stage = Box::pin(Stage::at_view_2(8)).await;
        let block = stage.block_on(&stage.base.1, 2, 0);
        stage.deliver(&block).await;
        stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
        stage.drain().await;
        let wrong_one = other_body(&block);
        stage.rig.svc.imported.clear();
        stage.rig.svc.body_store.remove(&block.0);
        if let Some(is_wrong) = copy {
            stage.rig.svc.remember_body(block.0, if is_wrong { wrong_one.2 } else { block.2.clone() });
        }
        let action = DriverAction::Rejected { block_hash: block.0, reason: "transactions root mismatch".into() };
        stage.rig.svc.apply_driver_action(action, &mut Vec::new()).expect("applied");
        assert!(!holds(&stage, &block.0) || stage.rig.svc.block_headers.contains_key(&block.0));
        assert_eq!(stage.rig.svc.unnamed.wanted().contains(&block.0), again, "{copy:?}");
    }
}

/// The asking for a certified block ends with a commit at its height, and for
/// a proposed one it goes on like for a certified one.
#[tokio::test]
async fn the_asking_ends_with_a_commit_at_the_height() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let _peer = server(&mut stage, &[]).await;
    stage.propose(2, block.0, (1, stage.base.0)).await;
    assert!(stage.rig.svc.unnamed.wanted().contains(&block.0), "named by its proposal");
    stage.rig.svc.remember_block(block.0, &block.1);
    stage.rig.svc.committed_height = Some(1);
    stage.drain().await;
    assert!(stage.rig.svc.unnamed.wanted().contains(&block.0));
    stage.rig.svc.committed_height = Some(2);
    stage.drain().await;
    assert!(!stage.rig.svc.unnamed.wanted().contains(&block.0));
}

/// Four executed blocks of earlier views on another branch, higher than the
/// next real blocks, hold up neither those blocks' fetch and execution nor
/// the vote and the commit.
#[tokio::test]
async fn a_higher_branch_of_earlier_views_holds_up_no_block_vote_or_commit() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    // As a real layer: no verdict on a block whose parent it has not run.
    stage.rig.el.set_behaviour(MockBehaviour { needs_parent_result: true, ..Default::default() });
    stage.rig.el.note_executed(stage.base.0);
    let side = chain_of(&stage, 4, false);
    for block in &side {
        stage.deliver(block).await;
        let named = qc_for(&stage, block.1.number, block.0);
        stage.rig.svc.engine.name_certified(&named);
        stage.drain().await;
        assert!(stage.rig.svc.imported.contains(&block.0), "block {}", block.1.number);
    }
    assert_eq!(stage.rig.svc.imported_height, Some(5));
    let base = (1, stage.base.0);
    stage.time_out(9, base).await;

    let two = stage.block_on(&stage.base.1, 10, 0);
    let three = stage.block_on(&two.1, 11, 0);
    // The second one's proposal comes first here: its parent is fetched.
    let mut peer = server(&mut stage, &[two.clone(), three.clone()]).await;
    stage.propose(11, three.0, (10, two.0)).await;
    until_imported(&mut stage, &mut peer, three.0).await;
    stage.drain().await;
    assert!(stage.executed().contains(&two.0));
    assert_eq!(stage.rig.svc.engine.last_voted_view(), 11);
    stage.decide(11, three.0).await;
    assert_eq!(stage.rig.svc.committed_height, Some(3));
    assert!(stage.rig.svc.safety_halt().is_none());
}

/// `count` blocks on the base, one a view from view 2 on; each embeds the
/// commit certificate of its parent when `committed`.
fn chain_of(stage: &Stage, count: u64, committed: bool) -> Vec<Block> {
    let mut chain: Vec<Block> = Vec::new();
    for view in 2..2 + count {
        let parent = chain.last().unwrap_or(&stage.base).clone();
        let mut header = unsealed(&stage.schedule, parent.0, Some(&parent.1), view, 0);
        if committed {
            let qc = super::net_tests::header_qc(&stage.rig.svc, &stage.rig.keys, &[0, 1, 2], view - 1, parent.0, parent.0);
            header.extra_data = n42_h2_consensus::HeaderExtra::with_committed_qc(view, qc).encode();
        }
        let key = &stage.rig.keys[schedule_index(&stage.schedule, view)];
        n42_h2_consensus::seal_header(&mut header, key).expect("seal");
        let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
        chain.push((header.hash_slow(), header, rlp.into()));
    }
    chain
}

/// `count` blocks behind, one certificate for the last, no proposal after it:
/// the member gets there. Of the blocks the peer has committed all but the
/// last (they come by range), some (the rest by hash) or none. With `stuck`
/// the blocks come one by one, and the execution layer has no verdict on any
/// for that long first.
/// Returns how often the peer was asked by hash, until then and in all.
async fn behind(count: u64, committed: u64, stuck: Duration) -> [usize; 2] {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let chain = chain_of(&stage, count, true);
    let mut peer = Box::pin(node(4, 0, None)).await;
    for block in std::iter::once(&stage.base).chain(&chain) {
        peer.el.hold_block(n42_h2_execution::ChainBlock {
            header: block.1.clone(),
            transactions: Vec::new(),
            withdrawals: None,
        });
    }
    peer.svc.committed_height = Some(1 + committed);
    peer.svc.transport.set_advertised_height(1 + committed);
    stage.rig.svc.transport.dial(peer.addr.clone()).expect("dial");
    let tip = chain[count as usize - 1].0;
    if stuck.is_zero() {
        stage.certify(count + 1, tip).await;
    } else {
        stage.rig.el.set_behaviour(MockBehaviour { new_payload_error: Some("no verdict".into()), ..Default::default() });
        for (view, block) in (2..).zip(&chain) {
            stage.certify(view, block.0).await;
            stage.deliver(block).await;
        }
    }
    let while_stuck = Box::pin(drive(&mut stage, &mut [&mut peer], stuck, |_, _| false)).await[0];
    stage.rig.el.set_behaviour(MockBehaviour::default());
    let asked = Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_secs(60), |stage, _| {
        stage.rig.svc.imported.contains(&tip)
    }))
    .await;
    let executed = stage.executed();
    println!("committed {committed}: {} executed, {while_stuck} + {} asked for by hash", executed.len(), asked[0]);
    assert!(stage.rig.svc.imported.contains(&tip), "committed {committed}: {} executed", executed.len());
    assert!(chain.iter().all(|block| executed.contains(&block.0)));
    [while_stuck, while_stuck + asked[0]]
}

#[tokio::test]
async fn a_gap_over_sixteen_closes_by_the_range_road() {
    behind(40, 39, Duration::ZERO).await;
}

#[tokio::test]
async fn a_gap_half_committed_closes_by_both_roads() {
    behind(40, 20, Duration::ZERO).await;
}

#[tokio::test]
async fn a_gap_nothing_of_which_is_committed_closes_by_hash() {
    behind(40, 0, Duration::ZERO).await;
}

/// No range is served: down to the tip by the parents' hashes, then up again
/// with the bodies that did not stay, so each body is asked for twice at most.
#[tokio::test]
async fn a_hundred_blocks_nobody_serves_by_range_come_by_hash() {
    let [_, asked] = behind(100, 0, Duration::ZERO).await;
    assert!(asked <= 200, "{asked}");
}

/// The bodies above a block without a verdict do not push each other out and
/// in again.
#[tokio::test]
async fn above_a_block_without_a_verdict_no_body_is_asked_for_again_and_again() {
    let [stuck, _] = behind(40, 0, Duration::from_secs(12)).await;
    assert!(stuck <= 16, "{stuck}");
}

/// The certified parent of a proposed block is asked for again after its
/// asking was given up, also when other blocks stand at its height.
#[tokio::test]
async fn a_certified_parent_given_up_is_asked_for_with_its_child() {
    for side_chain in [false, true] {
        let mut stage = Box::pin(Stage::at_view_2(8)).await;
        let mut side = stage.base.clone();
        for view in 2..=if side_chain { 5 } else { 1 } {
            side = stage.block_on(&side.1, view, 77);
            stage.deliver(&side).await;
        }
        let parent = stage.block_on(&stage.base.1, 2, 0);
        let child = stage.block_on(&parent.1, 3, 0);
        let mut peer = server(&mut stage, std::slice::from_ref(&parent)).await;
        stage.certify(2, parent.0).await;
        // As when the list of wishes was full.
        stage.rig.svc.unnamed.end_want(&parent.0);
        stage.rig.svc.awaiting_bodies.clear();
        stage.rig.svc.body_requested_at.clear();
        stage.deliver(&child).await;
        stage.propose(3, child.0, (2, parent.0)).await;
        Box::pin(until_imported(&mut stage, &mut peer, parent.0)).await;
    }
}

/// The last gate before the driver: a body that got into the queue of the
/// ready ones without a name, whatever road put it there, is not executed.
#[tokio::test]
async fn a_queued_block_without_a_name_is_not_executed() {
    let mut stage = Stage::at_view_2(8).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let svc = &mut stage.rig.svc;
    svc.remember_block(block.0, &block.1);
    svc.remember_body(block.0, block.2.clone());
    let decoded = svc.decode_body(&block.2).expect("decodes");
    svc.driver.cache_payload(block.0, decoded.execution_data());
    svc.import_eagerly(block.0);
    stage.drain().await;
    assert!(stage.executed().is_empty());
    stage.propose(2, block.0, (1, stage.base.0)).await;
    assert_eq!(stage.executed(), [block.0]);
}

/// Ahead of its name a block runs only on a parent whose header is held, to
/// check it against, and which is imported or on its way.
#[tokio::test]
async fn an_unnamed_block_waits_for_its_parents_header_and_its_import() {
    // The parent is imported, its header is not here (a restart).
    let mut stage = Stage::at_view_2(8).await;
    let base = stage.base.clone();
    stage.rig.svc.block_headers.remove(&base.0);
    let child = stage.block_on(&base.1, 2, 0);
    stage.deliver(&child).await;
    assert!(stage.waits(&child) && stage.executed().is_empty());
    stage.propose(2, child.0, (1, base.0)).await;
    assert_eq!(stage.executed(), [child.0], "its proposal runs it");

    // The header is here, the parent is not.
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let child = stage.block_on(&parent.1, 3, 0);
    stage.rig.svc.remember_block(parent.0, &parent.1);
    stage.deliver(&child).await;
    assert!(stage.waits(&child) && stage.executed().is_empty());
    stage.deliver(&parent).await;
    // One import a drain.
    stage.drain().await;
    assert_eq!(stage.executed(), [parent.0, child.0]);
}

/// A proposal of a view beyond the near ones names its block when the view
/// comes near, not before.
#[tokio::test]
async fn a_proposal_beyond_the_near_views_names_nothing_yet() {
    let mut stage = Stage::at_view_2(1).await;
    assert_eq!(stage.rig.svc.engine.near_views(), 2..=3);
    let block = stage.block_on(&stage.base.1, 5, 0);
    stage.deliver(&block).await;
    stage.propose(5, block.0, (1, stage.base.0)).await;
    assert!(stage.executed().is_empty() && stage.waits(&block));
    assert_eq!(stage.rig.svc.engine.block_name(&block.0), None);
    stage.time_out(3, (1, stage.base.0)).await;
    assert_eq!(stage.executed(), [block.0], "view 5 is near");
}

/// A proposal that comes up to eight views late names its block, one later
/// than that does not, nor does one whose signature nobody checked.
#[tokio::test]
async fn a_late_proposal_names_within_eight_views_and_only_with_a_checked_signature() {
    for (over, checked, named) in [(8, true, true), (9, true, false), (1, false, false)] {
        let mut stage = Stage::at_view_2(8).await;
        stage.certify(1 + over, B256::repeat_byte(0x55)).await;
        assert_eq!(stage.rig.svc.engine.current_view(), 2 + over);
        let block = stage.block_on(&stage.base.1, 2, 0);
        let base = (1, stage.base.0);
        if checked {
            let proposal = stage.proposal(2, block.0, base, 0);
            stage.checked_message(proposal).await;
        } else {
            let H2Message::Proposal(mut proposal) = stage.proposal(2, block.0, base, 1) else { unreachable!() };
            proposal.proposer = 0;
            stage.message(H2Message::Proposal(proposal)).await;
        }
        assert_eq!(stage.rig.svc.engine.block_name(&block.0).is_some(), named, "{over} views late, checked {checked}");
    }
}

/// Only its leader's proposal names a block for a later view: another
/// member's, truly signed, names nothing while it is held or after.
#[tokio::test]
async fn a_held_proposal_of_another_member_names_nothing() {
    let mut stage = Stage::at_view_2(8).await;
    let blocks = stage.siblings(4, 2);
    for block in &blocks {
        stage.deliver(block).await;
    }
    let base = (1, stage.base.0);
    let foreign = stage.proposal(4, blocks[1].0, base, 1);
    stage.message(foreign).await;
    assert_eq!(stage.rig.svc.engine.block_name(&blocks[1].0), None);
    assert_eq!(stage.executed(), [blocks[0].0]);
}

/// A Profile-1 node enforces the anchors of a pull whatever it was told
/// before its rules: pulled blocks are executed without a name.
#[tokio::test]
async fn profile_1_forces_the_anchor_mode() {
    for (profile1, mode) in [(true, SyncAnchorMode::Enforce), (false, SyncAnchorMode::Observe)] {
        let rig = node(4, ME, None).await;
        let rules = if profile1 {
            n42_h2_consensus::HeaderRules::profile1(GAS_LIMIT, n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES, None)
        } else {
            n42_h2_consensus::HeaderRules::default()
        };
        let svc = rig.svc.with_sync_anchor_mode(SyncAnchorMode::Observe).with_header_rules(rules);
        assert_eq!(svc.sync_anchor_mode, mode);
    }
}

/// The driver misses the body of a block nobody named: nobody is asked for it.
#[tokio::test]
async fn an_unnamed_blocks_missing_body_is_not_asked_for() {
    for named in [false, true] {
        let mut stage = Stage::at_view_2(8).await;
        let block = stage.block_on(&stage.base.1, 2, 0);
        let _peer = server(&mut stage, &[]).await;
        if named {
            stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
        }
        let missing = DriverAction::PayloadMissing { block_hash: block.0 };
        stage.rig.svc.apply_driver_action(missing, &mut Vec::new()).expect("applied");
        assert_eq!(stage.asks_for(&block.0), named);
    }
}

/// A block waited because its parent's header was not here to check it
/// against: named, it is checked before it is stored.
#[tokio::test]
async fn a_waiting_block_is_checked_against_its_parent_when_it_is_named() {
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let mut header = unsealed(&stage.schedule, parent.0, Some(&parent.1), 3, 0);
    header.base_fee_per_gas = Some(1);
    n42_h2_consensus::seal_header(&mut header, &stage.rig.keys[0]).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    let child: Block = (header.hash_slow(), header, rlp.into());
    stage.deliver(&child).await;
    assert!(stage.waits(&child));
    stage.rig.svc.remember_block(parent.0, &parent.1);
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 3, child.0));
    stage.drain().await;
    assert!(!holds(&stage, &child.0) && !stage.executed().contains(&child.0));
}

/// A proposed block held far above the tip asks for no parent: a proposal
/// does not name it. With a certificate for the parent it does.
#[tokio::test]
async fn a_held_block_only_a_proposal_names_asks_for_no_parent() {
    let mut stage = Stage::at_view_2(8).await;
    let one = stage.block_on(&stage.base.1, 2, 0);
    let two = stage.block_on(&one.1, 2, 0);
    let three = stage.block_on(&two.1, 2, 0);
    let _peer = server(&mut stage, &[]).await;
    stage.propose(2, three.0, (1, stage.base.0)).await;
    stage.deliver(&three).await;
    assert!(stage.rig.svc.held_bodies.contains(&three.0));
    stage.drain().await;
    assert!(!stage.asks_for(&two.0));
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, two.0));
    stage.drain().await;
    assert!(stage.asks_for(&two.0));
}

/// How often `hash` was handed to the execution layer.
fn executions(stage: &Stage, hash: B256) -> usize {
    let is_it = |call: &ElCall| matches!(call, ElCall::NewPayload(h) | ElCall::NewPayloadBody(h) if *h == hash);
    stage.rig.el.calls().iter().filter(|call| is_it(call)).count()
}

/// A certified block this node's layer finds invalid, its own transactions:
/// it is fetched once more when the certificate names it, and never again,
/// whatever wrong copy, child or certificate comes. Seconds long: the list of
/// open blocks is looked through at every drain, not at the refusal.
#[tokio::test]
async fn a_certified_block_refused_with_its_own_body_is_not_fetched_again() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let mut peer = server(&mut stage, std::slice::from_ref(&block)).await;
    let invalid = alloy_rpc_types_engine::PayloadStatusEnum::Invalid { validation_error: "bad state root".into() };
    stage.rig.el.set_behaviour(MockBehaviour { new_payload_status: invalid, ..Default::default() });
    stage.deliver(&block).await;
    assert_eq!(executions(&stage, block.0), 1, "the unnamed one of its view");
    stage.certify(2, block.0).await;
    let asked = Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_secs(5), |_, _| false)).await;
    assert!(asked[0] <= 1 && executions(&stage, block.0) <= 2, "{asked:?}, {}", executions(&stage, block.0));

    let before = executions(&stage, block.0);
    stage.deliver(&other_body(&block)).await;
    stage.certify(3, block.0).await;
    let child = stage.block_on(&block.1, 3, 0);
    stage.rig.svc.remember_block(child.0, &child.1);
    stage.rig.svc.name_ancestors(child.0);
    let asked = Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_secs(3), |_, _| false)).await;
    assert_eq!((asked[0], executions(&stage, block.0)), (0, before));
    assert!(!stage.rig.svc.unnamed.wanted().contains(&block.0));
}

/// An import dropped before its execution is no verdict: the block is brought.
#[tokio::test]
async fn a_certified_block_whose_import_was_dropped_is_still_brought() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let mut peer = server(&mut stage, std::slice::from_ref(&block)).await;
    stage.rig.svc.remember_block(block.0, &block.1);
    stage.rig.svc.remember_body(block.0, block.2.clone());
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    let reason = n42_h2_execution::HELD_IMPORT_DROPPED.to_owned();
    let action = DriverAction::Rejected { block_hash: block.0, reason };
    stage.rig.svc.apply_driver_action(action, &mut Vec::new()).expect("applied");
    let time = Duration::from_secs(10);
    Box::pin(drive(&mut stage, &mut [&mut peer], time, |stage, _| stage.rig.svc.imported.contains(&block.0))).await;
    assert!(stage.rig.svc.imported.contains(&block.0));
}

/// `block`'s header over `count` one-byte transactions.
fn many_transactions(block: &Block, count: usize) -> Block {
    let txs = vec![alloy_primitives::Bytes::from_static(&[2]); count];
    (block.0, block.1.clone(), n42_h2_net::encode_block_rlp_raw(&block.1, &txs, &[], None).into())
}

/// The transactions are hashed only for a block that could be stored: not for
/// one imported and gone from the store, of a view long over or far ahead, or
/// of a view whose waiting places are taken. Counted, not timed.
#[tokio::test]
async fn a_body_nothing_can_come_of_is_dropped_before_its_transactions_are_hashed() {
    let mut stage = Stage::at_view_2(8).await;
    let imported = stage.block_on(&stage.base.1, 2, 0);
    stage.deliver(&imported).await;
    stage.rig.svc.body_store.remove(&imported.0);
    let waiting = stage.siblings(3, 4);
    for block in &waiting[..3] {
        stage.deliver(block).await;
    }
    let last_near = *stage.rig.svc.engine.near_views().end();
    let far = stage.block_on(&stage.base.1, last_near + crate::unnamed_gate::WAITING_AHEAD + 1, 0);
    let hashed = stage.rig.svc.bodies_hashed.get();
    for block in [&imported, &waiting[3], &far] {
        for road in ROADS {
            stage.arrive(road, &many_transactions(block, 100));
            stage.arrive(road, block);
        }
        stage.drain().await;
        assert!(!stage.rig.svc.body_store.contains_key(&block.0) && !stage.waits(block));
    }
    assert_eq!(stage.rig.svc.bodies_hashed.get(), hashed);
    // One that could wait is still looked at.
    let reach = stage.block_on(&stage.base.1, last_near + crate::unnamed_gate::WAITING_AHEAD, 0);
    stage.deliver(&many_transactions(&reach, 100)).await;
    assert_eq!(stage.rig.svc.bodies_hashed.get(), hashed + 1);
    assert!(!stage.waits(&reach));
    stage.deliver(&reach).await;
    assert!(stage.waits(&reach));

    // Dropped unhashed, and brought all the same once it is named.
    let mut peer = server(&mut stage, &waiting[3..]).await;
    stage.certify(3, waiting[3].0).await;
    until_imported(&mut stage, &mut peer, waiting[3].0).await;
}

/// A block of a view long over, certified: its body is taken however late.
#[tokio::test]
async fn a_named_block_of_a_view_long_over_is_still_taken() {
    let mut stage = Stage::at_view_2(8).await;
    let old = stage.block_on(&stage.base.1, 2, 0);
    stage.certify(60, B256::repeat_byte(0x55)).await;
    stage.deliver(&old).await;
    assert!(stage.executed().is_empty() && !stage.waits(&old));
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, old.0));
    stage.deliver(&old).await;
    assert_eq!(stage.executed(), [old.0]);
}

/// Settling says whether something moved, a block that only left the wait
/// too, and says so once.
#[tokio::test]
async fn settling_tells_once_that_a_block_left_the_wait() {
    let mut stage = Stage::at_view_2(8).await;
    let parent = stage.block_on(&stage.base.1, 2, 0);
    let mut header = unsealed(&stage.schedule, parent.0, Some(&parent.1), 3, 0);
    header.base_fee_per_gas = Some(1);
    n42_h2_consensus::seal_header(&mut header, &stage.rig.keys[0]).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    let child: Block = (header.hash_slow(), header, rlp.into());
    stage.deliver(&child).await;
    assert!(stage.waits(&child));
    let mut events = Vec::new();
    assert!(!stage.rig.svc.settle_unnamed(&mut events).await, "nothing to do");
    stage.rig.svc.remember_block(parent.0, &parent.1);
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 3, child.0));
    assert!(stage.rig.svc.settle_unnamed(&mut events).await, "refused by its parent, it left");
    assert!(!stage.waits(&child) && stage.rig.svc.ready_bodies.is_empty());
    assert!(!stage.rig.svc.settle_unnamed(&mut events).await, "and that was all");
}

/// What a certificate names starts in the drain that finds it, its child in
/// the next one: the loop does not wait in between, with nothing else to wake it.
#[tokio::test]
async fn blocks_named_while_they_wait_run_one_after_another() {
    let mut stage = Stage::at_view_2(8).await;
    let [first, parent] = &stage.siblings(2, 2)[..] else { unreachable!("two") };
    let child = stage.block_on(&parent.1, 3, 0);
    stage.deliver(first).await;
    stage.deliver(&child).await;
    stage.deliver(parent).await;
    assert!(stage.waits(parent) && stage.waits(&child));
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 3, child.0));
    stage.drain().await;
    assert_eq!(stage.executed(), [first.0, parent.0]);
    assert!(steps_for(&mut stage.rig, Duration::from_millis(600), |rig| rig.svc.imported.contains(&child.0)).await < 10);
    assert_eq!(stage.executed(), [first.0, parent.0, child.0]);
}

/// Steps with no event from outside, until `done` or for `time`; how many.
async fn steps_for(rig: &mut Rig, time: Duration, done: impl Fn(&Rig) -> bool) -> usize {
    let end = tokio::time::Instant::now() + time;
    let mut steps = 0;
    while !done(rig)
        && let Ok(step) = tokio::time::timeout_at(end, rig.svc.step()).await
    {
        step.expect("a step");
        steps += 1;
    }
    steps
}

/// A block that is asked to run and that no message has named is not run: the
/// ask is no run of this drain and leaves nothing that keeps the loop awake.
/// The naming starts the block, in the same drain too.
#[tokio::test]
async fn a_block_held_back_for_its_name_lets_the_loop_sleep_and_runs_when_named() {
    for same_drain in [true, false] {
        let mut stage = Stage::at_view_2(8).await;
        let [first, block] = &stage.siblings(2, 2)[..] else { unreachable!("two") };
        stage.deliver(first).await;
        stage.deliver(block).await;
        assert!(stage.waits(block));
        let (mut ran, mut events) = (DrainRan::new(stage.rig.svc.driver.imports_awaited()), Vec::new());
        stage.rig.svc.ready_bodies.push(block.0);
        assert!(!within(stage.rig.svc.drain_unwoken(&mut ran, &mut events)).await.expect("a round"), "nothing moved");
        assert!(ran.blocks.is_empty() && stage.rig.svc.ready_bodies.is_empty() && stage.waits(block));
        if !same_drain {
            stage.rig.svc.ready_bodies.push(block.0);
            let steps = steps_for(&mut stage.rig, Duration::from_millis(600), |_| false).await;
            assert!(steps < 10, "{steps} steps in 600 ms");
            assert!(stage.executed() == [first.0] && stage.waits(block));
        }
        stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
        if same_drain {
            while within(stage.rig.svc.drain_unwoken(&mut ran, &mut events)).await.expect("a round") {}
        } else {
            steps_for(&mut stage.rig, Duration::from_millis(600), |rig| rig.svc.imported.contains(&block.0)).await;
        }
        assert_eq!(stage.executed(), [first.0, block.0]);
    }
}

/// Runs a test that turns red by holding its thread, so that no timer of its
/// own runtime could end it: on another thread, given up after `time`.
fn ends_within<F: Future<Output = ()>>(time: Duration, test: impl FnOnce() -> F + Send + 'static) {
    let (done, ended) = std::sync::mpsc::channel();
    let run = move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        runtime.block_on(Box::pin(test()));
        let _ = done.send(());
    };
    std::thread::Builder::new().stack_size(8 << 20).spawn(run).expect("a thread");
    match ended.recv_timeout(time) {
        Ok(()) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("the loop was held for {time:?}"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("the test failed on its thread"),
    }
}

/// A certified block executed and still not counted as imported (its time is
/// past what this node's clock lets it vote for): the drain ends, and the
/// block is tried again at a pause, not at every event.
#[test]
fn a_certified_block_that_makes_no_progress_does_not_hold_the_loop() {
    ends_within(Duration::from_secs(30), that_makes_no_progress);
}

async fn that_makes_no_progress() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let mut header = unsealed(&stage.schedule, stage.base.0, Some(&stage.base.1), 2, 0);
    header.timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("now").as_secs() + 3_600;
    n42_h2_consensus::seal_header(&mut header, &stage.rig.keys[0]).expect("seal");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    let block: Block = (header.hash_slow(), header, rlp.into());
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    stage.deliver(&block).await;
    let end = Instant::now() + Duration::from_secs(4);
    while Instant::now() < end {
        stage.drain().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!stage.rig.svc.imported.contains(&block.0));
    let ran = executions(&stage, block.0);
    assert!((2..=5).contains(&ran), "{ran}");
}

/// A certified block whose body only the store has (the journal's are not
/// handed to the driver, and the driver lets old ones go): it is executed from
/// there. No peer would help: a copy of a stored body is not looked at.
#[test]
fn a_certified_block_only_the_store_has_does_not_hold_the_loop() {
    ends_within(Duration::from_secs(30), only_the_store_has);
}

async fn only_the_store_has() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    stage.rig.svc.remember_block(block.0, &block.1);
    stage.rig.svc.remember_body(block.0, block.2.clone());
    stage.drain().await;
    assert!(stage.rig.svc.imported.contains(&block.0));
}

/// A proposal names a block nobody has. It is asked for through the eight
/// views in which a late proposal still names, and no longer; proposed again,
/// or certified, it is asked for again.
#[tokio::test]
async fn a_proposed_block_nobody_has_is_given_up_eight_views_later() {
    let wanted = |stage: &Stage, hash: B256| stage.rig.svc.unnamed.wanted().contains(&hash);
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let _peer = server(&mut stage, &[]).await;
    let ghost = B256::repeat_byte(0x77);
    let base = (1, stage.base.0);
    stage.propose(2, ghost, base).await;
    assert!(wanted(&stage, ghost));
    for view in 2..=9 {
        stage.time_out(view, base).await;
    }
    assert_eq!(stage.rig.svc.engine.current_view(), 10);
    assert!(wanted(&stage, ghost), "a proposal eight views late still names");
    stage.time_out(10, base).await;
    assert!(!wanted(&stage, ghost));

    stage.propose(11, ghost, base).await;
    assert!(wanted(&stage, ghost), "proposed again");
    for view in 11..=18 {
        stage.time_out(view, base).await;
    }
    assert!(wanted(&stage, ghost), "counted from the last of its views");
    stage.time_out(19, base).await;
    assert!(!wanted(&stage, ghost));
    stage.certify(2, ghost).await;
    stage.certify(40, B256::repeat_byte(0x55)).await;
    assert!(wanted(&stage, ghost), "a certificate's word does not age");
}

/// A quiet loop wakes by itself for the next ask of a wanted block.
#[tokio::test]
async fn the_loop_wakes_for_the_next_ask() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let ghost = B256::repeat_byte(0x77);
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, ghost));
    stage.drain().await;
    assert_eq!(stage.rig.svc.retry_wake(), None, "nobody to ask");
    let _peer = server(&mut stage, &[]).await;
    stage.drain().await;
    let next = stage.rig.svc.retry_wake().expect("a wake");
    assert!(next > Instant::now() && next <= Instant::now() + crate::unnamed_gate::WANTED_PAUSE_MAX);
    let end = Instant::now() + Duration::from_secs(8);
    while stage.rig.svc.retry_wake() == Some(next) {
        let left = end.checked_duration_since(Instant::now()).expect("asked in time");
        tokio::time::timeout(left, Box::pin(stage.rig.svc.step())).await.expect("the loop wakes").expect("a step");
    }
    assert!(Instant::now() >= next, "asked at its time");
    assert!(stage.rig.svc.unnamed.wanted().contains(&ghost));
}

/// What this node wrote to its journal is named after a restart: both blocks
/// of one view run again when they come again, where of unnamed ones one does.
#[tokio::test]
async fn journalled_blocks_are_named() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut stage = Stage::at_view_2(8).await;
    let blocks = stage.siblings(2, 2);
    let mut journal = crate::block_journal::BlockJournal::open(dir.path()).expect("journal");
    for block in &blocks {
        journal.append(2, block.0, block.1.parent_hash, &block.2).expect("append");
    }
    stage.rig.svc.block_journal = Some(journal);
    assert_eq!(within(stage.rig.svc.restore_block_journal()).await.expect("restore"), 2);
    let before: Vec<_> = blocks.iter().map(|block| executions(&stage, block.0)).collect();
    stage.rig.svc.imported.clear();
    stage.rig.svc.remember_imported(stage.base.0);
    for block in &blocks {
        stage.rig.svc.body_store.remove(&block.0);
        stage.deliver(block).await;
    }
    for (block, before) in blocks.iter().zip(before) {
        assert!(!stage.waits(block));
        assert_eq!(executions(&stage, block.0), before + 1);
    }
}

/// The steps `stage`'s loop makes by itself in `time`.
async fn steps_in(stage: &mut Stage, time: Duration) -> usize {
    let end = Instant::now() + time;
    let mut steps = 0;
    while Instant::now() < end {
        let _ = tokio::time::timeout(Duration::from_millis(500), Box::pin(stage.rig.svc.step())).await;
        steps += 1;
    }
    steps
}

/// A halted node settles no wish, so what arrives after the halt makes none,
/// and the loop does not wake for one: neither for a wrong copy nor for an
/// honest child whose parent is not here.
#[tokio::test]
async fn a_halted_node_makes_no_wish_and_rests() {
    for honest in [false, true] {
        let mut stage = Box::pin(Stage::at_view_2(8)).await;
        let parent = stage.block_on(&stage.base.1, 2, 0);
        let child = stage.block_on(&parent.1, 3, 0);
        let _peer = server(&mut stage, &[]).await;
        stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, parent.0));
        stage.rig.svc.engine.name_certified(&qc_for(&stage, 3, child.0));
        let path = "x".into();
        stage.rig.svc.apply_safety_halt(crate::safety_halt::SafetyHalt::Unreadable { path, error: "x".into() });
        stage.deliver(&if honest { child } else { other_body(&parent) }).await;
        assert!(stage.rig.svc.unnamed.wanted().is_empty(), "honest {honest}");
        assert_eq!(stage.rig.svc.next_unnamed_wake(), None);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let steps = steps_in(&mut stage, Duration::from_secs(1)).await;
        assert!(steps < 100, "honest {honest}: {steps} steps in a second");
    }
}

/// The fleet goes on over a certified block this node's layer refused: the
/// held child brings the block back at a growing pause. Not never: the
/// refusal may have been the layer's fault, and then the next copy counts.
#[tokio::test]
async fn a_refused_block_under_a_held_child_comes_back_at_growing_pauses() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let child = stage.block_on(&block.1, 3, 0);
    let mut peer = server(&mut stage, &[block.clone(), child.clone()]).await;
    let invalid = alloy_rpc_types_engine::PayloadStatusEnum::Invalid { validation_error: "bad state root".into() };
    stage.rig.el.set_behaviour(MockBehaviour { new_payload_status: invalid, ..Default::default() });
    stage.deliver(&block).await;
    stage.certify(2, block.0).await;
    stage.deliver(&child).await;
    stage.propose(3, child.0, (2, block.0)).await;
    let asked = Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_secs(10), |_, _| false)).await;
    assert!(stage.rig.svc.held_bodies.contains(&child.0), "its child is held");
    let ran = executions(&stage, block.0);
    assert!((3..=6).contains(&ran) && asked[0] <= 6, "{ran} executions, {asked:?} asks");

    stage.rig.el.set_behaviour(MockBehaviour::default());
    let time = Duration::from_secs(15);
    Box::pin(drive(&mut stage, &mut [&mut peer], time, |stage, _| stage.rig.svc.imported.contains(&child.0))).await;
    assert!(stage.rig.svc.imported.contains(&block.0) && stage.rig.svc.imported.contains(&child.0));
}

/// The same road where the parent's body is here and its import brings it no
/// nearer: started at the pause of the open blocks, not once a step.
#[tokio::test]
async fn a_parent_whose_body_is_here_is_started_at_a_pause_under_a_held_child() {
    let mut stage = Stage::at_view_2(8).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let child = stage.block_on(&block.1, 3, 0);
    stage.rig.svc.engine.name_certified(&qc_for(&stage, 2, block.0));
    for (hash, header, rlp) in [&block, &child] {
        stage.rig.svc.remember_block(*hash, header);
        stage.rig.svc.remember_body(*hash, rlp.clone());
    }
    stage.rig.svc.held_bodies.push(child.0);
    let mut starts = 0;
    for _ in 0..100 {
        stage.rig.svc.request_missing_held_parent(&mut Vec::new());
        starts += std::mem::take(&mut stage.rig.svc.ready_bodies).len();
    }
    assert_eq!(starts, 1);
    assert!(stage.rig.svc.driver.has_payload(&block.0), "read from the store");
}

/// Blocks in flight may all end without a verdict: they don't move the window
/// bodies are asked for in, and a body whose grace is over is asked for in it
/// only.
#[tokio::test]
async fn blocks_in_flight_open_no_window_above_them() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    stage.rig.svc.driver.set_spawn_imports(true);
    let chain = chain_of(&stage, 20, true);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    stage.rig.el.set_behaviour(MockBehaviour { new_payload_gate: Some(gate), ..Default::default() });
    for (view, block) in (2..).zip(&chain[..4]) {
        stage.certify(view, block.0).await;
        stage.deliver(block).await;
    }
    let svc = &mut stage.rig.svc;
    let tip = svc.settled_tip().expect("a tip");
    assert!(svc.imported_tip() > Some(tip), "some are in flight");
    let long_ago = std::time::Instant::now().checked_sub(Duration::from_secs(60)).expect("a clock");
    let last = tip + remembered_bodies() as u64 / 2;
    let at = |number| chain.iter().find(|block| block.1.number == number).expect("in the chain");
    let (near, far) = (at(last), at(last + 1));
    for (hash, header, _) in [near, far] {
        svc.remember_block(*hash, header);
        svc.body_wait.insert(*hash, long_ago);
    }
    assert_eq!((svc.too_far_to_ask(&near.0), svc.too_far_to_ask(&far.0)), (None, Some(far.1.number)));
    let mut events = Vec::new();
    svc.request_overdue_bodies(&mut events);
    assert_eq!(events, [ServiceEvent::PayloadMissing { block_hash: near.0 }]);
}

/// A held child's parent far above the tip, its header known and its body gone:
/// asked for by hash only on a chain without the rule, where no list of open
/// blocks brings it back.
#[tokio::test]
async fn a_known_parent_far_above_the_tip_is_asked_for_only_without_the_rule() {
    for gated in [true, false] {
        let mut stage = Box::pin(Stage::at_view_2(8)).await;
        if !gated {
            stage.rig.svc.header_rules = n42_h2_consensus::HeaderRules::default();
        }
        let chain = chain_of(&stage, 20, false);
        let _peer = server(&mut stage, &[]).await;
        for (hash, header, _) in &chain {
            stage.rig.svc.remember_block(*hash, header);
        }
        let child = &chain[19];
        stage.rig.svc.engine.name_certified(&qc_for(&stage, 21, child.0));
        stage.rig.svc.engine.name_certified(&qc_for(&stage, 20, chain[18].0));
        stage.rig.svc.remember_body(child.0, child.2.clone());
        stage.rig.svc.held_bodies.push(child.0);
        let mut events = Vec::new();
        stage.rig.svc.request_missing_held_parent(&mut events);
        assert_eq!(events.is_empty(), gated, "{gated}: {events:?}");
    }
}

/// The body of an imported block that somebody still waits for is taken.
#[tokio::test]
async fn an_imported_block_somebody_waits_for_is_stored() {
    let mut stage = Stage::at_view_2(8).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    stage.deliver(&block).await;
    assert!(stage.rig.svc.imported.contains(&block.0));
    stage.rig.svc.body_store.remove(&block.0);
    stage.deliver(&block).await;
    assert!(!stage.rig.svc.body_store.contains_key(&block.0), "nobody asked");
    stage.rig.svc.await_body(block.0);
    stage.deliver(&other_body(&block)).await;
    assert!(!stage.rig.svc.body_store.contains_key(&block.0));
    stage.deliver(&block).await;
    assert!(stage.rig.svc.body_store.contains_key(&block.0));
}

/// A block of number 0 of `view` on the base: without a seal, or with its
/// leader's own.
fn numberless(stage: &Stage, view: u64, salt: u64, sealed: bool) -> Block {
    let mut header = unsealed(&stage.schedule, stage.base.0, Some(&stage.base.1), view, salt);
    header.number = 0;
    header.slot_number = Some(0);
    if sealed {
        let key = &stage.rig.keys[schedule_index(&stage.schedule, view)];
        n42_h2_consensus::seal_header(&mut header, key).expect("seal");
    }
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
    (header.hash_slow(), header, rlp.into())
}

/// Genesis comes from this node's own genesis file: a block of number 0 is
/// refused on every road before anything of it is used, and the leader's
/// true block of the view has the place.
#[tokio::test]
async fn a_block_of_number_zero_is_refused_on_every_road() {
    for road in ROADS {
        for with_seal in [false, true] {
            let mut stage = Stage::at_view_2(8).await;
            let fake = numberless(&stage, 2, 1, with_seal);
            stage.arrive(road, &fake);
            stage.drain().await;
            assert!(!holds(&stage, &fake.0), "{road:?} {with_seal}");
            let real = stage.block_on(&stage.base.1, 2, 0);
            stage.deliver(&real).await;
            assert_eq!(stage.executed(), [real.0], "{road:?} {with_seal}");
            assert!(stage.rig.svc.seal_pairs().is_empty(), "{road:?} {with_seal}: no evidence against the leader");
        }
    }
}

/// Sixty of them fill no waiting place and get nothing executed.
#[tokio::test]
async fn blocks_of_number_zero_fill_no_waiting_room() {
    let mut stage = Stage::at_view_2(8).await;
    for n in 0..60 {
        let fake = numberless(&stage, 2 + n % 14, n, false);
        stage.deliver(&fake).await;
    }
    assert_eq!((stage.rig.svc.unnamed.waiting().count(), stage.executed().len()), (0, 0));
}

/// The compact road and its fill: closed on Profile 1 by the decoder, a block
/// of number 0 included.
#[tokio::test]
async fn a_compact_block_of_number_zero_and_its_fill_leave_nothing() {
    let mut stage = Stage::at_view_2(8).await;
    let fake = numberless(&stage, 2, 1, false);
    let compact = n42_h2_consensus::encode_compact_body(&fake.2, &[], HeaderProfile::Gov5H2).expect("compact");
    assert!(stage.rig.svc.accept_compact_body(compact.into(), Some(PeerId::random())).is_err());
    let request = n42_h2_net::BlockTxnsRequest { hash: fake.0, indices: Vec::new() };
    let fill = TransportEvent::BlockTxnsFetched { peer: PeerId::random(), request, reply: Ok(Vec::new()) };
    stage.rig.svc.handle_transport_event(fill).expect("handled");
    stage.drain().await;
    assert!(!holds(&stage, &fake.0) && stage.executed().is_empty());
}

/// The range pull, with the seal checked and in its lazy screening.
#[tokio::test]
async fn a_pulled_block_of_number_zero_is_refused() {
    let stage = Stage::at_view_2(8).await;
    let fake = numberless(&stage, 2, 1, false);
    assert!(stage.rig.svc.check_pulled_block(&fake.1, fake.2.len()).is_err());
    for check_seal in [true, false] {
        assert!(stage.rig.svc.profile1_pulled_refusal(&fake.1, Some(fake.2.len()), check_seal).is_some(), "{check_seal}");
    }
}

/// The journal: this node never wrote one, so a file that has one is not
/// followed; the blocks beside it are.
#[tokio::test]
async fn a_journalled_block_of_number_zero_is_skipped() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut stage = Stage::at_view_2(8).await;
    let fake = numberless(&stage, 2, 1, false);
    let real = stage.block_on(&stage.base.1, 2, 0);
    let mut journal = crate::block_journal::BlockJournal::open(dir.path()).expect("journal");
    journal.append(0, fake.0, fake.1.parent_hash, &fake.2).expect("append");
    journal.append(2, real.0, real.1.parent_hash, &real.2).expect("append");
    stage.rig.svc.block_journal = Some(journal);
    assert_eq!(within(stage.rig.svc.restore_block_journal()).await.expect("restore"), 1);
    assert_eq!(stage.executed(), [real.0]);
    assert!(!holds(&stage, &fake.0));
}

/// A peer that asks by hash for a block that waits here is served its bytes,
/// and the block waits on.
#[tokio::test]
async fn a_waiting_block_is_served_by_hash() {
    let mut holder = Box::pin(Stage::at_view_2(8)).await;
    let blocks = holder.siblings(2, 2);
    for block in &blocks {
        holder.deliver(block).await;
    }
    assert!(holder.waits(&blocks[1]));
    let mut asker = server(&mut holder, &[]).await;
    let from = *holder.rig.svc.transport.local_peer_id();
    asker.svc.transport.request_block(from, blocks[1].0);
    let mut reply = None;
    Box::pin(within(async {
        while reply.is_none() {
            tokio::select! {
                event = asker.svc.transport.next_event() => {
                    if let Some(TransportEvent::BlockFetched { reply: got, .. }) = event {
                        reply = Some(got);
                    }
                }
                event = holder.rig.svc.transport.next_event() => {
                    holder.rig.svc.handle_transport_event(event.expect("open")).expect("handled");
                }
            }
        }
    }))
    .await;
    assert_eq!(reply.expect("a reply").expect("served").rlp, blocks[1].2);
    assert!(holder.waits(&blocks[1]) && !holder.executed().contains(&blocks[1].0));
}

/// A member restarted with an entry certificate for `block` that it holds
/// back, recorded in `domain`; `damaged`: its signature does not hold.
async fn holding_back(domain: QcDomain, damaged: bool, dir: &std::path::Path) -> (Stage, Block) {
    let stage = Stage::at_view_2(1).await;
    let block = stage.block_on(&stage.base.1, 1, 7);
    (holding_back_for(stage, &block, domain, damaged, dir), block)
}

/// `stage` restarted with such a certificate for `block`.
fn holding_back_for(stage: Stage, block: &Block, domain: QcDomain, damaged: bool, dir: &std::path::Path) -> Stage {
    let mut qc = stage.qc(4, block.0);
    if damaged {
        qc.aggregate_signature = stage.quorum(b"another message");
    }
    let qc = wire_bridge::qc_to_engine(&qc, 4, "test").expect("a QC");
    let Stage { mut rig, schedule, base } = stage;
    rig.svc = rig.svc.with_block_journal(crate::block_journal::BlockJournal::open(dir).expect("journal"));
    rig.svc.engine.restore_entry_certificates_with_domains([(EntryCertificate::Qc(qc), domain)]);
    assert_eq!(rig.svc.engine.withheld_entry(), !damaged, "the restore drops one that does not verify");
    Stage { rig, schedule, base }
}

/// The block of an entry certificate that is held back is named by it,
/// whether or not the journal kept the certificate's domain: fetched and
/// executed. One that does not verify is dropped and names nothing.
#[tokio::test]
async fn the_block_of_a_withheld_entry_certificate_is_fetched_and_executed() {
    for (domain, damaged) in [(QcDomain::Vote, false), (QcDomain::Unknown, false), (QcDomain::Unknown, true)] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut stage, block) = Box::pin(holding_back(domain, damaged, dir.path())).await;
        let mut peer = server(&mut stage, std::slice::from_ref(&block)).await;
        let time = Duration::from_secs(if damaged { 2 } else { 10 });
        Box::pin(drive(&mut stage, &mut [&mut peer], time, |stage, _| stage.rig.svc.imported.contains(&block.0))).await;
        assert_eq!(stage.executed().contains(&block.0), !damaged, "{domain:?}, damaged {damaged}");
    }
}

/// Its body may be in the store alone, with nothing in the driver: it is
/// executed from there, with no peer at all.
#[tokio::test]
async fn a_withheld_block_only_the_store_has_is_executed() {
    for domain in [QcDomain::Vote, QcDomain::Unknown] {
        let dir = tempfile::tempdir().expect("a dir");
        let (mut stage, block) = Box::pin(holding_back(domain, false, dir.path())).await;
        stage.rig.svc.remember_block(block.0, &block.1);
        stage.rig.svc.remember_body(block.0, block.2.clone());
        for _ in 0..3 {
            within(stage.rig.svc.recheck_withheld_entry()).await;
            stage.drain().await;
        }
        assert!(stage.rig.svc.imported.contains(&block.0), "{domain:?}");
        assert_eq!(executions(&stage, block.0), 1, "{domain:?}: started by one road");
    }
}

/// The block of a withheld certificate may be executed and still not count as
/// imported (its time is past what this node's clock lets it vote for, and the
/// execution layer came with a snapshot, so the block is not taken from there).
/// Two roads then come back to it, the re-check of the certificate and the
/// open blocks: they share one growing pause, so that it runs at 0, 0.75 and
/// 2.25 s in the first 4 s and not once more for the second road.
#[tokio::test]
async fn a_withheld_block_that_makes_no_progress_is_started_at_one_shared_pause() {
    for domain in [QcDomain::Vote, QcDomain::Unknown] {
        let dir = tempfile::tempdir().expect("a dir");
        let stage = Box::pin(Stage::at_view_2(1)).await;
        let mut header = unsealed(&stage.schedule, stage.base.0, Some(&stage.base.1), 1, 7);
        header.timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("now").as_secs() + 3_600;
        n42_h2_consensus::seal_header(&mut header, &stage.rig.keys[schedule_index(&stage.schedule, 1)]).expect("seal");
        let rlp = n42_h2_net::encode_block_rlp_raw(&header, &[], &[], None);
        let block: Block = (header.hash_slow(), header, rlp.into());
        let mut stage = Box::new(holding_back_for(stage, &block, domain, false, dir.path()));
        stage.rig.el.set_behaviour(MockBehaviour { lowest_available: block.1.number + 1, ..Default::default() });
        stage.rig.svc.remember_block(block.0, &block.1);
        stage.rig.svc.remember_body(block.0, block.2.clone());
        let end = Instant::now() + Duration::from_secs(4);
        while Instant::now() < end {
            within(stage.rig.svc.recheck_withheld_entry()).await;
            stage.drain().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!stage.rig.svc.imported.contains(&block.0), "{domain:?}");
        let ran = executions(&stage, block.0);
        assert!((2..=3).contains(&ran), "{domain:?}: {ran}");
    }
}

/// Its parent may be in the execution layer without this service knowing:
/// the block is executed all the same.
#[tokio::test]
async fn a_withheld_block_whose_parent_only_the_layer_has_is_executed() {
    let dir = tempfile::tempdir().expect("a dir");
    let (mut stage, block) = Box::pin(holding_back(QcDomain::Unknown, false, dir.path())).await;
    stage.rig.svc.imported.remove(&stage.base.0);
    stage.rig.svc.remember_block(block.0, &block.1);
    stage.rig.svc.remember_body(block.0, block.2.clone());
    within(stage.rig.svc.recheck_withheld_entry()).await;
    stage.drain().await;
    assert!(stage.executed().contains(&block.0));
}

/// The proof that ends an abstention may find an ancestor in the execution
/// layer that this service did not know as imported. A block that waited for
/// that ancestor starts in the same drain, not with the next event.
#[tokio::test]
async fn a_block_on_an_ancestor_the_floors_proof_found_starts_in_that_drain() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut stage = Stage::at_view_2(1).await;
    let journal = crate::block_journal::BlockJournal::open(dir.path()).expect("journal");
    stage.rig.svc = stage.rig.svc.with_block_journal(journal).with_checkpoint(|_| Ok(()));
    stage.rig.svc.engine.abstain_without_floor();
    let floor = stage.rig.svc.engine.take_collected_floor(4).expect("a floor");
    let a = stage.block_on(&stage.base.1, 2, 0);
    let b = stage.block_on(&a.1, 3, 0);
    stage.rig.svc.remember_body(stage.base.0, stage.base.2.clone());
    for (hash, header, body) in [&a, &b] {
        stage.rig.svc.remember_block(*hash, header);
        stage.rig.svc.remember_body(*hash, body.clone());
        stage.rig.svc.engine.remember_parent(*hash, header.parent_hash);
        stage.rig.svc.remember_imported(*hash);
        stage.rig.el.hold_block(n42_h2_execution::ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
    }
    stage.rig.svc.make_durable_under(b.0, floor + 1).await;
    assert!([a.0, b.0].iter().all(|hash| stage.rig.svc.block_journal().expect("journal").contains(hash)));

    let mut commit = stage.qc(floor + 1, b.0);
    commit.aggregate_signature = stage.quorum(&commit_signing_message(ID, floor + 1, b.0, B256::ZERO));
    let commit_qc = wire_bridge::qc_to_engine(&commit, 4, "test").expect("a QC");
    let decide = n42_h2_primitives::consensus::Decide { view: floor + 1, block_hash: b.0, commit_qc, validator_changes_hash: B256::ZERO };
    stage.rig.svc.engine.process_event(ConsensusEvent::Message(n42_h2_primitives::consensus::ConsensusMessage::Decide(decide))).expect("the commit");
    // The commit's own drain, with the proof not due yet.
    stage.rig.svc.floor_tried = Some(Instant::now());
    stage.drain().await;
    assert_eq!(stage.rig.svc.engine.collected_floor(), Some(floor));
    stage.rig.svc.floor_tried = None;
    stage.rig.svc.imported.remove(&a.0);
    let next = stage.block_on(&a.1, floor + 2, 1);
    stage.arrive(Road::Push, &next);
    assert!(stage.waits(&next), "its parent is not imported here");
    stage.drain().await;
    assert_eq!(stage.rig.svc.engine.collected_floor(), None, "the abstention ended");
    assert!(stage.rig.svc.imported.contains(&a.0), "by a proof that found the parent");
    assert!(stage.executed().contains(&next.0), "started in the same drain");
}

/// The try that ends an abstention is due again after its pause.
/// Nothing arrives meanwhile: it wakes the loop by itself.
#[tokio::test]
async fn the_collected_floor_is_secured_on_a_chain_that_stands_still() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut stage = Stage::at_view_2(1).await;
    let journal = crate::block_journal::BlockJournal::open(dir.path()).expect("journal");
    stage.rig.svc = stage.rig.svc.with_block_journal(journal).with_checkpoint(|_| Ok(()));
    stage.rig.svc.engine.abstain_without_floor();
    let floor = stage.rig.svc.engine.take_collected_floor(4).expect("a floor");
    let (hash, header, body) = stage.block_on(&stage.base.1, 2, 0);
    stage.rig.svc.remember_body(stage.base.0, stage.base.2.clone());
    stage.rig.svc.remember_block(hash, &header);
    stage.rig.svc.remember_body(hash, body);
    stage.rig.svc.engine.remember_parent(hash, header.parent_hash);
    stage.rig.svc.remember_imported(hash);
    stage.rig.el.hold_block(n42_h2_execution::ChainBlock { header, transactions: Vec::new(), withdrawals: None });
    stage.rig.svc.make_durable_under(hash, floor + 1).await;
    let mut commit_qc = stage.qc(floor + 1, hash);
    commit_qc.aggregate_signature = stage.quorum(&commit_signing_message(ID, floor + 1, hash, B256::ZERO));
    stage
        .checked_message(H2Message::Decide(n42_h2_wire::h2_wire::H2Decide { view: floor + 1, block_hash: hash, commit_qc }))
        .await;
    stage.rig.svc.floor_tried = Some(Instant::now());
    stage.drain().await;
    assert_eq!(stage.rig.svc.engine.collected_floor(), Some(floor), "tried just now");
    super::vote_floor_tests::steps_for(&mut stage.rig, Duration::from_millis(900), |rig| rig.svc.engine.collected_floor().is_none()).await;
    assert_eq!(stage.rig.svc.engine.collected_floor(), None, "tried again");
}

/// `block` as the transport hands it up once it was judged.
fn checked(road: n42_h2_net::BodyRoad, block: &Block) -> TransportEvent {
    let rlp = block.2.clone();
    let block = n42_h2_consensus::decode_raw_block_body_with(&rlp, Some(&rlp), HeaderProfile::Gov5H2, true).expect("reads");
    TransportEvent::BodyChecked { road, body: Box::new(n42_h2_net::CheckedBody { block, rlp }) }
}

/// A wrong body under a genuine header comes first, then the block: it is
/// taken, its root not computed a second time, executed and voted for.
#[tokio::test]
async fn after_a_wrong_body_the_good_one_is_taken_and_voted_for() {
    for pushed in [false, true] {
        let mut stage = Stage::at_view_2(8).await;
        let block = stage.block_on(&stage.base.1, 2, 0);
        let peer = PeerId::random();
        let road = if pushed { n42_h2_net::BodyRoad::Push { peer } } else { n42_h2_net::BodyRoad::Topic { peer, from: None } };
        let refused = TransportEvent::BodyRefused { peer, road, block_hash: Some(block.0), reason: "not its body".into() };
        stage.rig.svc.handle_transport_event(refused).expect("handled");
        stage.drain().await;
        assert!(!holds(&stage, &block.0), "pushed {pushed}");
        let hashed = stage.rig.svc.bodies_hashed.get();
        stage.rig.svc.handle_transport_event(checked(road, &block)).expect("handled");
        stage.drain().await;
        assert_eq!(stage.rig.svc.bodies_hashed.get(), hashed, "pushed {pushed}");
        stage.propose(2, block.0, (1, stage.base.0)).await;
        assert!(stage.rig.svc.imported.contains(&block.0), "pushed {pushed}");
        assert_eq!(stage.rig.svc.engine.last_voted_view(), 2, "pushed {pushed}");
    }
}

/// A block the transport had no room for is fetched as soon as it is named,
/// before or after the drop, without the grace a body on its way gets, and
/// voted for in the same view. A certificate from the sender counts meanwhile.
#[tokio::test]
async fn a_block_dropped_for_want_of_room_is_fetched_once_named_and_voted_for() {
    for named_first in [false, true] {
        let mut stage = Stage::new(8).await;
        stage.rig.svc.body_grace = Duration::from_secs(600);
        let block = stage.block_on(&stage.base.1, 2, 0);
        let mut peer = server(&mut stage, std::slice::from_ref(&block)).await;
        let sender = *peer.svc.transport.local_peer_id();
        let dropped = || TransportEvent::BodyDropped { peer: sender, block_hash: block.0 };
        if !named_first {
            stage.rig.svc.handle_transport_event(dropped()).expect("handled");
        }
        stage.certify(1, stage.base.0).await;
        assert_eq!(stage.rig.svc.engine.current_view(), 2, "the message was taken");
        stage.propose(2, block.0, (1, stage.base.0)).await;
        if named_first {
            stage.rig.svc.handle_transport_event(dropped()).expect("handled");
        }
        until_imported(&mut stage, &mut peer, block.0).await;
        assert_eq!(stage.rig.svc.engine.current_view(), 2, "named first {named_first}");
        assert_eq!(stage.rig.svc.engine.last_voted_view(), 2, "named first {named_first}");
    }
}

/// The whole way of a block the topic lets go. The member is 2,000 views
/// behind, so the block is past the window: only its hash is noted. A
/// certificate takes the member to the current view, the proposal names the
/// block, and it is fetched without the grace a body on its way gets, executed
/// and voted for. The next block comes by the topic again.
#[tokio::test]
async fn a_member_far_behind_fetches_the_named_block_votes_and_hears_the_topic_again() {
    const FAR: u64 = 2_002;
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    stage.rig.svc.body_grace = Duration::from_secs(600);
    judge_blocks(&mut stage);
    let block = stage.block_on(&stage.base.1, FAR, 0);
    let next = stage.block_on(&block.1, FAR + 1, 0);
    let mut peer = server(&mut stage, std::slice::from_ref(&block)).await;

    // Published until heard: the mesh forms after the connection.
    let noted = |stage: &Stage| stage.rig.svc.unnamed.dropped().any(|gone| *gone == block.0);
    for _ in 0..100 {
        let _ = peer.svc.transport.publish_block(compress_block_rlp(&block.2).expect("snappy"));
        Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_millis(200), |stage, _| noted(stage))).await;
        if noted(&stage) {
            break;
        }
    }
    assert!(noted(&stage) && !holds(&stage, &block.0), "its hash alone");

    stage.certify(FAR - 1, stage.base.0).await;
    assert_eq!(stage.rig.svc.engine.current_view(), FAR);
    stage.propose(FAR, block.0, (FAR - 1, stage.base.0)).await;
    until_imported(&mut stage, &mut peer, block.0).await;
    stage.drain().await;
    assert_eq!(stage.rig.svc.engine.last_voted_view(), FAR);

    stage.rig.svc.raise_view_hints();
    for _ in 0..100 {
        let _ = peer.svc.transport.publish_block(compress_block_rlp(&next.2).expect("snappy"));
        Box::pin(drive(&mut stage, &mut [&mut peer], Duration::from_millis(200), |stage, _| holds(stage, &next.0))).await;
        if holds(&stage, &next.0) {
            break;
        }
    }
    assert!(holds(&stage, &next.0), "by the topic");
}

/// The rules of a Profile-1 chain whose proposers are `keys` in turn.
pub(super) fn chain_rules(keys: &[BlsSecretKey], tenure: u64) -> (ProposerSchedule, n42_h2_consensus::HeaderRules) {
    let info = |(i, key): (usize, &BlsSecretKey)| ValidatorInfo {
        address: Address::with_last_byte(i as u8 + 1),
        bls_public_key: key.public_key(),
        p2p_peer_id: None,
    };
    let schedule = ProposerSchedule { validators: keys.iter().enumerate().map(info).collect(), leader_tenure: tenure };
    let rules =
        n42_h2_consensus::HeaderRules::profile1(GAS_LIMIT, n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES, Some(schedule.clone()));
    (schedule, rules)
}

/// The stage's transport judges blocks by the chain's rules, as a node's does.
fn judge_blocks(stage: &mut Stage) {
    judge_blocks_of(&mut stage.rig);
}

pub(super) fn judge_blocks_of(rig: &mut Rig) {
    let svc = &mut rig.svc;
    let rules = n42_h2_net::Profile1Gossip::new(4, HeaderProfile::Gov5H2).with_header_rules(svc.header_rules.clone());
    svc.transport = H2V4Transport::new(TransportConfig::new(ID).with_profile1(rules)).expect("transport");
    svc.commit_view_hint = svc.transport.commit_view_hint();
    svc.current_view_hint = svc.transport.current_view_hint();
    svc.raise_view_hints();
}

/// Publishes `blocks` from `peer` until `done`; the mesh forms after the
/// connection.
async fn publish_until(stage: &mut Stage, peer: &mut Rig, blocks: &[&Block], done: impl Fn(&Stage) -> bool) {
    for _ in 0..100 {
        for block in blocks {
            let _ = peer.svc.transport.publish_block(compress_block_rlp(&block.2).expect("snappy"));
        }
        Box::pin(drive(stage, &mut [&mut *peer], Duration::from_millis(200), |stage, _| done(stage))).await;
        if done(stage) {
            return;
        }
    }
    panic!("the topic did not bring it");
}

/// Three sealed blocks of one view. The topic brings two of them, and of the
/// third its hash; a certificate names it, and it is fetched and taken.
#[tokio::test]
async fn a_third_block_of_a_view_is_fetched_once_a_certificate_names_it() {
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    stage.rig.svc.body_grace = Duration::from_secs(600);
    judge_blocks(&mut stage);
    let blocks = stage.siblings(2, 3);
    let third = blocks[2].0;
    let mut peer = server(&mut stage, &blocks[2..]).await;

    publish_until(&mut stage, &mut peer, &[&blocks[0], &blocks[1]], |stage| {
        holds(stage, &blocks[0].0) && holds(stage, &blocks[1].0)
    })
    .await;
    publish_until(&mut stage, &mut peer, &[&blocks[2]], |stage| {
        stage.rig.svc.unnamed.dropped().any(|gone| *gone == third)
    })
    .await;
    assert!(!holds(&stage, &third), "its hash alone");

    stage.certify(2, third).await;
    until_imported(&mut stage, &mut peer, third).await;
}

/// A block is committed more than sixteen views after its header's. A member
/// that has not seen it hears no copy by the topic any more, and says nothing
/// of it; the commit names it, and it comes by hash.
#[tokio::test]
async fn a_block_committed_long_after_its_view_is_fetched_by_hash() {
    const COMMITTED: u64 = 40;
    let mut stage = Box::pin(Stage::at_view_2(8)).await;
    judge_blocks(&mut stage);
    let block = stage.block_on(&stage.base.1, 2, 0);
    let next = stage.block_on(&block.1, COMMITTED + 1, 0);
    // It does not serve the block yet.
    let mut peer = server(&mut stage, &[]).await;

    stage.decide(COMMITTED, block.0).await;
    assert_eq!(stage.rig.svc.held_commits.len(), 1, "the commit waits for its header");
    stage.rig.svc.raise_view_hints();
    let hint = stage.rig.svc.commit_view_hint.as_ref().expect("profile 1").get();
    assert_eq!(hint, COMMITTED);

    // The block after it shows that the topic brings what is inside.
    publish_until(&mut stage, &mut peer, &[&block, &next], |stage| holds(stage, &next.0)).await;
    assert!(!stage.rig.svc.body_store.contains_key(&block.0), "not by the topic");
    assert!(!stage.rig.svc.unnamed.dropped().any(|gone| *gone == block.0));

    peer.svc.remember_body(block.0, block.2.clone());
    until_imported(&mut stage, &mut peer, block.0).await;
}

/// A judged body goes to the driver as the body itself or as a payload,
/// whichever this node hands its execution layer.
#[tokio::test]
async fn a_judged_body_is_kept_for_the_driver_in_the_form_it_takes() {
    for once in [false, true] {
        let mut stage = Stage::at_view_2(8).await;
        let block = stage.block_on(&stage.base.1, 2, 0);
        let TransportEvent::BodyChecked { road, body } = checked(n42_h2_net::BodyRoad::Push { peer: PeerId::random() }, &block)
        else {
            unreachable!()
        };
        stage.rig.svc.keep_checked_body(road, *body, once);
        let driver = &stage.rig.svc.driver;
        assert_eq!((driver.has_body(&block.0), driver.has_payload(&block.0)), (once, !once));
        assert_eq!(stage.rig.svc.body_store[&block.0][..], block.2[..]);
    }
}

/// A pull of block 2 whose first peer answered with a wrong body; `second`:
/// another peer has it too.
async fn pull_past_a_wrong_body(
    pipelined: bool,
    second: bool,
    wrong_body: fn(&Block) -> Block,
) -> (Stage, PeerId, PeerId, Block) {
    let mut stage = Stage::at_view_2(8).await;
    let block = stage.block_on(&stage.base.1, 2, 0);
    let (wrong, right) = (PeerId::random(), PeerId::random());
    stage.rig.svc.note_peer_height(wrong, 2);
    if second {
        stage.rig.svc.note_peer_height(right, 2);
    }
    let mut pull = CatchUp::new(wrong, 1, 2);
    if pipelined {
        pull.sched = Some(crate::sync_pipeline::RangeScheduler::with_shape(3, 1, 1));
    }
    stage.rig.svc.catch_up = Some(pull);
    let request = n42_h2_net::RangeRequest { start: 2, count: 1, step: 1 };
    stage.rig.svc.pending_imports.push((wrong, request, vec![chunk(&wrong_body(&block).2)]));
    let mut events = Vec::new();
    within(stage.rig.svc.import_ranges(&mut events)).await;
    (stage, wrong, right, block)
}

/// The pull goes on with the other peer for the same block, without a
/// proposal; the first is neither refused for the gap nor disconnected.
#[tokio::test]
async fn a_range_with_a_wrong_body_goes_on_with_another_peer() {
    let mixes = [false, true].into_iter().flat_map(|pipelined| [(pipelined, other_body as fn(&Block) -> Block), (pipelined, other_rewards)]);
    for (pipelined, wrong_body) in mixes {
        let (mut stage, wrong, right, block) = pull_past_a_wrong_body(pipelined, true, wrong_body).await;
        let svc = &mut stage.rig.svc;
        let pull = svc.catch_up.as_ref().expect("the pull goes on");
        assert_eq!(pull.next, 2, "for the same block");
        assert!(pull.sent.contains_key(&(right, 2)), "asked at once, pipelined {pipelined}");
        assert!(svc.asked_last.contains_key(&wrong) && !svc.refused_range_peers.contains_key(&wrong));
        assert!(svc.sync_faults.is_empty());
        assert!(!svc.imported.contains(&block.0));
        let request = n42_h2_net::RangeRequest { start: 2, count: 1, step: 1 };
        svc.pending_imports.push((right, request, vec![chunk(&block.2)]));
        within(svc.import_ranges(&mut Vec::new())).await;
        assert_eq!(svc.catch_up.as_ref().expect("it probes on").next, 3, "the block was taken, pipelined {pipelined}");
    }
}

/// With nobody else to ask the pull pauses, and the peer keeps the height it
/// is asked for afterwards.
#[tokio::test]
async fn the_only_peer_of_a_range_is_left_for_after_a_pause() {
    let (stage, wrong, _, _) = pull_past_a_wrong_body(false, false, other_body).await;
    let svc = &stage.rig.svc;
    assert!(svc.catch_up.is_none() && svc.catch_up_retry_after.is_some());
    assert_eq!(svc.peer_heights.get(&wrong), Some(&2), "it still has the block");
    assert!(!svc.refused_range_peers.contains_key(&wrong));
}

/// `block` of `view` over one transaction of 600 KB, sealed again.
fn heavy(stage: &Stage, block: &Block, view: u64) -> Block {
    let txs = [alloy_primitives::Bytes::from(vec![0x02; 600 << 10])];
    let mut header = block.1.clone();
    header.transactions_root = alloy_consensus::proofs::ordered_trie_root_encoded(&txs);
    n42_h2_consensus::seal_header(&mut header, &stage.rig.keys[schedule_index(&stage.schedule, view)]).expect("sealed");
    let rlp = n42_h2_net::encode_block_rlp_raw(&header, &txs, &[], None);
    (header.hash_slow(), header, rlp.into())
}

/// A range of more than 512 KiB leaves the loop for its transactions roots.
/// What came back of it is believed for these very bytes and computes nothing
/// again; for others with the same header the loop computes the root itself.
#[tokio::test]
async fn a_large_range_is_judged_off_the_loop() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Case {
        Good,
        Wrong,
        ToldWrong,
        VerdictOnACopy,
    }
    let cases = [Case::Good, Case::Wrong, Case::ToldWrong, Case::VerdictOnACopy];
    for (pipelined, case) in [false, true].into_iter().flat_map(|pipelined| cases.map(|case| (pipelined, case))) {
        let mut stage = Stage::at_view_2(8).await;
        let light = stage.block_on(&stage.base.1, 2, 0);
        let mut block = heavy(&stage, &light, 2);
        if case == Case::Wrong {
            let txs = [alloy_primitives::Bytes::from(vec![0x03; 600 << 10])];
            block.2 = n42_h2_net::encode_block_rlp_raw(&block.1, &txs, &[], None).into();
        }
        let (peer, other) = (PeerId::random(), PeerId::random());
        let svc = &mut stage.rig.svc;
        svc.note_peer_height(peer, 2);
        let mut request = n42_h2_net::RangeRequest { start: 2, count: 1, step: 1 };
        let mut pull = CatchUp::new(peer, 1, 2);
        if pipelined {
            let mut sched = crate::sync_pipeline::RangeScheduler::with_shape(2, 1, 1);
            request = sched.assign(2, &[(peer, 2)], Instant::now()).remove(0).1;
            pull.sched = Some(sched);
        }
        svc.catch_up = Some(pull);
        svc.note_peer_height(other, 2);

        let reply = Ok(vec![chunk(&block.2)]);
        svc.handle_transport_event(TransportEvent::RangeFetched { peer, request, reply }).expect("handled");
        assert!(svc.pulled_roots.under_way() && svc.pending_imports.is_empty(), "off the loop");
        let mut back = within(svc.served_txns.1.recv()).await.expect("it comes back");
        let Served::Pulled { judged, .. } = &mut back else { panic!("a range") };
        assert_eq!(judged.iter().map(|(_, holds)| *holds).collect::<Vec<_>>(), [case != Case::Wrong]);
        match case {
            Case::ToldWrong => judged[0].1 = false,
            Case::VerdictOnACopy => judged[0] = (alloy_primitives::Bytes::copy_from_slice(&block.2), false),
            Case::Good | Case::Wrong => {}
        }
        svc.respond_served(back);
        assert!(!svc.pulled_roots.under_way());
        within(svc.import_ranges(&mut Vec::new())).await;
        let taken = matches!(case, Case::Good | Case::VerdictOnACopy);
        let pull = svc.catch_up.as_ref().expect("the pull goes on");
        assert_eq!(pull.next, if taken { 3 } else { 2 }, "{case:?}, pipelined {pipelined}");
        assert_eq!(svc.asked_last.contains_key(&peer), !taken, "{case:?}, pipelined {pipelined}");
    }
}

/// A pull of block 2 with more than 512 KiB in its first answer, which is
/// being judged off the loop.
async fn a_range_being_judged() -> (Stage, Served) {
    let mut stage = Stage::at_view_2(8).await;
    let light = stage.block_on(&stage.base.1, 2, 0);
    let block = heavy(&stage, &light, 2);
    let peer = PeerId::random();
    let svc = &mut stage.rig.svc;
    svc.note_peer_height(peer, 2);
    svc.catch_up = Some(CatchUp::new(peer, 1, 2));
    let request = n42_h2_net::RangeRequest { start: 2, count: 1, step: 1 };
    let reply = Ok(vec![chunk(&block.2)]);
    svc.handle_transport_event(TransportEvent::RangeFetched { peer, request, reply }).expect("handled");
    let back = within(svc.served_txns.1.recv()).await.expect("it comes back");
    assert!(svc.pulled_roots.under_way());
    (stage, back)
}

/// A range that comes back judged after its pull is over, by the end of the
/// pull or by a halt, leaves nothing and is waited for no more. A halt
/// forgets what was judged before it.
#[tokio::test]
async fn a_judged_range_leaves_nothing_once_its_pull_is_over() {
    for halted in [false, true] {
        let (mut stage, back) = a_range_being_judged().await;
        if halted {
            stage.halt().await;
        } else {
            stage.rig.svc.finish_catch_up(&mut Vec::new(), false);
        }
        assert!(stage.rig.svc.catch_up.is_none());
        stage.rig.svc.respond_served(back);
        let svc = &stage.rig.svc;
        assert!(!svc.pulled_roots.under_way(), "halted {halted}");
        assert!(svc.pulled_roots.is_empty() && svc.pending_imports.is_empty(), "halted {halted}");
    }
    let (mut stage, back) = a_range_being_judged().await;
    stage.rig.svc.respond_served(back);
    assert!(!stage.rig.svc.pulled_roots.is_empty(), "control: the pull runs");
    stage.halt().await;
    assert!(stage.rig.svc.pulled_roots.is_empty() && stage.rig.svc.pending_imports.is_empty());
}

/// The bodies of commits that wait to be carried out stay in the queue while
/// others give way.
#[tokio::test]
async fn the_body_of_a_waiting_commit_does_not_give_way_first() {
    let mut stage = Stage::at_view_2(8).await;
    let two = stage.block_on(&stage.base.1, 2, 0);
    let three = stage.block_on(&two.1, 3, 0);
    let later = stage.block_on(&three.1, 9, 0);
    stage.decide(5, three.0).await;
    // The highest certificate is another block's.
    stage.certify(9, later.0).await;
    let svc = &mut stage.rig.svc;
    assert_eq!(svc.held_commits.iter().map(|qc| qc.block_hash).collect::<Vec<_>>(), [three.0]);
    assert!(![svc.engine.standing_proposal_block(), Some(svc.proposal_parent())].contains(&Some(three.0)));
    svc.name_bodies_to_keep();
    let largest = chunk(&alloy_primitives::Bytes::from(vec![0u8; 64 << 20]));
    let mut fetched = |hash| {
        svc.transport.queue_event_for_tests(TransportEvent::BlockFetched { peer: PeerId::random(), hash, reply: Ok(largest.clone()) });
    };
    fetched(three.0);
    for other in 1..=3 {
        fetched(B256::repeat_byte(other));
    }
    let (mut here, mut gone) = (Vec::new(), Vec::new());
    while here.len() + gone.len() < 4 {
        match within(svc.transport.next_event()).await {
            Some(TransportEvent::BlockFetched { hash, .. }) => here.push(hash),
            Some(TransportEvent::BodyDropped { block_hash, .. }) => gone.push(block_hash),
            _ => {}
        }
    }
    assert!(here.contains(&three.0), "{here:?}");
    assert_eq!(gone, [B256::repeat_byte(1)]);
}

/// Nothing of a judged body is kept by a node that is halted, nor by one
/// that its header halts.
#[tokio::test]
async fn a_judged_body_leaves_nothing_after_a_halt() {
    let peer = PeerId::random();
    for own_header in [false, true] {
        for once in [false, true] {
            let mut stage = Stage::at_view_2(8).await;
            let block = if own_header {
                // On another block 1; its commit comes before its header.
                let mut parent = stage.base.1.clone();
                parent.state_root = B256::repeat_byte(5);
                let block = stage.block_on(&parent, 2, 0);
                stage.decide(3, block.0).await;
                assert!(stage.rig.svc.safety_halt().is_none(), "nothing shows it yet");
                block
            } else {
                stage.halt().await;
                stage.block_on(&stage.base.1, 2, 0)
            };
            for road in [
                n42_h2_net::BodyRoad::Fetched { peer, hash: block.0 },
                n42_h2_net::BodyRoad::Push { peer },
                n42_h2_net::BodyRoad::Topic { peer, from: None },
            ] {
                let TransportEvent::BodyChecked { road, body } = checked(road, &block) else { unreachable!() };
                stage.rig.svc.keep_checked_body(road, *body, once);
                let svc = &stage.rig.svc;
                assert!(svc.safety_halt().is_some(), "{road:?}");
                assert!(!svc.body_store.contains_key(&block.0), "{road:?}, own header {own_header}");
                assert!(!svc.driver.has_body(&block.0) && !svc.driver.has_payload(&block.0), "{road:?}");
                assert!(svc.ready_bodies.is_empty() && svc.received_bodies.is_empty(), "{road:?}");
            }
            let executed = stage.executed();
            stage.drain().await;
            assert_eq!(stage.executed(), executed);
        }
    }
}

/// Nothing is noted of a body that comes to a halted node; one that was here
/// before the halt is neither handed on nor imported, and moves nothing.
#[tokio::test]
async fn a_halted_node_notes_nothing_of_a_body_and_imports_none_it_has() {
    for stored in [false, true] {
        for once in [false, true] {
            let mut stage = Stage::at_view_2(8).await;
            let block = stage.block_on(&stage.base.1, 2, 0);
            if stored {
                stage.rig.svc.remember_block(block.0, &block.1);
                stage.rig.svc.remember_body(block.0, block.2.clone());
            }
            stage.halt().await;
            let place = |stage: &Stage| {
                let svc = &stage.rig.svc;
                (svc.engine.current_view(), svc.committed_height, svc.imported_height, stage.executed())
            };
            let before = place(&stage);
            for road in ["topic", "push", "fetched"] {
                let peer = PeerId::random();
                let by = match road {
                    "topic" => n42_h2_net::BodyRoad::Topic { peer, from: None },
                    "push" => n42_h2_net::BodyRoad::Push { peer },
                    _ => n42_h2_net::BodyRoad::Fetched { peer, hash: block.0 },
                };
                let TransportEvent::BodyChecked { road: by, body } = checked(by, &block) else { unreachable!() };
                stage.rig.svc.keep_checked_body(by, *body, once);
                let (svc, what) = (&stage.rig.svc, format!("{road}, stored {stored}, once {once}"));
                assert!(!svc.peer_heights.contains_key(&peer), "{what}");
                assert_eq!(svc.block_headers.contains_key(&block.0), stored, "{what}");
                assert_eq!(svc.body_store.contains_key(&block.0), stored, "{what}");
                assert!(!svc.driver.has_body(&block.0) && !svc.driver.has_payload(&block.0), "{what}");
                assert!(svc.ready_bodies.is_empty() && svc.received_bodies.is_empty(), "{what}");
            }
            stage.drain().await;
            assert_eq!(place(&stage), before, "stored {stored}, once {once}");

            // Even one the driver holds and that waits for its import.
            let payload = stage.rig.svc.decode_body_shared(&block.2).expect("reads").execution_data();
            stage.rig.svc.driver.cache_payload(block.0, payload);
            stage.rig.svc.import_eagerly(block.0);
            stage.drain().await;
            stage.drain().await;
            assert_eq!(place(&stage), before, "stored {stored}, once {once}: not imported");
            assert!(!stage.rig.svc.imported.contains(&block.0));
        }
    }
}
