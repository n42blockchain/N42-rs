// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Blocks nobody has named on a Profile-1 node ([`super::unnamed`]): how many
//! of them one leader gets executed, and that every named one is.

use super::net_tests::pump;
use super::*;
use n42_h2_consensus::ProposerSchedule;
use n42_h2_primitives::bls::AggregateSignature;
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
struct Stage {
    rig: Rig,
    schedule: ProposerSchedule,
    base: Block,
}

impl Stage {
    async fn new(tenure: u64) -> Self {
        let (keys, set) = keys(4);
        Self::with(&keys, &set, tenure).await
    }

    async fn with(keys: &[BlsSecretKey], set: &ValidatorSet, tenure: u64) -> Self {
        let mut rig = node_in(keys, set, ME, None).await;
        let schedule = ProposerSchedule {
            validators: keys
                .iter()
                .enumerate()
                .map(|(i, key)| ValidatorInfo {
                    address: Address::with_last_byte(i as u8 + 1),
                    bls_public_key: key.public_key(),
                    p2p_peer_id: None,
                })
                .collect(),
            leader_tenure: tenure,
        };
        let rules = n42_h2_consensus::HeaderRules::profile1(
            GAS_LIMIT,
            n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES,
            Some(schedule.clone()),
        );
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
    async fn at_view_2(tenure: u64) -> Self {
        let mut stage = Self::new(tenure).await;
        stage.certify(1, stage.base.0).await;
        assert_eq!(stage.rig.svc.engine.current_view(), 2);
        stage
    }

    fn block_on(&self, parent: &Header, view: u64, salt: u64) -> Block {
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

    async fn drain(&mut self) {
        let mut events = Vec::new();
        within(self.rig.svc.drain_outputs(&mut events)).await.expect("drained");
    }

    async fn deliver(&mut self, block: &Block) {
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
    async fn propose(&mut self, view: u64, block: B256, justify: (u64, B256)) {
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

    /// The fleet timed out of `view`, its highest certificate the base's.
    async fn time_out(&mut self, view: u64, high: (u64, B256)) {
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

fn schedule_index(schedule: &ProposerSchedule, view: u64) -> usize {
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

fn unsealed(schedule: &ProposerSchedule, parent_hash: B256, parent: Option<&Header>, view: u64, salt: u64) -> Header {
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
