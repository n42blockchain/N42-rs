// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The frame road (`N42_FRAME_ROAD`, `docs/FRAME_ROAD_DESIGN.md`):
//! admission and seeding, and that counting it changes nothing a build
//! sees.

use super::offlock_tests::{assert_chain_valid, flood};
use super::test_support::*;
use super::*;
use reth_transaction_pool::EthPooledTransaction;

fn queue(mode: RoadMode) -> TxQueue<EthPooledTransaction> {
    TxQueue::with_run_length(64).with_frame_road(mode)
}

/// A frame of `members` in their order, through the ingest's door.
fn push_members(queue: &TxQueue<EthPooledTransaction>, members: &[(Address, u64)], salt: u64) -> B256 {
    let txs: Vec<EthPooledTransaction> = members.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
    let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
    let id = frame_id(members[0].0, members[0].1.wrapping_mul(7_919) ^ salt);
    queue.push_frame(
        txs,
        Some(NewFrame { id, hashes, members: members.to_vec(), gas: 21_000 * members.len() as u64 }),
    );
    id
}

/// Builds `blocks` blocks of `gas`, each sealed and handed off as an own
/// block, and returns their transactions.
fn chain_of(queue: &TxQueue<EthPooledTransaction>, blocks: u64, gas: u64) -> Vec<Vec<Tx>> {
    let mut parent = block_hash(0);
    let mut out = Vec::new();
    for n in 1..=blocks {
        let (best, _plan) = queue.frames_for_build(parent, gas);
        let txs: Vec<Tx> = best.collect();
        let body = pairs(&txs);
        let (dropped, _) = queue.forget_mined_parallel(parent, body.len(), |i| body[i]);
        let hash = block_hash(n);
        queue.hold_own_block(n, hash, dropped);
        parent = hash;
        out.push(txs);
    }
    out
}

/// Stage 0: aligned frames are admitted once their senders are seeded,
/// and every build is the build the queue without a road makes.
#[test]
fn counting_the_road_admits_the_flood_and_changes_no_build() {
    let off = queue(RoadMode::Off);
    let counted = queue(RoadMode::Count);
    for q in [&off, &counted] {
        flood(q, 120, 0, 8, 40);
    }
    let a = chain_of(&off, 5, 150 * 21_000);
    let b = chain_of(&counted, 5, 150 * 21_000);
    assert_eq!(a.iter().map(|b| pairs(b)).collect::<Vec<_>>(), b.iter().map(|b| pairs(b)).collect::<Vec<_>>());
    assert_chain_valid(&b);
    let stats = counted.road_stats();
    // 8 rounds of 120 senders in frames of 40: 24 frames, every one aligned.
    assert_eq!((stats.frames, stats.txs), (24, 960), "{stats:?}");
    assert_eq!(stats.seeded, 120, "{stats:?}");
    assert_eq!(
        (stats.refused_unknown, stats.refused_gap, stats.refused_no_frame, stats.refused_dup_sender, stats.flushes),
        (0, 0, 0, 0, 0),
        "{stats:?}"
    );
    assert_eq!(off.road_stats(), RoadStats::default());
    assert_eq!(counted.road.senders(), 120);
    assert_eq!(counted.road.sender(&sender(7)).map(|s| s.next), Some(8));
}

/// A sender the lanes already hold joins at its lane's highest nonce + 1,
/// in one hold for all of the frame's new senders.
#[test]
fn a_sender_joins_at_its_lane_tail() {
    let q = queue(RoadMode::Off);
    // Lanes' arrivals before the road is on.
    push_members(&q, &[(sender(1), 0), (sender(2), 0)], 1);
    push_members(&q, &[(sender(1), 1), (sender(2), 1), (sender(3), 0)], 2);
    let q = q.with_frame_road(RoadMode::Count);
    push_members(&q, &[(sender(1), 2), (sender(2), 2), (sender(3), 1), (sender(4), 0)], 3);
    let stats = q.road_stats();
    assert_eq!((stats.frames, stats.seeded, stats.seed_holds), (1, 4, 1), "{stats:?}");
    assert_eq!(q.road.sender(&sender(1)).map(|s| s.next), Some(3));
    assert_eq!(q.road.sender(&sender(3)).map(|s| s.next), Some(2));
    assert_eq!(q.road.sender(&sender(4)).map(|s| s.next), Some(1));
}

/// A frame whose member skips its sender's next nonce, or names a sender
/// twice out of order, is refused with that reason; a member already on
/// the road invalidates the road, and its senders seed again from the
/// lanes, so the next aligned frame is admitted.
#[test]
fn a_gap_or_a_twice_named_sender_is_refused_and_flushes_the_road() {
    let q = queue(RoadMode::Count);
    push_members(&q, &[(sender(1), 0), (sender(2), 0)], 1);
    assert_eq!(q.road_stats().frames, 1);
    // sender(1) skips nonce 1.
    push_members(&q, &[(sender(1), 2), (sender(2), 1)], 2);
    let stats = q.road_stats();
    assert_eq!((stats.refused_gap, stats.flushes), (1, 1), "{stats:?}");
    assert_eq!(q.road.senders(), 0, "the flush clears the road's map");
    // Seeded again from the lanes (sender(1) holds 0 and 2: next 3).
    push_members(&q, &[(sender(1), 3), (sender(2), 2)], 3);
    let stats = q.road_stats();
    assert_eq!((stats.frames, stats.refused_gap), (2, 1), "{stats:?}");
    // A sender twice, not at consecutive nonces.
    push_members(&q, &[(sender(2), 3), (sender(1), 4), (sender(2), 5)], 4);
    let stats = q.road_stats();
    assert_eq!((stats.refused_dup_sender, stats.flushes), (1, 2), "{stats:?}");
    // Twice at consecutive nonces is admitted.
    push_members(&q, &[(sender(5), 0), (sender(5), 1), (sender(6), 0)], 5);
    assert_eq!(q.road_stats().frames, 3);
    assert_eq!(q.road.sender(&sender(5)).map(|s| s.next), Some(2));
}

/// A frame whose transactions do not match its record is refused as
/// `no_frame`; a refused frame whose senders were not yet on the road does
/// not flush, and moves their `next` past it.
#[test]
fn a_frame_without_a_matching_record_is_refused_without_a_flush() {
    let q = queue(RoadMode::Count);
    push_members(&q, &[(sender(1), 0)], 1);
    push_members(&q, &[(sender(2), 0)], 2);
    // A frame whose hashes are not its transactions'.
    let txs = vec![tx_hashed(sender(3), 0)];
    q.push_frame(
        txs,
        Some(NewFrame { id: frame_id(sender(3), 99), hashes: vec![B256::repeat_byte(0xee)], members: vec![(sender(3), 0)], gas: 21_000 }),
    );
    let stats = q.road_stats();
    assert_eq!((stats.refused_no_frame, stats.flushes), (1, 0), "{stats:?}");
    assert_eq!(q.road.sender(&sender(3)).map(|s| (s.next, s.on_road)), Some((1, false)));
    // Its sender's next frame is aligned.
    push_members(&q, &[(sender(3), 1)], 3);
    assert_eq!(q.road_stats().frames, 3);
}

/// A sender whose lane is empty but known (everything it had is in a
/// build's take) is not seeded: the frame is refused as `unknown`, and the
/// sender joins at its next frame, once the lanes hold the refused one.
#[test]
fn a_sender_with_an_empty_known_lane_is_refused_as_unknown() {
    let q = queue(RoadMode::Count);
    push_members(&q, &[(sender(1), 0), (sender(1), 1)], 1);
    let (best, _) = q.frames_for_build(block_hash(0), 10 * 21_000);
    assert_eq!(best.count(), 2);
    // Clear the road's map: a frame skipping a nonce of an on-road sender.
    push_members(&q, &[(sender(9), 0)], 2);
    push_members(&q, &[(sender(9), 5)], 3);
    assert_eq!(q.road_stats().flushes, 1);
    push_members(&q, &[(sender(1), 2)], 4);
    let stats = q.road_stats();
    assert_eq!(stats.refused_unknown, 1, "{stats:?}");
    push_members(&q, &[(sender(1), 3)], 5);
    assert_eq!(q.road.sender(&sender(1)).map(|s| s.next), Some(4));
}

/// `N42_ROAD_RESEED_AT_FLUSH`: a flush seeds its senders again from the
/// lanes it put their frames back in, so a sender whose lane a build then
/// takes empty is not refused as `unknown` at its next frame. Without it,
/// that sender stays unknown.
#[test]
fn a_flush_reseeds_its_senders_before_a_build_empties_their_lanes() {
    for reseed in [false, true] {
        let q = road_queue();
        q.road.set_reseed(reseed);
        push_members(&q, &[(sender(1), 0), (sender(1), 1)], 1);
        push_members(&q, &[(sender(1), 2), (sender(1), 3)], 2);
        assert_eq!(q.road_stats().frames, 2);
        // Another on-road sender's gap flushes the whole road into the
        // lanes, sender(1)'s frames with it.
        push_members(&q, &[(sender(9), 0)], 3);
        push_members(&q, &[(sender(9), 5)], 4);
        assert_eq!(q.road_stats().flushes, 1);
        // Builds take sender(1)'s lane empty.
        let taken: Vec<Tx> = chain_of(&q, 2, 100 * TX_GAS).into_iter().flatten().collect();
        assert_eq!(taken.iter().filter(|t| t.sender() == sender(1)).count(), 4);
        push_members(&q, &[(sender(1), 4)], 5);
        let stats = q.road_stats();
        if reseed {
            assert_eq!(stats.refused_unknown, 0, "{stats:?}");
            assert_eq!(q.road.sender(&sender(1)).map(|s| s.next), Some(5), "seeded at the flush, then admitted");
        } else {
            assert_eq!(stats.refused_unknown, 1, "{stats:?}");
        }
    }
}

/// `N42_ROAD_RESEED_AT_FLUSH`: a sender whose road frames a build already
/// took (nothing of it on the road or in the lanes at the flush) keeps its
/// `next` through the flush, so its next frame is admitted, not refused
/// as `unknown`.
#[test]
fn a_flush_keeps_the_next_of_a_sender_whose_frames_were_taken() {
    for reseed in [false, true] {
        let q = road_queue();
        q.road.set_reseed(reseed);
        push_members(&q, &[(sender(2), 0), (sender(2), 1)], 1);
        let taken: usize = chain_of(&q, 1, 100 * TX_GAS).iter().map(Vec::len).sum();
        assert_eq!(taken, 2);
        push_members(&q, &[(sender(9), 0)], 2);
        push_members(&q, &[(sender(9), 5)], 3);
        assert_eq!(q.road_stats().flushes, 1);
        push_members(&q, &[(sender(2), 2)], 4);
        let stats = q.road_stats();
        if reseed {
            assert_eq!(stats.refused_unknown, 0, "{stats:?}");
            assert_eq!(q.road.sender(&sender(2)).map(|s| s.next), Some(3));
        } else {
            assert_eq!(stats.refused_unknown, 1, "{stats:?}");
        }
    }
}

/// Transactions of an on-road sender that arrive without a frame flush
/// the road; those of a sender not on it only move its `next`.
#[test]
fn a_frameless_arrival_of_an_on_road_sender_flushes_the_road() {
    let q = queue(RoadMode::Count);
    push_members(&q, &[(sender(1), 0)], 1);
    q.push([tx_hashed(sender(2), 0)]);
    assert_eq!(q.road_stats().flushes, 0);
    q.push([tx_hashed(sender(1), 1)]);
    assert_eq!(q.road_stats().flushes, 1);
}

// ---- Stage 1: the road as the build's source (`N42_FRAME_ROAD=1`). ----

const TX_GAS: u64 = 21_000;

fn build(queue: &TxQueue<EthPooledTransaction>, parent: B256, txs: u64) -> (Vec<Tx>, FramePlan) {
    let (best, plan, _) = queue.frames_for_build_ahead(parent, txs * TX_GAS, SelectMode::Parallel, false);
    let sweep = best.is_debt_sweep();
    let taken: Vec<Tx> = best.collect();
    if !sweep {
        assert_eq!(plan.tx_count(), taken.len());
    }
    (taken, plan)
}

/// The own block's hand-off (forget + hold), then its canonical prune.
fn commit(queue: &TxQueue<EthPooledTransaction>, parent: B256, number: u64, txs: &[Tx]) -> B256 {
    let hash = block_hash(number);
    super::offlock_tests::seal(queue, parent, number, hash, txs);
    let mined = pairs(txs);
    let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
    queue.prune_block(number, hash, &mined, &hashes);
    hash
}

/// `len`, the gate's mirror against the locked depth, and `usable`, all at
/// `expect` (nothing parked in these tests).
fn assert_depth(queue: &TxQueue<EthPooledTransaction>, expect: usize) {
    assert_eq!(queue.len(), expect, "len");
    assert_eq!(queue.gate_len_locked(), expect, "the locked depth");
    assert_eq!(queue.gate_len(), expect, "the mirror");
    assert_eq!(queue.usable(), expect, "usable");
}

fn road_queue() -> TxQueue<EthPooledTransaction> {
    queue(RoadMode::On)
}

/// An aligned frame waits on the road, not in the lanes; a frame build
/// takes the road's frames whole and first, the chain is the chain the
/// lanes would have built, and a committed block retires its frames.
#[test]
fn road_frames_bypass_the_lanes_and_build_the_lanes_chain() {
    let off = queue(RoadMode::Off);
    let on = road_queue();
    for q in [&off, &on] {
        flood(q, 100, 0, 6, 50);
    }
    {
        let inner = on.lock_inner_quiet();
        assert_eq!(inner.len, 0, "nothing of the road is in the lanes");
    }
    assert_eq!(on.road.queued_ids().len(), 12);
    assert_depth(&on, 600);
    let mut blocks = [Vec::new(), Vec::new()];
    for (k, q) in [&off, &on].into_iter().enumerate() {
        let mut parent = block_hash(0);
        for n in 1..=4 {
            let (txs, plan) = build(q, parent, 150);
            assert_eq!(plan.frames.len(), 3, "three whole frames a block");
            parent = commit(q, parent, n, &txs);
            blocks[k].push(txs);
        }
    }
    assert_eq!(
        blocks[0].iter().map(|b| pairs(b)).collect::<Vec<_>>(),
        blocks[1].iter().map(|b| pairs(b)).collect::<Vec<_>>()
    );
    assert_chain_valid(&blocks[1]);
    assert_depth(&on, 0);
    let stats = on.road_stats();
    assert_eq!((stats.frames, stats.taken, stats.retired, stats.flushes), (12, 12, 12, 0), "{stats:?}");
    assert_eq!(on.road.taken_len(), 0);
}

/// The gate (R1): while a road sender still has entries in its lane, no
/// road frame is taken -- not even into a block with room left -- and once
/// a build has taken those entries, the child takes the road's frames.
#[test]
fn road_frames_wait_for_the_lane_debt() {
    let q = queue(RoadMode::Off);
    // Nonces 0-1 of 100 senders arrive through the lanes.
    flood(&q, 100, 0, 2, 50);
    let q = q.with_frame_road(RoadMode::On);
    // Nonces 2-3 seed at the lane tail and wait on the road.
    flood(&q, 100, 2, 2, 50);
    assert_eq!(q.road.queued_ids().len(), 4);
    assert_depth(&q, 400);
    let (first, plan) = build(&q, block_hash(0), 1_000);
    assert_eq!(first.len(), 200, "only the lanes' frames: {plan:?}");
    assert!(first.iter().all(|t| t.nonce() < 2));
    assert_eq!(q.road_stats().lane_debt, 200, "counted when the gate was asked");
    assert_eq!(q.road.queued_ids().len(), 4);
    assert_depth(&q, 200);
    let parent = commit(&q, block_hash(0), 1, &first);
    let (second, _) = build(&q, parent, 1_000);
    assert_eq!(second.len(), 200);
    assert!(second.iter().all(|t| t.nonce() >= 2));
    assert_eq!(q.road_stats().lane_debt, 0);
    assert_chain_valid(&[first, second]);
    assert_depth(&q, 0);
}

/// A build on the same parent again gives the previous build's road frames
/// back to the road's front, in their order; a block replaced at its height
/// gives its own back there too, ahead of its child's -- whichever comes
/// back first -- and the commit of the replacement retires them.
#[test]
fn road_frames_given_back_return_to_the_front_in_order() {
    let q = road_queue();
    flood(&q, 100, 0, 4, 50);
    let all = q.road.queued_ids();
    assert_eq!(all.len(), 8);
    // Block 1 takes frames 0-1 and is handed off; its child takes 2-3.
    let (b1, plan1) = build(&q, block_hash(0), 100);
    assert_eq!(plan1.frames.iter().map(|f| f.id).collect::<Vec<_>>(), all[..2]);
    let h1 = block_hash(1);
    super::offlock_tests::seal(&q, block_hash(0), 1, h1, &b1);
    let (b2, plan2) = build(&q, h1, 100);
    assert_eq!(plan2.frames.iter().map(|f| f.id).collect::<Vec<_>>(), all[2..4]);
    assert_eq!(b2.len(), 100);
    assert_depth(&q, 200);
    // The child again on the same parent: its frames come back first.
    let (again, plan) = build(&q, h1, 100);
    assert_eq!(plan.frames.iter().map(|f| f.id).collect::<Vec<_>>(), all[2..4]);
    assert_eq!(pairs(&again), pairs(&b2));
    assert_eq!(q.road_stats().handed_back, 2);
    assert_depth(&q, 200);
    // Another block takes height 1: block 1's frames go back to the front.
    q.prune_block(1, B256::repeat_byte(0x77), &[], &[]);
    assert_eq!(q.road.queued_ids(), [&all[..2], &all[4..]].concat());
    assert_depth(&q, 300);
    // A build on the genesis parent again: the child's take comes back
    // behind them, so the road is in admission order once more.
    let (c1, plan) = build(&q, block_hash(0), 100);
    assert_eq!(plan.frames.iter().map(|f| f.id).collect::<Vec<_>>(), all[..2]);
    assert_eq!(q.road.queued_ids(), all[2..]);
    assert_depth(&q, 300);
    assert_eq!(q.road_stats().flushes, 0);
    // Committed: retired, and nothing of them is offered again.
    let parent = commit(&q, block_hash(0), 1, &c1);
    assert_eq!(q.road.taken_len(), 0, "block 1's frames retired; the child's are queued again");
    let (c2, _) = build(&q, parent, 1_000);
    assert_eq!(c2.len(), 300);
    assert_chain_valid(&[c1, c2]);
    assert_depth(&q, 0);
}

/// A block's body is nonce-consecutive per sender across the road's part
/// and the lanes': road frames first, then the frames of a sender that
/// could not join the road (its lane empty but known), from the index.
#[test]
fn a_block_mixes_road_and_lane_frames_in_nonce_order() {
    let q = queue(RoadMode::Off);
    let x = sender(5_000);
    push_members(&q, &[(x, 0)], 1);
    // The block gas limit of every build here: the road refuses a frame
    // above the latest build's limit, and the flood's frames are 30 wide.
    let (b1, _) = build(&q, block_hash(0), 1_000);
    assert_eq!(b1.len(), 1);
    let parent = commit(&q, block_hash(0), 1, &b1);
    let q = q.with_frame_road(RoadMode::On);
    flood(&q, 60, 0, 2, 30);
    push_members(&q, &[(x, 1), (x, 2)], 2);
    assert_eq!(q.road_stats().refused_unknown, 1);
    assert_eq!(q.road.queued_ids().len(), 4);
    assert_depth(&q, 122);
    let (b2, plan) = build(&q, parent, 1_000);
    assert_eq!(plan.frames.len(), 5);
    assert_eq!(&pairs(&b2)[120..], &[(x, 1), (x, 2)]);
    assert_chain_valid(&[b1, b2]);
    assert_depth(&q, 0);
}

/// Lane debt no frame plan can take (a road sender's transaction that
/// reached its lane without a frame) shuts the gate; after a few builds
/// without progress the road is invalidated, its frames go to the lanes,
/// and the builds take them from there.
#[test]
fn a_gate_stuck_on_untakeable_debt_flushes_the_road() {
    let q = road_queue();
    q.road.set_debt_sweep(false);
    for s in 0..10 {
        q.push([tx_hashed(sender(s), 0)]);
    }
    flood(&q, 10, 1, 2, 10);
    assert_eq!(q.road.queued_ids().len(), 2);
    assert_depth(&q, 30);
    let mut parent = block_hash(0);
    let mut flushed_at = None;
    for n in 1..=12 {
        let (txs, _) = build(&q, parent, 1_000);
        if q.road_stats().flushes > 0 && flushed_at.is_none() {
            flushed_at = Some(n);
        }
        if !txs.is_empty() {
            parent = commit(&q, parent, n, &txs);
        }
    }
    let at = flushed_at.expect("the road was invalidated");
    assert!(at as u64 > ROAD_STUCK_BUILDS, "flushed at build {at}");
    assert_eq!(q.road_stats().len_txs, 0);
}

/// A road frame given back in part (a build's refusal, an untake) is not
/// a frame any more: it goes to the lanes, and so does the rest of the
/// road (an invalidation), every queued frame indexed there; the chain
/// stays valid and nothing is lost.
#[test]
fn a_partial_give_back_flushes_the_road_into_the_lanes() {
    let q = road_queue();
    flood(&q, 100, 0, 4, 50);
    let (b1, _) = build(&q, block_hash(0), 100);
    assert_eq!(b1.len(), 100);
    // The builder hands back the last transaction of the second frame.
    let tail = b1[99].clone();
    q.untake(vec![tail]);
    let stats = q.road_stats();
    assert_eq!((stats.flushes, stats.len_txs), (1, 0), "{stats:?}");
    assert_depth(&q, 301);
    let body: Vec<Tx> = b1[..99].to_vec();
    let parent = commit(&q, block_hash(0), 1, &body);
    // The frameless tail heads its lane: the frame plan cannot take it, and
    // the frames behind it of the same senders wait (as for any lanes frame
    // handed back in part). The others are taken from the index.
    let (b2, _) = build(&q, parent, 1_000);
    assert_eq!(b2.len(), 150);
    assert!(b2.iter().all(|t| t.sender() != b1[99].sender()));
    assert_chain_valid(&[body, b2]);
}

/// The plan prepared ahead takes the road's frames as the build's own plan
/// does, and the chain is the lanes' chain; a prepared plan holding road
/// frames is refused once a road sender has lane debt again, and its
/// frames go back to the road's front.
#[test]
fn a_prepared_plan_takes_road_frames_and_is_refused_on_new_debt() {
    let off = queue(RoadMode::Off);
    let on = road_queue();
    for q in [&off, &on] {
        flood(q, 100, 0, 8, 50);
    }
    let mut blocks = [Vec::new(), Vec::new()];
    for (k, q) in [&off, &on].into_iter().enumerate() {
        let mut parent = block_hash(0);
        for n in 1..=4 {
            let (txs, times) = super::offlock_tests::build(q, parent, 100 * TX_GAS);
            if n > 1 {
                assert!(times.ahead >= 1, "block {n} planned afresh: {times:?}");
            }
            parent = commit(q, parent, n, &txs);
            blocks[k].push(txs);
        }
    }
    assert_eq!(
        blocks[0].iter().map(|b| pairs(b)).collect::<Vec<_>>(),
        blocks[1].iter().map(|b| pairs(b)).collect::<Vec<_>>()
    );
    assert_chain_valid(&blocks[1]);
    // The last build's child plan is prepared and holds road frames 8-9.
    let queued = on.road.queued_ids();
    assert_eq!(queued.len(), 6);
    assert!(on.lock_inner_quiet().prepared.as_ref().is_some_and(|p| p.road_epoch != 0));
    // 800 flooded, 400 mined, 100 in the prepared plan (taken).
    assert_depth(&on, 300);
    // A road sender's transaction comes back to its lane (a lanes entry
    // given back): the gate is shut, so the prepared plan is refused.
    {
        let mut inner = on.lock_inner();
        let epoch = inner.road_epoch;
        assert_ne!(epoch, 0);
        inner.road_debt.insert(sender(0));
        let lane = inner.lanes.get_mut(&sender(0)).expect("a road sender has a lane");
        assert_eq!(lane.road, epoch);
        lane.by_nonce.insert(1_000, valid_for(tx_hashed(sender(0), 1_000), std::time::Instant::now(), TransactionOrigin::External));
        inner.len += 1;
    }
    let parent = block_hash(4);
    let (best, plan, times) = on.frames_for_build_ahead(parent, 100 * TX_GAS, SelectMode::Parallel, false);
    assert_eq!(times.ahead_discard, Some(AheadDiscard::Below), "{times:?}");
    assert!(plan.frames.is_empty(), "the gate is shut and the lanes hold no frame");
    drop(best);
    assert_eq!(on.road.queued_ids().len(), 8, "the prepared frames are on the road again");
    assert_eq!(&on.road.queued_ids()[2..], &queued[..]);
}

/// A full block's road take: the taken list (made on the planner's pool
/// past `ROAD_PARALLEL_CLONE`) is the body in order, what the hand-off
/// compares against.
#[test]
fn a_large_road_take_lists_the_body_in_order() {
    let q = road_queue();
    flood(&q, 1_000, 0, 20, 500);
    let (txs, plan) = build(&q, block_hash(0), 20_000);
    assert_eq!((txs.len(), plan.frames.len()), (20_000, 40));
    {
        let inner = q.lock_inner_quiet();
        let (_, taken) = inner.last_build.as_ref().expect("the build's taken list");
        assert!(taken.len() >= ROAD_PARALLEL_CLONE);
        assert!(taken.iter().zip(&txs).all(|(a, b)| Arc::ptr_eq(a, b)) && taken.len() == txs.len());
    }
    commit(&q, block_hash(0), 1, &txs);
    assert_depth(&q, 0);
    assert_eq!(q.road.taken_len(), 0);
}

/// A flush at full load puts thousands of frames in the lanes as the new
/// epoch's debt, and frames for the same senders keep reaching the road
/// while builds take that debt a bounded number of frames at a time: the
/// road is not flushed again while the takes make progress, and the gate
/// reopens once the flushed frames are taken (loop351 stage eu).
#[test]
fn a_flush_whose_debt_is_being_taken_does_not_flush_again() {
    let q = road_queue();
    q.road.set_reseed(true);
    flood(&q, 100, 0, 20, 50);
    assert_eq!(q.road.queued_ids().len(), 40);
    q.road_flush(road::FlushReason::GiveBack);
    assert_eq!(q.road_stats().flushes, 1);
    assert_depth(&q, 2_000);
    let mut parent = block_hash(0);
    let mut reopened = None;
    for n in 1..=30u64 {
        // One new frame per build for senders whose lanes are still debt:
        // admitted to the road (seeded past the lane tail at the flush).
        flood(&q, 50, 19 + n, 1, 50);
        let (txs, _) = build(&q, parent, 100);
        assert!(!txs.is_empty(), "build {n} took nothing");
        parent = commit(&q, parent, n, &txs);
        let stats = q.road_stats();
        assert_eq!((stats.flushes, stats.flushes_stuck), (1, 0), "build {n}: {stats:?}");
        if reopened.is_none() && stats.taken > 0 {
            assert_eq!(stats.lane_debt, 0, "{stats:?}");
            reopened = Some(n);
        }
    }
    let at = reopened.expect("the gate reopened");
    assert!(at as u64 > ROAD_STUCK_BUILDS, "reopened at build {at}");
}

/// The stuck rule itself: flat debt with frames taken every build waits
/// until the backstop; after a flush (and its cool-down) flat debt with
/// nothing taken flushes after [`ROAD_STUCK_BUILDS`] builds.
#[test]
fn the_stuck_flush_waits_for_the_takes_to_stall() {
    use std::sync::atomic::Ordering::Relaxed;
    let q = road_queue();
    let mut inner = q.lock_inner_quiet();
    inner.road.counters.lane_debt.store(5_000, Relaxed);
    for _ in 0..ROAD_STUCK_BACKSTOP_BUILDS {
        inner.builds += 1;
        inner.frames_planned += 240;
        inner.road_note_stuck();
    }
    assert_eq!(inner.road.counters.read().flushes, 0, "progress keeps the road");
    inner.builds += 1;
    inner.frames_planned += 240;
    inner.road_note_stuck();
    assert_eq!((inner.road.counters.read().flushes, inner.road.counters.read().flushes_stuck), (1, 1), "the backstop");
    inner.road.counters.lane_debt.store(5_000, Relaxed);
    let mark = inner.builds + 1;
    let mut fired = None;
    for _ in 0..2 * ROAD_STUCK_BUILDS {
        inner.builds += 1;
        inner.road_note_stuck();
        if fired.is_none() && inner.road.counters.read().flushes == 2 {
            fired = Some(inner.builds);
        }
    }
    assert_eq!(fired, Some(mark + ROAD_STUCK_BUILDS), "no takes: the first rule's window");
}

/// Debt no frame plan can take, with nothing indexed to take instead,
/// still flushes the road after [`ROAD_STUCK_BUILDS`] builds (the stuck
/// flush's first purpose), counted as a stuck flush.
#[test]
fn untakeable_debt_with_nothing_indexed_still_flushes() {
    let q = road_queue();
    q.road.set_debt_sweep(false);
    for s in 0..10 {
        q.push([tx_hashed(sender(s), 0)]);
    }
    flood(&q, 10, 1, 2, 10);
    assert_eq!(q.road.queued_ids().len(), 2);
    let mut parent = block_hash(0);
    let mut flushed_at = None;
    for n in 1..=16u64 {
        let (txs, _) = build(&q, parent, 1_000);
        if q.road_stats().flushes > 0 && flushed_at.is_none() {
            flushed_at = Some(n);
        }
        if !txs.is_empty() {
            parent = commit(&q, parent, n, &txs);
        }
    }
    let at = flushed_at.expect("the road was invalidated");
    assert!(at > ROAD_STUCK_BUILDS && at <= ROAD_STUCK_BUILDS + 2, "flushed at build {at}");
    let stats = q.road_stats();
    assert_eq!((stats.flushes, stats.flushes_stuck, stats.len_txs), (1, 1, 0), "{stats:?}");
}

/// Ten road senders whose nonce 0 reached the lanes without a frame (lane
/// debt no frame plan takes) and whose frames of nonces 1-2 wait on the
/// road; nothing indexed.
fn debt_only_queue() -> TxQueue<EthPooledTransaction> {
    let q = road_queue();
    q.road.set_debt_sweep(true);
    for s in 0..10 {
        q.push([tx_hashed(sender(s), 0)]);
    }
    flood(&q, 10, 1, 2, 10);
    assert_eq!(q.road.queued_ids().len(), 2);
    assert_eq!(q.frames_indexed(), 0);
    assert_depth(&q, 30);
    q
}

/// A debt-only lane state with frames on the road: the build's empty frame
/// plan is answered with a sweep of exactly the debt transactions, the road
/// is not touched, the gate is open afterwards, and the child takes the
/// road's frames (`N42_ROAD_DEBT_SWEEP`).
#[test]
fn a_debt_sweep_takes_only_the_debt_and_opens_the_gate() {
    let q = debt_only_queue();
    let queued = q.road.queued_ids();
    let (best, plan, _) = q.frames_for_build_ahead(block_hash(0), 1_000 * TX_GAS, SelectMode::Parallel, false);
    assert!(best.is_debt_sweep());
    assert!(plan.frames.is_empty());
    let swept: Vec<Tx> = best.collect();
    let mut got = pairs(&swept);
    got.sort_unstable();
    let mut want: Vec<(Address, u64)> = (0..10).map(|s| (sender(s), 0)).collect();
    want.sort_unstable();
    assert_eq!(got, want, "exactly the debt");
    assert_eq!(q.road.queued_ids(), queued, "the road's FIFO is untouched");
    let stats = q.road_stats();
    assert_eq!((stats.flushes, stats.flushes_stuck, stats.debt_sweeps, stats.lane_debt), (0, 0, 1, 0), "{stats:?}");
    assert!(q.lock_inner().road_gate_open(), "the gate is open after the sweep");
    assert_depth(&q, 20);
    let parent = commit(&q, block_hash(0), 1, &swept);
    let (road, plan) = build(&q, parent, 1_000);
    assert_eq!((road.len(), plan.frames.len()), (20, 2));
    assert!(road.iter().all(|t| t.nonce() >= 1));
    assert_chain_valid(&[swept, road]);
    assert_depth(&q, 0);
    assert_eq!(q.road_stats().flushes, 0);
}

/// Debt that keeps coming back (each build on the same parent gives the
/// previous sweep back to the lanes) is swept again every build: no stuck
/// flush and no give-back flush across 30 builds.
#[test]
fn recurring_debt_is_swept_without_a_stuck_flush() {
    let q = debt_only_queue();
    let queued = q.road.queued_ids();
    for n in 1..=30u64 {
        let (txs, plan) = build(&q, block_hash(0), 1_000);
        assert!(plan.frames.is_empty(), "build {n}");
        assert_eq!(txs.len(), 10, "build {n}: the debt");
        let stats = q.road_stats();
        assert_eq!((stats.flushes, stats.flushes_stuck, stats.debt_sweeps), (0, 0, n), "build {n}: {stats:?}");
    }
    assert_eq!(q.road.queued_ids(), queued);
}

/// The switch off keeps the old behaviour: no sweep, the build takes
/// nothing while the debt holds the gate shut.
#[test]
fn the_debt_sweep_switch_off_takes_nothing() {
    let q = debt_only_queue();
    q.road.set_debt_sweep(false);
    let (txs, plan) = build(&q, block_hash(0), 1_000);
    assert!(txs.is_empty() && plan.frames.is_empty());
    assert_eq!(q.road_stats().debt_sweeps, 0);
}

/// One build with the continuous preparation (`N42_PLAN_AHEAD_WAIT_MS`)
/// starting after it, every transaction taken, and the plan's body if one
/// was handed over (waited for up to 2 s).
fn build_continuous(
    queue: &TxQueue<EthPooledTransaction>,
    parent: B256,
    txs: u64,
) -> (Vec<Tx>, FrameSelectTimes, Option<Vec<(Address, u64)>>) {
    let (mut best, _plan, times) = queue.frames_for_build_ahead(parent, txs * TX_GAS, SelectMode::Parallel, true);
    let body = match best.take_prepared_body_within(std::time::Duration::from_secs(2)).0 {
        PreparedBodyTake::Ready(body, _) => body.downcast::<Vec<(Address, u64)>>().ok().map(|boxed| *boxed),
        _ => None,
    };
    let taken: Vec<Tx> = best.by_ref().collect();
    drop(best);
    (taken, times, body)
}

/// `N42_PLAN_AHEAD_ROAD_RETRY`: a continuously prepared plan left short at
/// the take is filled by frames admitted to the road afterwards (the road
/// bypasses the frame index, whose insert count was the only retry), its
/// body made once, for the full plan, and the next build takes both with
/// no timed-out wait and no top-up. Without the switch the same build
/// waits out the whole wait and tops the plan up itself, without a body.
#[test]
fn a_short_continuous_plan_is_filled_from_road_arrivals() {
    for retry in [false, true] {
        let q = queue(RoadMode::On).with_plan_ahead_wait(if retry { 2_000 } else { 60 }).with_plan_ahead_road_retry(retry, 2_000);
        let hook_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&hook_calls);
        q.set_plan_ahead_hook(Arc::new(move |segments: &[(FrameTxs<EthPooledTransaction>, usize)], _plan: &FramePlan| {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let all: Vec<Tx> = segments.iter().flat_map(|(txs, taken)| txs[..*taken].to_vec()).collect();
            Some(Box::new(pairs(&all)) as PreparedBody)
        }));
        // Rounds 0-1 of 100 senders in frames of 50: four frames on the road.
        flood(&q, 100, 0, 2, 50);
        let (first, _, _) = build_continuous(&q, block_hash(0), 150);
        assert_eq!(first.len(), 150, "retry {retry}");
        // The one frame left is planned for the next build: short.
        let at = std::time::Instant::now();
        while q.lock_inner_quiet().prepared.is_none() {
            assert!(at.elapsed() < std::time::Duration::from_secs(2), "retry {retry}: no plan prepared");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let parent = commit(&q, block_hash(0), 1, &first);
        // Two more rounds arrive, on the road only.
        flood(&q, 100, 2, 2, 50);
        assert_eq!(q.frames_indexed(), 0, "retry {retry}: the road bypasses the index");
        if retry {
            let at = std::time::Instant::now();
            while !q.lock_inner_quiet().prepared.as_ref().is_some_and(|p| p.full(150 * TX_GAS)) {
                assert!(at.elapsed() < std::time::Duration::from_secs(2), "the short plan was never filled");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        let (second, times, body) = build_continuous(&q, parent, 150);
        assert_eq!(second.len(), 150, "retry {retry}");
        if retry {
            assert!(!times.ahead_wait_timeout, "{times:?}");
            assert_eq!(times.ahead, 1, "{times:?}");
            assert_eq!(body.as_deref(), Some(pairs(&second).as_slice()), "the body is the full plan's");
            // One body for the second build's plan: the short plan had none.
            assert_eq!(hook_calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        } else {
            assert!(times.ahead_wait_timeout, "{times:?}");
            assert_eq!(times.ahead, 2, "{times:?}");
            assert!(body.is_none());
        }
        assert_chain_valid(&[first, second]);
    }
}

/// `N42_PLAN_AHEAD_ROAD_RETRY`: frames land on the road while the deferred
/// body of a short plan (its deferral ran out) is being made. Either the
/// preparer tops the plan up once the hook returns -- the stale body is
/// dropped, the full plan gets a body of its own, and the build takes
/// exactly that plan and that body -- or the build starts first and tops
/// the plan up itself, without a body. Either way the two blocks hold
/// every transaction once, in a valid chain, and no body names a
/// transaction its block does not carry.
#[test]
fn a_top_up_landing_while_a_deferred_body_is_made_loses_and_repeats_nothing() {
    for build_tops_up in [false, true] {
        let q = queue(RoadMode::On)
            .with_plan_ahead_wait(if build_tops_up { 50 } else { 2_000 })
            .with_plan_ahead_road_retry(true, 5);
        let (entered_tx, entered) = std::sync::mpsc::channel::<usize>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(parking_lot::Mutex::new(released));
        let hook_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&hook_calls);
        let entered_tx = parking_lot::Mutex::new(entered_tx);
        q.set_plan_ahead_hook(Arc::new(move |segments: &[(FrameTxs<EthPooledTransaction>, usize)], _plan: &FramePlan| {
            let all: Vec<Tx> = segments.iter().flat_map(|(txs, taken)| txs[..*taken].to_vec()).collect();
            if counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                // The first body (the short plan's, after its deferral):
                // held until the test has landed more frames.
                let _ = entered_tx.lock().send(all.len());
                let _ = released.lock().recv();
            }
            Some(Box::new(pairs(&all)) as PreparedBody)
        }));
        flood(&q, 100, 0, 2, 50);
        let (first, _, _) = build_continuous(&q, block_hash(0), 150);
        assert_eq!(first.len(), 150);
        // The one frame left is planned short; its deferral (5 ms) runs out
        // and its body is being made.
        let short = entered.recv_timeout(std::time::Duration::from_secs(2)).expect("the short plan's body began");
        assert_eq!(short, 50, "build_tops_up {build_tops_up}");
        let parent = commit(&q, block_hash(0), 1, &first);
        flood(&q, 100, 2, 2, 50);
        let (second, times, body) = if build_tops_up {
            // The build starts with the hook still held: it waits out its
            // 50 ms for a full plan, then tops the short plan up itself.
            let built = build_continuous_holding(&q, parent, 150, &release);
            assert_eq!(built.1.ahead, 2, "{:?}", built.1);
            assert!(built.2.is_none(), "a topped-up plan's body is not the plan's");
            built
        } else {
            release.send(()).expect("hook waiting");
            let at = std::time::Instant::now();
            while !q.lock_inner_quiet().prepared.as_ref().is_some_and(|p| p.full(150 * TX_GAS)) {
                assert!(at.elapsed() < std::time::Duration::from_secs(2), "the short plan was never filled");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let built = build_continuous(&q, parent, 150);
            assert_eq!(built.1.ahead, 1, "{:?}", built.1);
            assert_eq!(built.2.as_deref(), Some(pairs(&built.0).as_slice()), "the body is the full plan's");
            assert_eq!(hook_calls.load(std::sync::atomic::Ordering::Relaxed), 2, "the short plan's body and the full plan's");
            built
        };
        let _ = times;
        assert_eq!(second.len(), 150, "build_tops_up {build_tops_up}");
        if let Some(body) = &body {
            assert_eq!(body.as_slice(), pairs(&second).as_slice());
        }
        let mut seen = std::collections::HashSet::new();
        for (sender, nonce) in pairs(&first).into_iter().chain(pairs(&second)) {
            assert!(seen.insert((sender, nonce)), "{sender} nonce {nonce} twice");
        }
        assert_chain_valid(&[first, second]);
    }
}

/// [`build_continuous`], releasing the plan-ahead hook once the build's
/// selection has returned (the hook held through the build's start).
fn build_continuous_holding(
    queue: &TxQueue<EthPooledTransaction>,
    parent: B256,
    txs: u64,
    release: &std::sync::mpsc::Sender<()>,
) -> (Vec<Tx>, FrameSelectTimes, Option<Vec<(Address, u64)>>) {
    let (mut best, _plan, times) = queue.frames_for_build_ahead(parent, txs * TX_GAS, SelectMode::Parallel, true);
    release.send(()).expect("hook waiting");
    let body = match best.take_prepared_body_within(std::time::Duration::from_secs(2)).0 {
        PreparedBodyTake::Ready(body, _) => body.downcast::<Vec<(Address, u64)>>().ok().map(|boxed| *boxed),
        _ => None,
    };
    let taken: Vec<Tx> = best.by_ref().collect();
    drop(best);
    (taken, times, body)
}

/// `N42_PLAN_AHEAD_ROAD_RETRY` with a slow body hook (what
/// `N42_PLAN_AHEAD_PARTS=1` makes it: the frame layout and transactions root
/// on top of the keys and transactions): a build that takes a plan whose
/// deferred body the preparer is still making waits for that body past the
/// build's own bound and gets it, instead of a late body and its parts made
/// inline (loop351 FUL: 376 of 2,744 builds). A body made the one-shot way
/// (no road retry) is still taken under the build's bound only.
#[test]
fn a_build_waits_for_a_deferred_body_being_made_past_its_own_bound() {
    for retry in [true, false] {
        let q = queue(RoadMode::On).with_plan_ahead_wait(2_000).with_plan_ahead_road_retry(retry, 2_000);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        q.set_plan_ahead_hook(Arc::new(move |segments: &[(FrameTxs<EthPooledTransaction>, usize)], _plan: &FramePlan| {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // The slow body: 30 ms, well past the build's 2 ms bound.
            std::thread::sleep(std::time::Duration::from_millis(30));
            let all: Vec<Tx> = segments.iter().flat_map(|(txs, taken)| txs[..*taken].to_vec()).collect();
            Some(Box::new(pairs(&all)) as PreparedBody)
        }));
        // Two rounds of 100 senders: the first build takes 100, the plan
        // prepared after it holds the other 100 and is full at once.
        flood(&q, 100, 0, 2, 50);
        let (first, _, _) = build_continuous(&q, block_hash(0), 100);
        assert_eq!(first.len(), 100, "retry {retry}");
        let parent = commit(&q, block_hash(0), 1, &first);
        let at = std::time::Instant::now();
        while !q.lock_inner_quiet().prepared.as_ref().is_some_and(|p| p.full(100 * TX_GAS) && p.body.is_some()) {
            assert!(at.elapsed() < std::time::Duration::from_secs(2), "retry {retry}: no full plan with a body slot");
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        let (mut best, _plan, times) = q.frames_for_build_ahead(parent, 100 * TX_GAS, SelectMode::Parallel, true);
        assert_eq!(times.ahead, 1, "retry {retry}: {times:?}");
        let (take, waited_us, _) = best.take_prepared_body_probed(std::time::Duration::from_millis(2));
        let second: Vec<Tx> = best.by_ref().collect();
        drop(best);
        assert_eq!(second.len(), 100, "retry {retry}");
        match (retry, take) {
            (true, PreparedBodyTake::Ready(body, _)) => {
                let body = body.downcast::<Vec<(Address, u64)>>().expect("the hook's body");
                assert_eq!(body.as_slice(), pairs(&second).as_slice(), "the body is the plan's");
                assert!(waited_us > 2_000, "waited past the build's bound: {waited_us} us");
            }
            (false, PreparedBodyTake::Late) => assert!(waited_us < 20_000, "{waited_us} us"),
            (retry, _) => panic!("retry {retry}: unexpected take after {waited_us} us"),
        }
        assert_chain_valid(&[first, second]);
    }
}

// ---- `N42_INGEST_SHORT_ADMIT`: frames prepared off the admitter. ----

/// A frame's transactions and record; `spoil` gives a wrong first hash.
fn frame_for(members: &[(Address, u64)], gas: u64, salt: u64, spoil: bool) -> (Vec<EthPooledTransaction>, NewFrame) {
    let txs: Vec<EthPooledTransaction> = members.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
    let mut hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
    if spoil {
        hashes[0] = B256::repeat_byte(0xee);
    }
    let id = frame_id(members[0].0, members[0].1.wrapping_mul(7_919) ^ salt);
    (txs, NewFrame { id, hashes, members: members.to_vec(), gas })
}

/// The road's counters without the lock times, which differ by nature.
fn decisions(queue: &TxQueue<EthPooledTransaction>) -> RoadStats {
    RoadStats { admit_wait_ns: 0, admit_wait_max_ns: 0, admit_hold_ns: 0, ..queue.road_stats() }
}

/// A frame prepared on its recovery thread is decided as an unprepared one:
/// the same admissions, reasons, flushes and sender entries, and the same
/// builds, over frames with gaps, senders named twice (in and out of
/// order), new senders, wrong records and too much gas.
#[test]
fn a_prepared_frame_is_decided_as_an_unprepared_one() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut roll = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let mut seen = [0u64; 6];
    for case in 0..60u64 {
        let (plain, short) = (road_queue(), road_queue());
        let mut next = [0u64; 24];
        let mut parent = block_hash(0);
        for round in 0..40u64 {
            let mut members = Vec::new();
            for _ in 0..=roll(30) {
                let s = roll(24) as usize;
                // Now and then a nonce is skipped or sent again.
                let nonce = match roll(150) {
                    0 => next[s] + 1,
                    1 => next[s].saturating_sub(1),
                    _ => next[s],
                };
                next[s] = next[s].max(nonce + 1);
                members.push((sender(s as u64 + 1), nonce));
            }
            let gas = if roll(40) == 0 { 10_000 * TX_GAS } else { TX_GAS * members.len() as u64 };
            let spoil = roll(40) == 0;
            let salt = case * 1_000 + round;
            let (txs, frame) = frame_for(&members, gas, salt, spoil);
            plain.push_frame(txs, Some(frame));
            let (txs, frame) = frame_for(&members, gas, salt, spoil);
            let prepared = short.prepare_frame(txs, Some(frame));
            assert_eq!((prepared.len(), prepared.is_noted()), (members.len(), true));
            short.push_prepared(prepared);
            assert_eq!(decisions(&plain), decisions(&short), "case {case} round {round}");
            for s in 1..=24 {
                let entry =
                    |q: &TxQueue<EthPooledTransaction>| q.road.sender(&sender(s)).map(|e| (e.next, e.on_road, e.stamp));
                assert_eq!(entry(&plain), entry(&short), "case {case} round {round} sender {s}");
            }
            if round % 7 == 6 {
                let (a, _) = build(&plain, parent, 60);
                let (b, _) = build(&short, parent, 60);
                assert_eq!(pairs(&a), pairs(&b), "case {case} round {round}");
                let sealed = commit(&plain, parent, salt + 1, &a);
                assert_eq!(sealed, commit(&short, parent, salt + 1, &b));
                parent = sealed;
            }
        }
        let s = decisions(&short);
        let made =
            [s.frames, s.refused_gap, s.refused_dup_sender, s.refused_no_frame, s.refused_oversize, s.flushes];
        seen.iter_mut().zip(made).for_each(|(sum, n)| *sum += n);
    }
    // Every kind of decision was made.
    assert!(seen.iter().all(|n| *n > 0), "{seen:?}");
}

/// Connections push at once, each its own senders in order, their frames
/// prepared by other threads in any order: every frame is admitted whole
/// and each sender's nonces stay in order through the builds.
#[test]
fn prepared_frames_of_many_connections_keep_each_senders_order() {
    const LANES: u64 = 8;
    const FRAMES: u64 = 40;
    const SENDERS: u64 = 20;
    let q = road_queue();
    std::thread::scope(|scope| {
        for lane in 0..LANES {
            let q = &q;
            scope.spawn(move || {
                let mut ready: Vec<_> = std::thread::scope(|inner| {
                    let handles: Vec<_> = (0..FRAMES)
                        .rev()
                        .map(|f| {
                            inner.spawn(move || {
                                let members: Vec<(Address, u64)> = (0..SENDERS * 3)
                                    .map(|i| (sender(1 + lane * SENDERS + i % SENDERS), f * 3 + i / SENDERS))
                                    .collect();
                                let gas = TX_GAS * members.len() as u64;
                                let (txs, frame) = frame_for(&members, gas, lane * 100 + f, false);
                                (f, q.prepare_frame(txs, Some(frame)))
                            })
                        })
                        .collect();
                    handles.into_iter().map(|h| h.join().expect("prepared")).collect()
                });
                ready.sort_by_key(|(f, _)| *f);
                for (_, prepared) in ready {
                    q.push_prepared(prepared);
                }
            });
        }
    });
    let stats = q.road_stats();
    let txs = LANES * FRAMES * SENDERS * 3;
    assert_eq!((stats.frames, stats.txs, stats.flushes), (LANES * FRAMES, txs, 0), "{stats:?}");
    assert!(stats.admit_locks >= stats.frames && stats.admit_hold_ns > 0, "{stats:?}");
    let blocks = chain_of(&q, 30, 1_000 * TX_GAS);
    assert_chain_valid(&blocks);
    assert_eq!(blocks.iter().map(Vec::len).sum::<usize>() as u64, txs);
}

/// What the two doors cost with the common corpus's shape (48 connections,
/// 166 senders each, frames of 500): run by hand,
/// `cargo test --release -p n42-tx-queue -- --ignored --nocapture short_admit_cost`.
#[test]
#[ignore = "a measurement, not a check"]
fn short_admit_cost() {
    const SENDERS: u64 = 166;
    const FRAMES: u64 = 300;
    let lanes: u64 = std::env::var("LANES").ok().and_then(|v| v.parse().ok()).unwrap_or(4);
    for short in [false, true, false, true] {
        let q = TxQueue::with_run_length(8).with_frame_road(RoadMode::On);
        let start = std::sync::Barrier::new(lanes as usize);
        let pushing = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|scope| {
            for lane in 0..lanes {
                let (q, start, pushing) = (&q, &start, &pushing);
                scope.spawn(move || {
                    let frames: Vec<_> = (0..FRAMES)
                        .map(|f| {
                            let members: Vec<(Address, u64)> = (f * 500..(f + 1) * 500)
                                .map(|i| (sender(1 + lane * SENDERS + i % SENDERS), i / SENDERS))
                                .collect();
                            frame_for(&members, TX_GAS * 500, lane * 1_000 + f, false)
                        })
                        .collect();
                    let mut ready: Vec<_> = frames
                        .into_iter()
                        .map(|(txs, frame)| if short { Ok(q.prepare_frame(txs, Some(frame))) } else { Err((txs, frame)) })
                        .collect();
                    start.wait();
                    let at = std::time::Instant::now();
                    for frame in ready.drain(..) {
                        match frame {
                            Ok(prepared) => q.push_prepared(prepared),
                            Err((txs, frame)) => q.push_frame(txs, Some(frame)),
                        }
                    }
                    pushing.fetch_add(at.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
                });
            }
        });
        let s = q.road_stats();
        assert_eq!((s.frames, s.flushes), (lanes * FRAMES, 0), "{s:?}");
        println!(
            "short {short}: push {} us a frame, shard locks waited {} us, held {} us a frame",
            pushing.into_inner() / s.frames / 1_000,
            s.admit_wait_ns / s.frames / 1_000,
            s.admit_hold_ns as f64 / s.frames as f64 / 1_000.0
        );
    }
}

fn valid_frame(first: u64, count: u64) -> Vec<Arc<ValidPoolTransaction<EthPooledTransaction>>> {
    let now = std::time::Instant::now();
    (first..first + count).map(|i| valid_for(tx_hashed(sender(1 + i % 166), i), now, TransactionOrigin::External)).collect()
}

/// A frame indexed in one step leaves what single inserts leave: the same
/// transactions, the same order for the bound to evict by, over frames that
/// repeat known transactions, run past the bound and follow removals.
#[test]
fn a_frame_indexed_at_once_is_indexed_as_one_by_one() {
    let (single, whole) = (HashIndex::new(2_000), HashIndex::new(2_000));
    let mut gone: Vec<B256> = Vec::new();
    for round in 0..40u64 {
        // Every third frame starts inside the one before it.
        let frame = valid_frame(round * 150 - if round % 3 == 2 { 70 } else { 0 }, 1 + (round * 37) % 160);
        frame.iter().for_each(|valid| single.insert(valid));
        whole.insert_all(&frame);
        gone.extend(frame.iter().step_by(3).map(|valid| *valid.hash()));
        if round % 5 == 4 {
            let mut a: Vec<B256> = single.remove_all(&gone).iter().map(|t| *t.hash()).collect();
            let mut b: Vec<B256> = whole.remove_all(&gone).iter().map(|t| *t.hash()).collect();
            a.sort_unstable();
            b.sort_unstable();
            assert_eq!(a, b, "round {round}");
            gone.clear();
        }
        for (a, b) in single.shards.iter().zip(&whole.shards) {
            let (a, b) = (a.read(), b.read());
            assert_eq!((&a.order, a.removed), (&b.order, b.removed), "round {round}");
            assert_eq!(a.by_hash.len(), b.by_hash.len(), "round {round}");
            assert!(a.by_hash.iter().all(|(hash, t)| b.by_hash.get(hash).is_some_and(|other| Arc::ptr_eq(t, other))));
        }
    }
    assert!(!single.shards.iter().all(|shard| shard.read().by_hash.is_empty()));
}

/// The by-hash index filled one by one and a frame at a time, `THREADS`
/// threads each pushing its own frames while a block's worth (326,000)
/// leaves whenever twice that is held: run by hand,
/// `cargo test --release -p n42-tx-queue -- --ignored --nocapture index_fill_cost`.
#[test]
#[ignore = "a measurement, not a check"]
fn index_fill_cost() {
    const FRAMES: u64 = 2_600;
    let threads: u64 = std::env::var("THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let share = FRAMES / threads;
    let frames: Vec<Vec<Vec<_>>> =
        (0..threads).map(|t| (0..share).map(|f| valid_frame((t * share + f) * 500, 500)).collect()).collect();
    for whole in [false, true, false, true, false, true] {
        let index = HashIndex::new(4_000_000);
        // The maps grown and a window held, outside the clock.
        for frame in frames.iter().flatten() {
            index.insert_all(frame);
        }
        let all: Vec<B256> = frames.iter().flatten().flatten().map(|valid| *valid.hash()).collect();
        drop(index.remove_all(&all));
        let ns = std::sync::atomic::AtomicU64::new(0);
        let start = std::sync::Barrier::new(threads as usize);
        std::thread::scope(|scope| {
            for mine in &frames {
                let (index, ns, start) = (&index, &ns, &start);
                scope.spawn(move || {
                    start.wait();
                    for (at, frame) in mine.iter().enumerate() {
                        let begun = std::time::Instant::now();
                        if whole {
                            index.insert_all(frame);
                        } else {
                            frame.iter().for_each(|valid| index.insert(valid));
                        }
                        ns.fetch_add(begun.elapsed().as_nanos() as u64, std::sync::atomic::Ordering::Relaxed);
                        // Two blocks behind, a block leaves (this thread's part of it).
                        let block = (652 / threads as usize).max(1);
                        if at + 1 >= 2 * block && (at + 1) % block == 0 {
                            let from = at + 1 - 2 * block;
                            let hashes: Vec<B256> =
                                mine[from..from + block].iter().flatten().map(|valid| *valid.hash()).collect();
                            drop(index.remove_all(&hashes));
                        }
                    }
                });
            }
        });
        println!(
            "threads {threads}, {}: {:.3} us a transaction",
            if whole { "a frame at once" } else { "one by one     " },
            ns.into_inner() as f64 / 1_000.0 / (threads * share * 500) as f64
        );
    }
}
