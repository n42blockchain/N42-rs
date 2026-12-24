// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The room for ranges ([`super::range_room`]): what a listed member is served
//! while the shared room is taken, and that a reply never ends after one block
//! for a bound of this node's own.

use super::range_room::{Allowance, RangeRoom, RANGE_WAIT};
use super::*;
use n42_h2_execution::{ExecutionLayer, MockBehaviour};
use n42_h2_net::sync_v11::bodies::{RangeV2Reply, RangeV2Request};
use n42_h2_net::sync_v11::frame::EndReason;
use std::time::Instant;

/// The largest block at a gas limit of 30M, in bytes.
const LARGEST: usize = 3_131_072;

/// Blocks 1..=`count` of `len` bytes each in `el`; the last one's hash.
async fn fill(el: &MockExecutionLayer, count: u64, len: usize) -> B256 {
    let mut parent = B256::ZERO;
    for number in 1..=count {
        let (_, mut header, _) = block(number, parent);
        let mut encode = |tx: usize| {
            let txs = [alloy_primitives::Bytes::from(vec![2u8; tx])];
            header.transactions_root = alloy_consensus::proofs::ordered_trie_root_encoded(&txs);
            n42_h2_net::encode_block_rlp_raw(&header, &txs, &[], None)
        };
        let near = len - 1_000;
        let beside = encode(near).len() - near;
        let rlp = encode(len - beside);
        assert_eq!(rlp.len(), len);
        let decoded = n42_h2_net::decode_block_rlp_raw(&rlp, HeaderProfile::Ethereum).expect("decodes");
        parent = decoded.block_hash;
        within(el.new_payload(decoded.execution_data())).await.expect("accepted");
    }
    parent
}

/// A server with four blocks of `len` bytes on a chain whose largest block has
/// `largest`, and `shared` bytes for everybody.
async fn server(len: usize, largest: usize, shared: usize) -> (Rig, B256) {
    let mut rig = node(1, 0, None).await;
    let tip = fill(&rig.el, 4, len).await;
    rig.svc.committed_height = Some(4);
    rig.svc.range_room = RangeRoom::new(largest);
    rig.svc.serve_bytes = Arc::new(tokio::sync::Semaphore::new(shared >> 10));
    (rig, tip)
}

/// How a range is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    V1,
    /// With the asker's `max_bytes`.
    V2(u64),
}

/// A reply not sent yet, with all it holds.
struct Reply {
    blocks: usize,
    end: Option<EndReason>,
    _held: (ServedRange, ServeSlot),
}

/// Blocks 1..=4 asked for by `peer`, as the event's handler serves them;
/// `Err`: refused, with whether for the byte rate.
async fn ask(rig: &mut Rig, peer: PeerId, wire: Wire, ceiling: ServeCeiling) -> Result<Reply, bool> {
    let (slot, allowance) = rig.svc.admit_range(peer, true)?.place().await?;
    let budget = rig.svc.serve_bytes.clone();
    Ok(match wire {
        Wire::V1 => {
            let request = RangeRequest { start: 1, count: 4, step: 1 };
            let range = serve_range_metered(&rig.el, request, &budget, ceiling, allowance).await;
            Reply { blocks: range.rlps.len(), end: None, _held: (range, slot) }
        }
        Wire::V2(max_bytes) => {
            let request = RangeV2Request { start: 1, count: 4, max_bytes, flags: 0 };
            let (reply, range) = serve_range_v2_metered(&rig.el, request, &budget, ceiling, allowance).await;
            let RangeV2Reply::Served { payloads, end } = reply else { panic!("served") };
            Reply { blocks: payloads.len(), end: end.map(|end| end.reason), _held: (range, slot) }
        }
    })
}

/// Unlisted peers ask until none of them gets a block; what they were given
/// stays unsent.
async fn others_take_all(rig: &mut Rig) -> Vec<Reply> {
    let mut held = Vec::new();
    for _ in 0..=MAX_SERVES_IN_FLIGHT {
        let other = PeerId::random();
        match ask(rig, other, Wire::V1, ServeCeiling::Height(4)).await {
            Ok(reply) if reply.blocks > 0 => held.push(reply),
            _ => break,
        }
    }
    // The places too.
    for _ in 0..MAX_SERVES_IN_FLIGHT {
        if let Some(slot) = ServeSlot::take(&rig.svc.serve_slots, PeerId::random()) {
            let range = ServedRange { rlps: Vec::new(), held: None, short_of_budget: false, ceiling: 0, restored: None };
            held.push(Reply { blocks: 0, end: None, _held: (range, slot) });
        }
    }
    held
}

/// A listed member is served two of the chain's largest blocks at once while
/// the others hold every place and every byte: over both protocols, with the
/// committed height known and right after a restart, when only the restored
/// commit's hash is.
#[tokio::test]
async fn a_listed_member_gets_two_of_the_largest_blocks_while_the_others_take_all() {
    for bulk in [false, true] {
        for restarted in [false, true] {
            for wire in [Wire::V1, Wire::V2(0), Wire::V2(8 << 20)] {
                let what = format!("bulk {bulk}, restarted {restarted}, {wire:?}");
                // Room for three of the blocks and a half.
                let (mut rig, tip) = server(LARGEST, LARGEST, 3 * LARGEST + LARGEST / 2).await;
                rig.el.set_behaviour(MockBehaviour { bulk_ranges: bulk, ..Default::default() });
                let member = PeerId::random();
                assert!(rig.svc.view_certs.add_member(member));
                let held = others_take_all(&mut rig).await;
                assert!(held.iter().any(|reply| reply.blocks > 0), "{what}");
                assert_eq!(slots_taken(&rig.svc.serve_slots), MAX_SERVES_IN_FLIGHT, "{what}");
                assert!(rig.svc.serve_bytes.available_permits() < LARGEST >> 10, "{what}");
                let ceiling = if restarted { ServeCeiling::Block(tip, 0) } else { ServeCeiling::Height(4) };
                let asked = Instant::now();
                let reply = within(ask(&mut rig, member, wire, ceiling)).await.expect("served");
                assert_eq!(reply.blocks, 2, "{what}");
                assert!(asked.elapsed() < RANGE_WAIT, "{what}: at once");
                assert_eq!(rig.svc.admit_range(PeerId::random(), true).err(), Some(false), "{what}: another is refused");
            }
        }
    }
}

/// The members a node was configured with are listed before any connection
/// proved a key.
#[tokio::test]
async fn a_configured_member_is_listed_from_the_start() {
    let other = node(1, 0, None).await;
    let rig = node(1, 0, Some(other.addr.clone())).await;
    assert!(rig.svc.is_member_peer(other.svc.transport.local_peer_id()));
    assert!(!rig.svc.is_member_peer(&PeerId::random()));
}

#[test]
fn the_kept_places_have_room_for_two_of_the_largest_blocks() {
    for (largest, places) in [(LARGEST, 16), (48_131_072, 5), (64 << 20, 4), (0, 16)] {
        let room = RangeRoom::new(largest);
        assert_eq!(room.place_bytes, 2 * largest.max(1));
        let taken: Vec<_> = std::iter::from_fn(|| ServeSlot::take(&room.kept, PeerId::random())).take(100).collect();
        assert_eq!(taken.len(), places, "{largest}");
        assert!(places * room.place_bytes <= 512 << 20, "{largest}");
    }
}

/// A peer's byte rate and the length of the bulk read do not end a reply after
/// one block; the asker's own `max_bytes` does.
#[tokio::test]
async fn only_the_askers_bound_ends_a_reply_after_one_block() {
    let len = 4_096;
    let (mut rig, _) = server(len, LARGEST, 1 << 20).await;
    let ceiling = ServeCeiling::Height(4);
    for wire in [Wire::V1, Wire::V2(0)] {
        // Used up by the first block.
        rig.svc.range_rate = (0.0, 1_000.0);
        rig.svc.range_buckets.clear();
        let peer = PeerId::random();
        let reply = within(ask(&mut rig, peer, wire, ceiling)).await.expect("served");
        assert_eq!(reply.blocks, 2, "{wire:?}");
        assert!(wire == Wire::V1 || reply.end == Some(EndReason::RateLimited), "{wire:?}: {:?}", reply.end);
        // Both were counted: the next is refused.
        assert_eq!(rig.svc.admit_range(peer, true).err(), Some(true), "{wire:?}");
        let owed = rig.svc.range_buckets[&peer].lock().expect("bucket").tokens;
        assert_eq!(owed, 1_000.0 - 2.0 * len as f64, "{wire:?}");

        rig.svc.range_rate = (RANGE_RATE_BYTES, RANGE_BURST_BYTES);
        rig.svc.range_buckets.clear();
        rig.el.set_behaviour(MockBehaviour { bulk_ranges: true, bulk_range_bytes: Some(1), ..Default::default() });
        let blocks = within(ask(&mut rig, PeerId::random(), wire, ceiling)).await.expect("served").blocks;
        assert_eq!(blocks, if wire == Wire::V1 { 2 } else { 4 }, "{wire:?}: the read ends after one block");
        rig.el.set_behaviour(MockBehaviour::default());
    }
    let reply = within(ask(&mut rig, PeerId::random(), Wire::V2(len as u64 + 1), ceiling)).await.expect("served");
    assert_eq!((reply.blocks, reply.end), (1, Some(EndReason::ByteBudget)), "the asker's bound");
}

/// The second block of an unlisted peer's reply waits for room: it goes out
/// when some comes free in time, and the first goes alone when none does.
#[tokio::test]
async fn a_second_block_waits_for_room_and_the_first_is_sent_without_it() {
    let len = 4_096;
    for wire in [Wire::V1, Wire::V2(0)] {
        let (mut rig, _) = server(len, LARGEST, 2 * len).await;
        let taken = rig.svc.serve_bytes.clone().try_acquire_many_owned(4).expect("free");
        let asked = Instant::now();
        let reply = within(ask(&mut rig, PeerId::random(), wire, ServeCeiling::Height(4))).await.expect("served");
        assert_eq!(reply.blocks, 1, "{wire:?}");
        assert!(wire == Wire::V1 || reply.end == Some(EndReason::RateLimited), "{wire:?}: {:?}", reply.end);
        assert!(asked.elapsed() >= RANGE_WAIT, "{wire:?}: waited for");
        drop(reply);

        let free = tokio::spawn(async move {
            tokio::time::sleep(RANGE_WAIT / 5).await;
            drop(taken);
        });
        let reply = within(ask(&mut rig, PeerId::random(), wire, ServeCeiling::Height(4))).await.expect("served");
        assert_eq!(reply.blocks, 2, "{wire:?}");
        free.await.expect("ends");
    }
}

/// A listed member's request waits for a place and is served in the first that
/// comes free; without one in time it is refused. Two of a member wait and
/// sixteen in all, and an unlisted peer's does not.
#[tokio::test]
async fn a_listed_members_request_waits_for_a_place() {
    let (mut rig, _) = server(4_096, LARGEST, 1 << 20).await;
    let members: Vec<PeerId> = (0..10).map(|_| PeerId::random()).collect();
    members.iter().for_each(|member| assert!(rig.svc.view_certs.add_member(*member)));
    let mut kept: Vec<_> = std::iter::from_fn(|| ServeSlot::take(&rig.svc.range_room.kept, PeerId::random())).take(100).collect();
    let mut shared: Vec<_> =
        std::iter::from_fn(|| ServeSlot::take(&rig.svc.serve_slots, PeerId::random())).take(100).collect();
    assert_eq!((kept.len(), shared.len()), (16, MAX_SERVES_IN_FLIGHT));

    // The bounds on waiting.
    let mut waiting = Vec::new();
    for member in &members[..8] {
        for _ in 0..2 {
            waiting.push(rig.svc.admit_range(*member, true).expect("waits"));
        }
    }
    assert_eq!(rig.svc.admit_range(members[8], true).err(), Some(false), "the seventeenth");
    waiting.pop();
    assert_eq!(rig.svc.admit_range(members[0], true).err(), Some(false), "a third of one member");
    assert_eq!(rig.svc.admit_range(PeerId::random(), true).err(), Some(false), "an unlisted peer's");
    drop(waiting);

    // None comes free.
    let asked = Instant::now();
    let refused = within(rig.svc.admit_range(members[0], true).expect("waits").place()).await;
    assert_eq!(refused.err(), Some(false));
    assert!(asked.elapsed() >= RANGE_WAIT && slots_taken(&rig.svc.range_room.waiting) == 0);

    // One of either kind does; a kept one has its bytes with it.
    let mut served = Vec::new();
    for (slots, bytes) in [(&mut kept, 2 * LARGEST), (&mut shared, 0)] {
        let admitted = rig.svc.admit_range(members[0], true).expect("waits");
        assert_eq!(slots_taken(&rig.svc.range_room.waiting), 1);
        drop(slots.pop());
        let (slot, allowance) = within(admitted.place()).await.expect("a place");
        assert_eq!(allowance.kept, bytes);
        assert_eq!(slots_taken(&rig.svc.range_room.waiting), 0, "waits no more");
        served.push(slot);
    }
}

/// A listed member whose byte rate is used up waits for the refill.
#[tokio::test]
async fn a_listed_member_waits_for_its_byte_rate() {
    let (mut rig, _) = server(4_096, LARGEST, 1 << 20).await;
    let (member, other) = (PeerId::random(), PeerId::random());
    assert!(rig.svc.view_certs.add_member(member));
    rig.svc.range_rate = (10_000.0, 20_000.0);
    let owing = || Arc::new(std::sync::Mutex::new(ByteBucket { tokens: -2_000.0, at: Instant::now() }));
    rig.svc.range_buckets.insert(member, owing());
    rig.svc.range_buckets.insert(other, owing());
    assert_eq!(rig.svc.admit_range(other, true).err(), Some(true), "an unlisted peer is refused");
    let blocks = within(ask(&mut rig, member, Wire::V2(0), ServeCeiling::Height(4))).await.expect("served").blocks;
    assert!(blocks >= 2, "{blocks}");
    // A refill that takes longer than the wait.
    rig.svc.range_rate = (1.0, 20_000.0);
    rig.svc.range_buckets.insert(member, owing());
    assert_eq!(within(ask(&mut rig, member, Wire::V1, ServeCeiling::Height(4))).await.err(), Some(true));
}

/// Without anything allowed beside the shared bytes nothing is waited for.
#[tokio::test]
async fn a_reply_without_an_allowance_waits_for_nothing() {
    let budget = Arc::new(tokio::sync::Semaphore::new(4));
    let none = Allowance::default();
    let first = none.room(&budget, 0, 0, 4_096).await.expect("room");
    assert!(first.is_some());
    assert!(none.room(&budget, 1, 4_096, 1).await.is_err());
    assert!(!none.spent(5, usize::MAX));
}
