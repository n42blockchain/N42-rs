// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The room for ranges ([`super::range_room`]): what a listed member is served
//! while the shared room is taken, and that a reply never ends after one block
//! for a bound of this node's own.

use super::checks_tests::{arrives, genesis_qc, p1_node, timeout, vote};
use super::range_room::{Allowance, RangeRoom, RANGE_WAIT};
use super::*;
use n42_h2_execution::{ExecutionLayer, MockBehaviour};
use n42_h2_net::sync_v11::bodies::{RangeV2Reply, RangeV2Request};
use n42_h2_net::sync_v11::frame::{framed, EndReason};
use futures::StreamExt;
use libp2p::request_response;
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
    let (slot, allowance) = rig.svc.admit_range(peer, true)?.place(|| true).await?;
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

/// One member holds two of the kept places at most, fewer when there are not
/// as many, and the rest stay for the others.
#[test]
fn one_member_holds_two_of_the_kept_places_at_most() {
    for (largest, places, held) in [(LARGEST, 16, 2), (48_131_072, 5, 2), (256 << 20, 1, 1)] {
        let room = RangeRoom::new(largest);
        let member = PeerId::random();
        let taken: Vec<_> = std::iter::from_fn(|| ServeSlot::take(&room.kept, member)).take(100).collect();
        assert_eq!(taken.len(), held, "{largest}");
        let others: Vec<_> = std::iter::from_fn(|| ServeSlot::take(&room.kept, PeerId::random())).take(100).collect();
        assert_eq!(others.len(), places - held, "{largest}: for the others");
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
    let refused = within(rig.svc.admit_range(members[0], true).expect("waits").place(|| true)).await;
    assert_eq!(refused.err(), Some(false));
    assert!(asked.elapsed() >= RANGE_WAIT && slots_taken(&rig.svc.range_room.waiting) == 0);

    // One of either kind does; a kept one has its bytes with it.
    let mut served = Vec::new();
    for (slots, bytes) in [(&mut kept, 2 * LARGEST), (&mut shared, 0)] {
        let admitted = rig.svc.admit_range(members[0], true).expect("waits");
        assert_eq!(slots_taken(&rig.svc.range_room.waiting), 1);
        drop(slots.pop());
        let (slot, allowance) = within(admitted.place(|| true)).await.expect("a place");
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

/// Where only headers are wanted no block is read whole: a range of headers,
/// and the search for a commit QC.
#[tokio::test]
async fn headers_are_read_without_their_blocks() {
    use n42_h2_net::sync_v11::{bodies::FLAG_HEADERS_ONLY, commit_qc};
    let (rig, _) = server(4_096, LARGEST, 1 << 20).await;
    rig.el.set_behaviour(MockBehaviour { bulk_ranges: true, ..Default::default() });
    let (blocks, headers) = (rig.el.block_reads(), rig.el.header_reads());
    let request = RangeV2Request { start: 1, count: 4, max_bytes: 0, flags: FLAG_HEADERS_ONLY };
    let served = serve_range_v2_metered(&rig.el, request, &rig.svc.serve_bytes, ServeCeiling::Height(4), Allowance::default());
    let (RangeV2Reply::Served { payloads, .. }, _) = within(served).await else { panic!("served") };
    assert_eq!(payloads.len(), 4);
    assert!(rig.el.bulk_asked().is_empty());

    let source = ElCommitQcSource { el: &rig.el, head: 4, last: None };
    let request = commit_qc::CommitQcRequest { number: 1, hash: B256::ZERO };
    assert!(within(commit_qc::serve_commit_qc(&source, request)).await.is_err(), "no block carries one");
    let asked = rig.el.header_reads() - headers;
    assert!(asked > 4, "{asked}");
    assert_eq!(rig.el.block_reads() - blocks, asked, "nothing but headers");
}

/// One read of the execution layer takes no more than the asker wants and the
/// peer's bucket holds, and is paid for, sent or not.
#[tokio::test]
async fn a_bulk_read_is_bounded_by_the_asker_and_the_bucket_and_paid_for() {
    let (rig, _) = server(4_096, LARGEST, 1 << 20).await;
    rig.el.set_behaviour(MockBehaviour { bulk_ranges: true, ..Default::default() });
    // (the asker's bound, what the bucket holds), then (the read's bound, blocks sent, blocks paid for)
    for ((max_bytes, holds), (bound, sent, paid)) in [
        ((5_000, 100_000), (5_000, 1, 2)),
        ((1, 100_000), (1, 1, 2)),
        ((0, 10), (10, 2, 2)),
        ((0, 100_000), (100_000, 4, 4)),
    ] {
        let bucket = Arc::new(std::sync::Mutex::new(ByteBucket { tokens: f64::from(holds), at: Instant::now() }));
        let allowance = Allowance { meter: Some((Arc::clone(&bucket), (0.0, 1e9))), ..Default::default() };
        let request = RangeV2Request { start: 1, count: 4, max_bytes, flags: 0 };
        let served = serve_range_v2_metered(&rig.el, request, &rig.svc.serve_bytes, ServeCeiling::Height(4), allowance);
        let (RangeV2Reply::Served { payloads, .. }, _) = within(served).await else { panic!("served") };
        assert_eq!(rig.el.bulk_asked().last(), Some(&bound), "{max_bytes} {holds}");
        assert_eq!(payloads.len(), sent, "{max_bytes} {holds}");
        let spent = f64::from(holds) - bucket.lock().expect("bucket").tokens;
        // An unsent block counts with its transactions, a sent one with all its bytes.
        assert!(spent > f64::from(paid) * 4_096.0 - 1_500.0 && spent <= f64::from(paid) * 4_096.0, "{max_bytes} {holds}: {spent}");
    }
}

/// Without anything allowed beside the shared bytes nothing is waited for.
#[tokio::test]
async fn a_reply_without_an_allowance_waits_for_nothing() {
    let budget = Arc::new(tokio::sync::Semaphore::new(4));
    let none = Allowance::default();
    let first = none.room(&budget, 0, 0, 4_096, &mut None::<()>).await.expect("room");
    assert!(first.is_some());
    assert!(none.room(&budget, 1, 4_096, 1, &mut None::<()>).await.is_err());
    assert!(!none.spent(5, usize::MAX));
}

/// All the shared bytes, taken.
fn all_bytes(rig: &Rig) -> tokio::sync::OwnedSemaphorePermit {
    let free = u32::try_from(rig.svc.serve_bytes.available_permits()).expect("fits");
    Arc::clone(&rig.svc.serve_bytes).try_acquire_many_owned(free).expect("free")
}

/// A kept place serves as many blocks as its bytes hold, not two.
#[tokio::test]
async fn a_kept_place_serves_small_blocks_up_to_its_bytes() {
    let len = 10_000;
    for bulk in [false, true] {
        for wire in [Wire::V1, Wire::V2(0)] {
            // `largest`, and the blocks that two of it have room for.
            for (largest, blocks) in [(LARGEST, 4), (15_000, 3), (len, 2)] {
                let what = format!("bulk {bulk}, {wire:?}, largest {largest}");
                let (mut rig, _) = server(len, largest, 1 << 20).await;
                rig.el.set_behaviour(MockBehaviour { bulk_ranges: bulk, ..Default::default() });
                let _taken = all_bytes(&rig);
                let member = PeerId::random();
                assert!(rig.svc.view_certs.add_member(member));
                let reply = within(ask(&mut rig, member, wire, ServeCeiling::Height(4))).await.expect("served");
                assert_eq!(reply.blocks, blocks, "{what}");
            }
        }
    }
}

/// What was read beyond a block is let go before the block waits, and kept
/// when it needs not wait.
#[tokio::test]
async fn nothing_read_ahead_is_kept_while_a_block_waits() {
    let budget = Arc::new(tokio::sync::Semaphore::new(4));
    let until = Some(Instant::now() + RANGE_WAIT);
    let allowance = Allowance { until, first_waits: true, ..Default::default() };
    for blocks in [0, 1] {
        let rest = Arc::new(());
        let mut ahead = Some(Arc::clone(&rest));
        let taken = allowance.room(&budget, blocks, 0, 4_096, &mut ahead).await.expect("room");
        assert_eq!((ahead.is_some(), Arc::strong_count(&rest)), (true, 2), "block {blocks}: at once");
        let mut waits = Box::pin(allowance.room(&budget, blocks, 0, 4_096, &mut ahead));
        assert!(tokio::time::timeout(LOOK_TWICE, &mut waits).await.is_err(), "block {blocks}: waits");
        assert_eq!(Arc::strong_count(&rest), 1, "block {blocks}: let go");
        drop(taken);
        assert!(within(waits).await.is_ok(), "block {blocks}");
    }
    // Neither has a third block, which does not wait, anything let go.
    let _taken = Arc::clone(&budget).try_acquire_many_owned(4).expect("free");
    let mut ahead = Some(());
    assert!(allowance.room(&budget, 2, 8_192, 4_096, &mut ahead).await.is_err());
    assert!(ahead.is_some());
}

/// After the wait the reply goes on with the blocks it had let go.
#[tokio::test]
async fn a_reply_goes_on_after_the_wait() {
    let len = 4_096;
    for wire in [Wire::V1, Wire::V2(0)] {
        let (mut rig, _) = server(len, LARGEST, 4 * len).await;
        rig.el.set_behaviour(MockBehaviour { bulk_ranges: true, ..Default::default() });
        let taken = rig.svc.serve_bytes.clone().try_acquire_many_owned(12).expect("free");
        let free = tokio::spawn(async move {
            tokio::time::sleep(RANGE_WAIT / 5).await;
            drop(taken);
        });
        let reply = within(ask(&mut rig, PeerId::random(), wire, ServeCeiling::Height(4))).await.expect("served");
        assert_eq!(reply.blocks, 4, "{wire:?}");
        free.await.expect("ends");
    }
}

/// With the largest block of a gas limit of 480M there are five kept places.
/// Three members hold them; a fourth is served in a shared one, and its first
/// block waits for room as a second does. An unlisted peer's does not wait.
#[tokio::test]
async fn a_members_first_block_waits_for_room_when_the_kept_places_are_taken() {
    for wire in [Wire::V1, Wire::V2(0)] {
        let (mut rig, _) = server(4_096, 48_131_072, 1 << 20).await;
        let members: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        members.iter().for_each(|member| assert!(rig.svc.view_certs.add_member(*member)));
        let mut held = Vec::new();
        for (member, places) in [(0, 2), (1, 2), (2, 1)] {
            for _ in 0..places {
                held.push(rig.svc.admit_range(members[member], true).expect("in").place(|| true).await.expect("a place"));
            }
        }
        assert!(held.iter().all(|(_, allowance)| allowance.kept == 2 * 48_131_072), "{wire:?}");
        assert_eq!(slots_taken(&rig.svc.range_room.kept), 5, "{wire:?}");
        let taken = all_bytes(&rig);

        let asked = Instant::now();
        let reply = within(ask(&mut rig, PeerId::random(), wire, ServeCeiling::Height(4))).await.expect("let in");
        assert_eq!(reply.blocks, 0, "{wire:?}: an unlisted peer's");
        assert!(asked.elapsed() < RANGE_WAIT / 2, "{wire:?}: {:?}", asked.elapsed());

        let asked = Instant::now();
        let reply = within(ask(&mut rig, members[3], wire, ServeCeiling::Height(4))).await.expect("let in");
        assert_eq!(reply.blocks, 0, "{wire:?}: no room in time");
        assert!(asked.elapsed() >= RANGE_WAIT, "{wire:?}: waited for");
        drop(reply);

        let free = tokio::spawn(async move {
            tokio::time::sleep(RANGE_WAIT / 5).await;
            drop(taken);
        });
        let reply = within(ask(&mut rig, members[3], wire, ServeCeiling::Height(4))).await.expect("let in");
        assert_eq!(reply.blocks, 4, "{wire:?}");
        free.await.expect("ends");
    }
}

/// A second block over the asker's `max_bytes` ends the reply for that bound
/// at once, whether there is room for it or not.
#[tokio::test]
async fn the_askers_bound_is_looked_at_before_the_room() {
    let len = 4_096;
    let (mut rig, _) = server(len, LARGEST, len).await;
    let asked = Instant::now();
    let ceiling = ServeCeiling::Height(4);
    let reply = within(ask(&mut rig, PeerId::random(), Wire::V2(len as u64 + 1), ceiling)).await.expect("served");
    assert_eq!((reply.blocks, reply.end), (1, Some(EndReason::ByteBudget)));
    assert!(asked.elapsed() < RANGE_WAIT / 2, "{:?}", asked.elapsed());
}

/// Every place of either kind, taken.
fn all_places(rig: &Rig) -> Vec<ServeSlot> {
    [&rig.svc.range_room.kept, &rig.svc.serve_slots]
        .into_iter()
        .flat_map(|slots| std::iter::from_fn(move || ServeSlot::take(slots, PeerId::random())).take(100))
        .collect()
}

/// Reads and writes a stream's bytes as they are: a range request out, the
/// other side's status request in.
#[derive(Debug, Clone, Default)]
struct Bytes;

impl request_response::Codec for Bytes {
    type Protocol = libp2p::StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &Self::Protocol, io: &mut T) -> std::io::Result<Vec<u8>>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        let mut read = Vec::new();
        futures::AsyncReadExt::read_to_end(io, &mut read).await?;
        Ok(read)
    }

    async fn read_response<T>(&mut self, _: &Self::Protocol, io: &mut T) -> std::io::Result<Vec<u8>>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        let mut read = Vec::new();
        futures::AsyncReadExt::read_to_end(io, &mut read).await?;
        Ok(read)
    }

    async fn write_request<T>(&mut self, _: &Self::Protocol, io: &mut T, request: Vec<u8>) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        futures::AsyncWriteExt::write_all(io, &request).await?;
        futures::AsyncWriteExt::close(io).await
    }

    async fn write_response<T>(&mut self, _: &Self::Protocol, io: &mut T, reply: Vec<u8>) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        futures::AsyncWriteExt::write_all(io, &reply).await?;
        futures::AsyncWriteExt::close(io).await
    }
}

type Asker = libp2p::Swarm<request_response::Behaviour<Bytes>>;

/// A peer that speaks one range protocol, byte by byte, and answers the
/// status it is asked for.
fn asker(protocol: &'static str) -> Asker {
    let protocols = [
        (libp2p::StreamProtocol::new(protocol), request_response::ProtocolSupport::Outbound),
        (n42_h2_net::rpc::status_protocol(), request_response::ProtocolSupport::Inbound),
    ];
    libp2p::SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::generate_secp256k1())
        .with_tokio()
        .with_tcp(Default::default(), libp2p::noise::Config::new, libp2p::yamux::Config::default)
        .expect("tcp")
        .with_behaviour(|_| request_response::Behaviour::with_codec(Bytes, protocols, Default::default()))
        .expect("behaviour")
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

/// Blocks 1 and 2 asked for over `/1`, as they go on the wire.
fn v1_request() -> Vec<u8> {
    n42_h2_net::status::frame_payload(&RangeRequest { start: 1, count: 2, step: 1 }.to_ssz()).expect("frames")
}

/// [`v1_request`] over `/2`.
fn v2_request() -> Vec<u8> {
    framed(&RangeV2Request { start: 1, count: 2, max_bytes: 0, flags: 0 }.encode())
}

/// Runs `rig` and `asker` until `done`; the reply's bytes, if one came.
async fn run(rig: &mut Rig, asker: &mut Asker, mut done: impl FnMut(&Rig, Option<&Vec<u8>>) -> bool) -> Option<Vec<u8>> {
    let mut reply = None;
    let mut events = Vec::new();
    let ends = async {
        while !done(rig, reply.as_ref()) {
            tokio::select! {
                event = asker.select_next_some() => match event {
                    libp2p::swarm::SwarmEvent::Behaviour(request_response::Event::Message {
                        message: request_response::Message::Response { response, .. }, ..
                    }) => reply = Some(response),
                    libp2p::swarm::SwarmEvent::Behaviour(request_response::Event::Message {
                        message: request_response::Message::Request { channel, .. }, ..
                    }) => {
                        let status = n42_h2_net::status::Status::new(ID.genesis_hash, 0).to_ssz();
                        let framed = n42_h2_net::status::frame_payload(&status).expect("frames");
                        let _ = asker.behaviour_mut().send_response(channel, [&[0][..], &framed].concat());
                    }
                    libp2p::swarm::SwarmEvent::Behaviour(request_response::Event::OutboundFailure { error, .. }) => {
                        panic!("no reply: {error}")
                    }
                    _ => {}
                },
                event = rig.svc.transport.next_event() => {
                    rig.svc.handle_transport_event(event.expect("open")).expect("handled");
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
            rig.svc.drain_outputs(&mut events).await.expect("drained");
        }
    };
    tokio::time::timeout(Duration::from_secs(20), ends).await.expect("in time");
    reply
}

/// `asker` connected to `rig`, with the status exchanged.
async fn connect(rig: &mut Rig, asker: &mut Asker) {
    asker.dial(rig.addr.clone()).expect("dials");
    let peer = *asker.local_peer_id();
    run(rig, asker, |rig, _| rig.svc.peer_heights.contains_key(&peer)).await;
}

/// A refusal after the wait has the bytes of one at once, over both protocols
/// and for either reason.
#[tokio::test]
async fn a_late_refusal_has_the_bytes_of_one_at_once() {
    let (mut rig, _) = server(4_096, LARGEST, 1 << 20).await;
    let target = *rig.svc.transport.local_peer_id();
    let v1 = |message: &str| n42_h2_net::rpc::encode_block_reply(&Err(message.to_owned())).expect("encodes");
    let v2 = [&[0x04][..], &framed(b"1000")].concat();
    for rated in [false, true] {
        let places = if rated { Vec::new() } else { all_places(&rig) };
        // With an empty burst the rate never lets anybody in.
        rig.svc.range_rate = if rated { (0.0, 0.0) } else { (RANGE_RATE_BYTES, RANGE_BURST_BYTES) };
        let over_v1 = v1(if rated { "server busy: rate limited" } else { "server busy" });
        for (protocol, request, bytes) in [
            (n42_h2_net::BODIES_BY_RANGE_PROTOCOL, v1_request(), &over_v1),
            (n42_h2_net::sync_v11::bodies::BODIES_BY_RANGE_V2_PROTOCOL, v2_request(), &v2),
        ] {
            for listed in [false, true] {
                let what = format!("{protocol}, rated {rated}, listed {listed}");
                let mut asker = asker(protocol);
                if listed {
                    assert!(rig.svc.view_certs.add_member(*asker.local_peer_id()));
                }
                let limited = rig.svc.range_rate_limited;
                connect(&mut rig, &mut asker).await;
                asker.behaviour_mut().send_request(&target, request.clone());
                let asked = Instant::now();
                let reply = run(&mut rig, &mut asker, |_, reply| reply.is_some()).await;
                assert_eq!(reply.as_ref(), Some(bytes), "{what}");
                assert_eq!(asked.elapsed() >= RANGE_WAIT, listed, "{what}: {:?}", asked.elapsed());
                assert_eq!(rig.svc.range_rate_limited - limited, u64::from(rated), "{what}: counted once");
            }
        }
        drop(places);
    }
}

/// A peer has one search for a commit QC or one range of headers served at a
/// time; its bodies, its question for the highest commit QC and the other
/// peers are not held up by it.
#[tokio::test]
async fn one_request_that_reads_many_headers_is_served_at_a_time() {
    use n42_h2_net::sync_v11::{bodies, commit_qc::{CommitQcRequest, COMMIT_QC_PROTOCOL}};
    let (mut rig, _) = server(4_096, LARGEST, 1 << 20).await;
    let target = *rig.svc.transport.local_peer_id();
    let headers = RangeV2Request { start: 1, count: 4, max_bytes: 0, flags: bodies::FLAG_HEADERS_ONLY };
    let search = CommitQcRequest { number: 1, hash: B256::ZERO };
    let busy = [&[0x04][..], &framed(b"1000")].concat();
    for (protocol, request, held_up) in [
        (bodies::BODIES_BY_RANGE_V2_PROTOCOL, framed(&headers.encode()), true),
        (bodies::BODIES_BY_RANGE_V2_PROTOCOL, v2_request(), false),
        (COMMIT_QC_PROTOCOL, framed(&search.encode()), true),
        (COMMIT_QC_PROTOCOL, framed(&CommitQcRequest::HIGHEST.encode()), false),
    ] {
        for its_own in [true, false] {
            let mut asker = asker(protocol);
            let peer = if its_own { *asker.local_peer_id() } else { PeerId::random() };
            let _one = ServeSlot::take(&rig.svc.header_slots, peer).expect("free");
            connect(&mut rig, &mut asker).await;
            asker.behaviour_mut().send_request(&target, request.clone());
            let reply = run(&mut rig, &mut asker, |_, reply| reply.is_some()).await;
            assert_eq!(reply == Some(busy.clone()), held_up && its_own, "{protocol} {held_up} {its_own}");
        }
    }
    assert_eq!(slots_taken(&rig.svc.header_slots), 0);
}

/// An asker whose connection ends while its request waits gives its share of
/// the waiting back at once, and takes no place.
#[tokio::test]
async fn an_asker_that_leaves_gives_its_place_back() {
    let (mut rig, _) = server(4_096, LARGEST, 1 << 20).await;
    let target = *rig.svc.transport.local_peer_id();
    let mut places = all_places(&rig);
    for (protocol, request) in [
        (n42_h2_net::BODIES_BY_RANGE_PROTOCOL, v1_request()),
        (n42_h2_net::sync_v11::bodies::BODIES_BY_RANGE_V2_PROTOCOL, v2_request()),
    ] {
        let mut leaver = asker(protocol);
        assert!(rig.svc.view_certs.add_member(*leaver.local_peer_id()));
        connect(&mut rig, &mut leaver).await;
        leaver.behaviour_mut().send_request(&target, request);
        run(&mut rig, &mut leaver, |rig, _| slots_taken(&rig.svc.range_room.waiting) == 1).await;
        let waits = Instant::now();
        drop(leaver);
        let mut nobody = asker(protocol);
        run(&mut rig, &mut nobody, |rig, _| slots_taken(&rig.svc.range_room.waiting) == 0).await;
        assert!(waits.elapsed() < RANGE_WAIT / 2, "{protocol}: {:?}", waits.elapsed());
        // The place that comes free now is nobody's.
        let taken = slots_taken(&rig.svc.serve_slots);
        drop(places.pop());
        tokio::time::sleep(LOOK_TWICE).await;
        assert_eq!(slots_taken(&rig.svc.serve_slots), taken - 1, "{protocol}");
        places.extend(ServeSlot::take(&rig.svc.serve_slots, PeerId::random()));
    }
}

/// Longer than a waiting request takes to look again, twice.
const LOOK_TWICE: Duration = Duration::from_millis(60);

/// Votes and timeouts are taken while sixteen requests wait: a vote counts, and
/// a quorum of timeouts moves the view, long before the first is refused.
#[tokio::test]
async fn votes_go_on_while_sixteen_requests_wait() {
    let mut rig = p1_node(0).await;
    let _places = all_places(&rig);
    let mut waiting = Vec::new();
    for _ in 0..8 {
        let member = PeerId::random();
        assert!(rig.svc.view_certs.add_member(member));
        for _ in 0..2 {
            waiting.push(tokio::spawn(rig.svc.admit_range(member, true).expect("waits").place(|| true)));
        }
    }
    tokio::task::yield_now().await;
    let asked = Instant::now();
    let block = B256::repeat_byte(0x51);
    let sent = vote(&rig, 1, 1, 1, block, None);
    arrives(&mut rig, PeerId::random(), sent).await;
    let subject = crate::message_ledger::Subject { kind: n42_h2_wire::h2_wire::H2MessageKind::Vote, view: 1, sender: 1 };
    assert!(rig.svc.checks.ledger.holds_block(&subject, &block), "the vote counts");
    for sender in 1..=3u32 {
        let sent = timeout(&rig, sender, sender as usize, 1, genesis_qc());
        arrives(&mut rig, PeerId::random(), sent).await;
    }
    let mut events = Vec::new();
    within(rig.svc.drain_outputs(&mut events)).await.expect("drained");
    assert_eq!(rig.svc.engine.current_view(), 2, "the timeouts count");
    assert!(asked.elapsed() < RANGE_WAIT / 2, "{:?}", asked.elapsed());
    assert_eq!(slots_taken(&rig.svc.range_room.waiting), 16, "all still wait");
    for request in waiting {
        assert_eq!(within(request).await.expect("ends").err(), Some(false));
    }
    assert_eq!(slots_taken(&rig.svc.range_room.waiting), 0);
}

/// A pull whose server refuses every range after the whole wait misses no
/// deadline, not even the shortest a range gets, and half a second is left for
/// the way.
#[test]
fn a_refusal_after_the_wait_misses_no_deadline_of_a_pull() {
    let peer = PeerId::random();
    let mut pull = crate::sync_pipeline::RangeScheduler::with_shape(1, 10, 1);
    let mut now = Instant::now();
    // A fast peer: its next range has the shortest deadline.
    let (_, first) = pull.assign(1, &[(peer, 1_000)], now)[0];
    let chunks = vec![BlockChunk { fork_digest: [0; 4], rlp: vec![0u8; 100].into() }; 10];
    now += Duration::from_millis(1);
    pull.on_reply(peer, &first, chunks, now);
    for round in 0..3 {
        let asked = pull.assign(1, &[(peer, 1_000)], now);
        assert_eq!(asked.len(), 1, "round {round}");
        assert_eq!(asked[0].1.start, 11, "round {round}: the same range again");
        now += RANGE_WAIT + Duration::from_millis(500);
        assert!(pull.on_deadlines(now).is_empty(), "round {round}");
        pull.on_busy(peer, &asked[0].1, now);
        now += Duration::from_secs(64);
    }
}
