// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_PLAN_AHEAD_DEPTH=2`: the plan of the build after next made with the
//! next build's ([`TxQueue::prepare_second_in`]). Every chain here is built
//! twice, at depth 1 and at depth 2, over one script of events, and the two
//! must be the same chain block for block, valid, and lose or repeat no
//! transaction.

use super::test_support::*;
use super::*;
use reth_transaction_pool::EthPooledTransaction;
use std::collections::{HashMap, HashSet};

/// What happens at one height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The block carries the build's whole take.
    Whole,
    /// The block carries only the take's first `k` (a short block: the
    /// rest stays taken for the next build's give-back).
    Short(usize),
    /// The first build on the parent is abandoned, a second on the same
    /// parent is the block (a rebuild).
    Rebuild,
    /// The build runs at this many transactions' gas instead.
    Gas(u64),
    /// This many rounds of frames arrive after the take, before the seal.
    Late(u64),
}

/// A chain as built: each block's (sender, nonce) pairs, each build's
/// selection times, the bodies handed to builds (all checked to be their
/// take), and the transactions left in the queue once every prepared plan
/// is given back.
#[derive(Debug)]
struct Built {
    blocks: Vec<Vec<(Address, u64)>>,
    times: Vec<FrameSelectTimes>,
    bodies: usize,
    left: usize,
    pushed: usize,
}

/// A hook whose body is the take it was made for and the plan's frames, so
/// a build can compare both with its own (the plan is what the transactions
/// root ahead, `N42_PLAN_AHEAD_PARTS`, is laid out by).
fn take_and_plan_hook() -> PlanAheadHook<EthPooledTransaction> {
    Arc::new(|segments: &[(FrameTxs<EthPooledTransaction>, usize)], plan: &FramePlan| {
        let all: Vec<Tx> = segments.iter().flat_map(|(txs, taken)| txs[..*taken].to_vec()).collect();
        let frames: Vec<(B256, usize)> = plan.frames.iter().map(|f| (f.id, f.taken)).collect();
        Some(Box::new((pairs(&all), frames)) as PreparedBody)
    })
}

/// Frames pushed by [`fill`] for one round of `senders`.
const fn round_len(senders: u64, per: u64, round: u64) -> usize {
    (senders * per + if round % 3 == 1 { 2 * per } else { 0 }) as usize
}

/// One build: the selection, its prepared body checked against its take,
/// the preparation after the take (one-shot), the take.
fn build_one(
    queue: &TxQueue<EthPooledTransaction>,
    parent: B256,
    gas: u64,
    bodies: &mut usize,
) -> (Vec<Tx>, FrameSelectTimes) {
    let (mut best, plan, times) = queue.frames_for_build_ahead(parent, gas, SelectMode::Parallel, false);
    let body = best.take_prepared_body();
    queue.prepare_ahead_in(gas, SelectMode::Parallel);
    let txs: Vec<Tx> = best.by_ref().collect();
    drop(best);
    assert_eq!(plan.tx_count(), txs.len());
    if let PreparedBodyTake::Ready(body, _) = body {
        let (made, frames) = *body.downcast::<(Vec<(Address, u64)>, Vec<(B256, usize)>)>().expect("the hook's type");
        assert_eq!(made, pairs(&txs), "the body is the take");
        assert_eq!(frames, plan.frames.iter().map(|f| (f.id, f.taken)).collect::<Vec<_>>(), "the body's plan is the build's");
        *bodies += 1;
    }
    (txs, times)
}

/// The chain of `script`'s steps at `depth`, at `gas_txs` transactions'
/// gas, each block committed (pruned) one block behind.
fn run(depth: u64, gas_txs: u64, script: &[Step], hook: bool) -> Built {
    let queue: TxQueue<EthPooledTransaction> = TxQueue::new().with_plan_ahead_depth(depth);
    if hook {
        queue.set_plan_ahead_hook(take_and_plan_hook());
    }
    let (senders, per, rounds) = (40, 5, 12);
    fill(&queue, senders, rounds, per, 0);
    let mut pushed: usize = (0..rounds).map(|r| round_len(senders, per, r)).sum();
    let mut next_round = rounds;
    let mut parent = block_hash(0);
    let mut blocks: Vec<Vec<Tx>> = Vec::new();
    let mut times = Vec::new();
    let mut bodies = 0;
    for (k, step) in script.iter().enumerate() {
        let n = k as u64 + 1;
        let gas = match step {
            Step::Gas(txs) => txs * 21_000,
            _ => gas_txs * 21_000,
        };
        let (mut txs, mut took) = build_one(&queue, parent, gas, &mut bodies);
        if *step == Step::Rebuild {
            drop(txs);
            times.push(took);
            (txs, took) = build_one(&queue, parent, gas, &mut bodies);
        }
        if let Step::Late(rounds) = step {
            // Rounds continuing every sender's nonces.
            fill(&queue, senders, *rounds, per, next_round);
            pushed += (next_round..next_round + rounds).map(|r| round_len(senders, per, r)).sum::<usize>();
            next_round += rounds;
        }
        let carried = match step {
            Step::Short(keep) => txs[..(*keep).min(txs.len())].to_vec(),
            _ => txs,
        };
        let hash = block_hash(n);
        let body = pairs(&carried);
        let (dropped, _) = queue.forget_mined_parallel(parent, body.len(), |i| body[i]);
        queue.hold_own_block(n, hash, dropped);
        // The chain commits one block behind.
        if let Some(previous) = blocks.last() {
            let hashes: Vec<B256> = previous.iter().map(|t| *t.hash()).collect();
            queue.prune_block(n - 1, block_hash(n - 1), &pairs(previous), &hashes);
        }
        parent = hash;
        blocks.push(carried);
        times.push(took);
    }
    // Every prepared plan (and the last block's leftovers, if any) back,
    // so what is queued is what no block carries.
    {
        let mut inner = queue.lock_inner();
        let _ = inner.discard_prepared();
        if let Some((_, taken)) = inner.last_build.take()
            && !taken.is_empty()
        {
            inner.give_back(taken);
        }
    }
    Built { blocks: blocks.iter().map(|b| pairs(b)).collect(), times, bodies, left: queue.len(), pushed }
}

/// Every sender's nonces continue each other across the chain, nothing is
/// carried twice, and every pushed transaction is in a block or queued.
fn assert_sound(built: &Built, what: &str) {
    let mut next: HashMap<Address, u64> = HashMap::new();
    let mut seen: HashSet<(Address, u64)> = HashSet::new();
    for (k, block) in built.blocks.iter().enumerate() {
        for (sender, nonce) in block {
            assert!(seen.insert((*sender, *nonce)), "{what}: block {k} repeats {sender} {nonce}");
            let at = next.entry(*sender).or_insert(*nonce);
            assert_eq!(nonce, at, "{what}: block {k}: {sender} out of nonce order");
            *at += 1;
        }
    }
    let carried: usize = built.blocks.iter().map(Vec::len).sum();
    assert_eq!(carried + built.left, built.pushed, "{what}: a transaction lost or duplicated");
}

/// Builds `script` at both depths and checks they are one chain.
fn same_chain(gas_txs: u64, script: &[Step], hook: bool) -> (Built, Built) {
    let one = run(1, gas_txs, script, hook);
    let two = run(2, gas_txs, script, hook);
    let what = format!("gas {gas_txs}, {script:?}");
    assert_sound(&one, &what);
    assert_sound(&two, &what);
    assert_eq!(one.blocks, two.blocks, "{what}: depth 2 built another chain");
    assert_eq!(one.left, two.left, "{what}");
    (one, two)
}

/// Undisturbed, the chain at depth 2 is the chain at depth 1, and from the
/// third build on every build stands on a plan made two builds earlier,
/// with its body, and promotes the next one.
#[test]
fn depth_two_builds_the_depth_one_chain() {
    for gas_txs in [7u64, 60, 200] {
        let script = [Step::Whole; 8];
        let (one, two) = same_chain(gas_txs, &script, true);
        assert!(one.times.iter().all(|t| t.ahead_depth <= 1 && t.ahead2 == 0), "{:?}", one.times);
        for (k, t) in two.times.iter().enumerate().skip(2) {
            assert_eq!(t.ahead, 1, "gas {gas_txs}, block {}: {t:?}", k + 1);
            assert_eq!(t.ahead_depth, 2, "gas {gas_txs}, block {}: {t:?}", k + 1);
            assert_eq!(t.ahead2, 1, "gas {gas_txs}, block {}: {t:?}", k + 1);
            assert_eq!(t.ahead_discard, None);
        }
        // Every build after the first had its body made with its plan.
        assert_eq!(two.bodies, 7, "gas {gas_txs}");
        assert_eq!(one.bodies, 7, "gas {gas_txs}");
    }
}

/// Short blocks, a rebuild on the same parent, a gas limit that moves and
/// frames that arrive after the take: at depth 2 the same chain as at
/// depth 1, nothing lost or repeated, and each disturbance gives the second
/// plan back (`ahead2` 2) with or before the plan it stood on.
#[test]
fn depth_two_survives_short_blocks_rebuilds_gas_and_late_frames() {
    let scripts: [&[Step]; 5] = [
        &[Step::Whole, Step::Whole, Step::Short(17), Step::Whole, Step::Whole, Step::Whole],
        &[Step::Whole, Step::Whole, Step::Rebuild, Step::Whole, Step::Whole, Step::Whole],
        &[Step::Whole, Step::Whole, Step::Gas(90), Step::Whole, Step::Whole, Step::Whole],
        &[Step::Whole, Step::Late(1), Step::Whole, Step::Late(2), Step::Whole, Step::Whole],
        &[Step::Whole, Step::Short(0), Step::Rebuild, Step::Short(59), Step::Gas(30), Step::Whole, Step::Whole, Step::Whole],
    ];
    for script in scripts {
        for hook in [false, true] {
            let (_, two) = same_chain(60, script, hook);
            let given_back = two.times.iter().filter(|t| t.ahead2 == 2).count();
            if script.iter().any(|s| matches!(s, Step::Short(_) | Step::Rebuild | Step::Gas(_))) {
                assert!(given_back > 0, "{script:?}: {:?}", two.times);
            }
            // After the disturbance, depth 2 resumes.
            assert_eq!(two.times.last().map(|t| t.ahead_depth), Some(2), "{script:?}: {:?}", two.times);
        }
    }
}

/// A block that deviates from its plan (short) makes the next build
/// discard the plan made for it -- and the second plan behind it -- by the
/// named reason (`not_on_its_parent`: a partial hand-off marks nothing
/// handed); a rebuild on the same parent the same with
/// `not_on_its_parent`; a gas limit above the plan's tops the plan up and
/// gives the second plan back first.
#[test]
fn a_deviating_block_discards_both_plans_by_reason() {
    let at = |script: &[Step], k: usize| run(2, 60, script, false).times[k];
    // Block 3 short: build 4 finds its plan's parent did not carry the take.
    let short = at(&[Step::Whole, Step::Whole, Step::Short(10), Step::Whole], 3);
    // A partial hand-off never marks the block handed, so the first check
    // to fail is the parent's; `take_left` is the one behind it.
    assert!(
        matches!(short.ahead_discard, Some(AheadDiscard::NotOnItsParent | AheadDiscard::TakeLeft)),
        "{short:?}"
    );
    assert_eq!(short.ahead2, 2, "{short:?}");
    // Block 3 rebuilt: the second build on its parent (times index 3).
    let rebuilt = at(&[Step::Whole, Step::Whole, Step::Rebuild, Step::Whole], 3);
    assert_eq!(rebuilt.ahead_discard, Some(AheadDiscard::NotOnItsParent), "{rebuilt:?}");
    assert_eq!(rebuilt.ahead2, 2, "{rebuilt:?}");
    // Block 3 at more gas: its plan is topped up, the second plan back first.
    let more = at(&[Step::Whole, Step::Whole, Step::Gas(90), Step::Whole], 2);
    assert_eq!(more.ahead, 2, "{more:?}");
    assert_eq!(more.ahead2, 2, "{more:?}");
}

/// A canonical prune that mines a nonce the second plan holds gives back
/// both plans at once; the next build plans afresh and the chain goes on.
#[test]
fn a_prune_of_the_second_plan_gives_both_back() {
    let gas = 60 * 21_000;
    let queue: TxQueue<EthPooledTransaction> = TxQueue::new().with_plan_ahead_depth(2);
    fill(&queue, 40, 12, 5, 0);
    let mut bodies = 0;
    let (txs, _) = build_one(&queue, block_hash(0), gas, &mut bodies);
    {
        let inner = queue.lock_inner();
        assert!(inner.prepared.is_some() && inner.prepared2.is_some(), "both plans made after the first take");
    }
    let body = pairs(&txs);
    let (dropped, _) = queue.forget_mined_parallel(block_hash(0), body.len(), |i| body[i]);
    queue.hold_own_block(1, block_hash(1), dropped);
    let (who, nonce) = {
        let inner = queue.lock_inner();
        let second = inner.prepared2.as_ref().expect("a second plan");
        let first = second.taken.first().expect("it holds something");
        (first.sender(), first.nonce())
    };
    let foreign: Vec<(Address, u64)> = (0..=nonce).map(|n| (who, n)).collect();
    let hashes: Vec<B256> = foreign.iter().map(|(s, n)| *tx_hashed(*s, *n).hash()).collect();
    queue.prune_block(1, B256::repeat_byte(0xcc), &foreign, &hashes);
    {
        let inner = queue.lock_inner();
        assert!(inner.prepared.is_none() && inner.prepared2.is_none(), "the prune gave both back");
    }
    let (next, times) = build_one(&queue, B256::repeat_byte(0xcc), gas, &mut bodies);
    assert_eq!(times.ahead, 0);
    assert!(!next.is_empty());
    assert!(next.iter().all(|t| t.sender() != who || t.nonce() > nonce), "a mined nonce offered again");
}

/// With depth 1 no second plan is ever made, whatever happens.
#[test]
fn depth_one_never_makes_a_second_plan() {
    let built = run(1, 60, &[Step::Whole, Step::Whole, Step::Whole, Step::Whole], true);
    assert!(built.times.iter().all(|t| t.ahead_depth <= 1 && t.ahead2 == 0));
    let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
    fill(&queue, 40, 12, 5, 0);
    let mut bodies = 0;
    let _ = build_one(&queue, block_hash(0), 60 * 21_000, &mut bodies);
    assert!(!queue.prepare_second_in(60 * 21_000, SelectMode::Parallel));
    assert!(queue.lock_inner().prepared2.is_none());
}

/// A short plan (the queue thinner than two blocks) gets no second plan
/// behind it: the next build would top it up with the second plan's
/// frames.
#[test]
fn no_second_plan_behind_a_short_plan() {
    let queue: TxQueue<EthPooledTransaction> = TxQueue::new().with_plan_ahead_depth(2);
    // 40 senders x 2 rounds x 5 = 400 + 10 mixed: a 300-transaction block
    // leaves a 110-transaction plan behind it.
    fill(&queue, 40, 2, 5, 0);
    let mut bodies = 0;
    let _ = build_one(&queue, block_hash(0), 300 * 21_000, &mut bodies);
    let inner = queue.lock_inner();
    assert!(inner.prepared.as_ref().is_some_and(|p| !p.full(300 * 21_000)));
    assert!(inner.prepared2.is_none());
}

/// Under the continuous preparation (`N42_PLAN_AHEAD_WAIT_MS`) with the
/// road retry's deferred bodies: the settling thread makes the second plan
/// after the first's body, and the chain is the depth-1 chain.
#[test]
fn the_continuous_preparation_makes_the_second_plan() {
    let chain = |depth: u64| {
        let queue: TxQueue<EthPooledTransaction> =
            TxQueue::new().with_plan_ahead_wait(200).with_plan_ahead_road_retry(true, 8).with_plan_ahead_depth(depth);
        queue.set_plan_ahead_hook(take_and_plan_hook());
        fill(&queue, 40, 12, 5, 0);
        let gas = 60 * 21_000;
        let mut parent = block_hash(0);
        let mut out = Vec::new();
        let mut times = Vec::new();
        for n in 1..=6u64 {
            let (mut best, plan, took) = queue.frames_for_build_ahead(parent, gas, SelectMode::Parallel, true);
            let txs: Vec<Tx> = best.by_ref().collect();
            drop(best);
            assert_eq!(plan.tx_count(), txs.len());
            // The settling thread's preparation is over.
            let at = std::time::Instant::now();
            while queue.ahead_wait.inflight.load(std::sync::atomic::Ordering::Acquire) != 0 {
                assert!(at.elapsed() < std::time::Duration::from_secs(5), "the preparation never ended");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let body = pairs(&txs);
            let (dropped, _) = queue.forget_mined_parallel(parent, body.len(), |i| body[i]);
            queue.hold_own_block(n, block_hash(n), dropped);
            parent = block_hash(n);
            out.push(body);
            times.push(took);
        }
        (out, times)
    };
    let (one, _) = chain(1);
    let (two, times) = chain(2);
    assert_eq!(one, two);
    for (k, t) in times.iter().enumerate().skip(2) {
        assert_eq!((t.ahead, t.ahead_depth, t.ahead2), (1, 2, 1), "block {}: {t:?}", k + 1);
        assert!(!t.ahead_wait_timeout, "block {}: {t:?}", k + 1);
    }
}
