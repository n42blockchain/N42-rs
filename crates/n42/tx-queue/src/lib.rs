// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A transaction source for the block builder that lives beside reth's pool
//! rather than inside it.
//!
//! reth's pool was measured, on a leader that builds every view at 163,000
//! transactions a block, to cost about half a second per block: 116-220 ms
//! to select from its ordered sets and ~300 ms to remove the block's
//! transactions one at a time under its write lock -- the lock the ingest
//! needs to admit anything. The pool is right for a mainnet node and wrong
//! for that.
//!
//! This queue takes the same transactions the binary ingest has already
//! validated and recovered, keeps them per sender in nonce order, and hands
//! them to the builder in the order the senders' first transactions arrived,
//! one per sender per pass, so no sender starves another. Selection is a
//! walk; taking is a pop. reth's pool still receives everything for RPC and
//! gossip, off the builder's path.
//!
//! What goes out for a build is remembered until the next build. A build on
//! the same parent again usually means the previous block was not committed,
//! and its transactions go back to the front; a build on a new parent means
//! it was, and they are dropped. Canonical blocks prune the queue on every
//! node by (sender, nonce), so a follower that becomes leader does not offer
//! what the chain already holds.
//!
//! Neither rule is proof on its own -- two builds can be in flight on one
//! parent, and the block from the first can be committed and pruned before
//! the second asks -- so every lane carries the highest nonce the chain has
//! mined for its sender, and nothing at or below it is ever queued again,
//! whichever door it comes in by. Without that, a give-back after the prune
//! left the mined transactions queued for good: every later build of that
//! leader took them, refused each for a stale nonce and gave them back
//! (round 44: 814,431 refusals on one node, builds of 3.4-4.1 s against
//! 250 ms, and the chain's cycle 1.7-2.7 s against 0.42).
//!
//! Enabled by `N42_TX_QUEUE=1`. The queue is fed from the pool's
//! new-transaction listener, so a transaction that came in by the ingest,
//! by RPC or by gossip is offered alike; the builder finds the queue through
//! [`global`].

mod frames;
mod road;
mod snapshot;

pub use frames::{FramePlan, FrameRef, FrameTxs, NewFrame, PlannedFrame, MAX_FRAMES};
pub use road::{road_stats, RoadMode, RoadStats};
pub use snapshot::take_plan_snapshot_stats;

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, OnceLock};

use alloy_primitives::{map::{AddressHashMap, AddressHashSet}, Address, B256};
use parking_lot::Mutex;
use reth_primitives_traits::transaction::error::InvalidTransactionError;
use reth_transaction_pool::{
    error::InvalidPoolTransactionError,
    identifier::{SenderId, TransactionId},
    BestTransactions, PoolTransaction, TransactionOrigin, ValidPoolTransaction,
};

/// One sender's queued transactions, nonce-ordered.
struct Lane<T: PoolTransaction> {
    by_nonce: BTreeMap<u64, Arc<ValidPoolTransaction<T>>>,
    /// Whether the sender is in the arrival order right now.
    queued: bool,
    /// The highest nonce the chain is known to have mined for this sender,
    /// from a canonical block or a build's stale refusal. Nothing at or
    /// below it may re-enter the lane through a give-back: the chain has
    /// made it unusable for good, and a build that is offered it pays a
    /// full refusal for it -- every build, for as long as it is queued
    /// (round 44: 814,431 refusals on one node against 17,300 on a healthy
    /// one, and a leader's build at 3.4-4.1 s instead of 250 ms).
    mined: Option<u64>,
    /// Of that watermark, the part a canonical block put there.
    ///
    /// The rest of it comes from a build's refusal, which is a verdict
    /// about a state that may include blocks consensus has not committed.
    /// Both filter the same way -- they have to -- but only one of them is
    /// a fact, and a transaction filtered on the other is the shape a hole
    /// takes. Kept apart so the drop counters can say which
    /// ([`Dropped::Mined`] against [`Dropped::StaleGiveBack`]) instead of
    /// reporting every mined transaction as a suspect.
    chain_mined: Option<u64>,
    /// A build found a hole below this lane's head: the account is at
    /// `Parked::wanted` and the lowest nonce here is above it, so nothing
    /// in this lane can execute until the missing nonce arrives. See
    /// [`Parked`].
    parked: Option<Parked>,
    /// The road's epoch in which this sender joined the frame road
    /// (`N42_FRAME_ROAD=1`, [`road`]), 0 if it never did: while it equals
    /// the queue's [`Inner::road_epoch`], an entry of this lane is lane
    /// debt and closes the road's gate.
    road: u64,
}

/// A lane held out of the arrival order because a build found a hole below
/// its head.
///
/// With the ingest going straight to the queue (`N42_TX_INGEST_DIRECT`) a
/// missing nonce is not in the pool either, so a gapped lane's head is
/// unusable for as long as the hole lasts -- and it is the lane's *lowest*
/// nonce, which is what every build is offered first. On loop207 Ob node1
/// that cost the whole tenure: `par_skipped` climbed 2,880 -> 163,000 over
/// twenty blocks while the queue held 334-360k, and the leader proposed
/// `txs=0` blocks for the last twenty views of its tenure with the builder
/// refusing the same heads every build (`refused[6]` +3,971 a build).
/// Stepping the lane over until the hole is filled leaves the build's
/// candidate budget for lanes that can execute.
///
/// The park always expires ([`PARK_BUILDS`]), because a lane that is
/// offered to nothing again is the stranded-lane defect of loop144, and a
/// park is a guess about state the queue cannot see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Parked {
    /// The nonce the account is at, as the build that parked the lane read
    /// it: the lane is usable again as soon as this nonce is queued or the
    /// chain passes it.
    wanted: u64,
    /// The build counter this lane is offered again at, whatever the hole.
    until_build: u64,
}

/// For how many builds a lane stays parked before it is offered again
/// regardless.
///
/// Small enough that a park which was wrong -- the hole filled by a door
/// this lane does not hear about -- costs one refusal every eight builds
/// rather than a stranded lane, and large enough that a real hole is not
/// re-offered to every build.
const PARK_BUILDS: u64 = 8;

/// How many lanes may be parked at once. **0, the default, is no parking at
/// all**; a positive value turns it on with that many lanes as the bound.
/// `N42_TX_QUEUE_PARK_LANES`.
///
/// Parking is off because a parked lane is a sink. Nothing drains it -- that
/// is the point -- but the generator keeps feeding its sender at full rate,
/// `insert_keyed` keeps adding to it, and [`TxQueue::gate_len`] leaves it
/// out, so the ingest never pushes back on it either. loop211 Pd node1 held
/// its parked lanes at exactly the 64 the cap allows and watched them grow
/// from 1,434 transactions each to 5,505 over fourteen blocks -- 91,764 to
/// 355,700 in all, with `usable` falling 322,574 -> 10,132 in step. The node
/// then built 55 empty blocks over a queue of 370,000 and lost both windows
/// (407k, then 75k at 24% occupancy); Pe lost window 3 the same way
/// (parked 561,429). The two legs of that round that never parked at all,
/// Pa and Pb, were the cleanest of the campaign at 625-630k on both windows.
///
/// A cap in lanes cannot fix that: it bounds how many sinks there are, not
/// how large each one grows, and the lane's own depth is not knowable when
/// the park is made -- whatever the build in flight has not taken out of it
/// yet is not there to count.
///
/// Nor could a guard on the builder's side have bounded it. A park is asked
/// for by `QueueBest::mark_invalid`, which is the ordinary refusal path:
/// the serial loop reports every `NonceTooHigh` it meets
/// (`payload.rs`, one per transaction), so the three guards on the
/// builder's *diagnosis* never applied to it. On loop211 Pd node1 those
/// guards worked -- the "most of the senders a build was offered looked
/// gapped" warning fired and the diagnosis reported nothing -- while 43,229
/// parks were asked for in the same second by the serial loop alone.
///
/// So the machinery stays, off. What a hole actually needed is the
/// stale-head diagnosis beside it, which drops a head the chain has passed
/// so the lane is usable at the next build and the early seal recovers, and
/// which does not depend on parking; and within a build a refused sender is
/// already skipped for the rest of it (`QueueBest::skipped`). What
/// parking added was persistence across builds, and that is what turned a
/// per-build cost into a node-wide outage. Turning it on again wants a
/// different rule -- a lane parked only after the same head has been
/// reported gapped by several consecutive builds, and drained or bounded
/// while it is parked -- and a leg that shows the cost it saves.
fn park_lane_cap() -> usize {
    static LANES: OnceLock<usize> = OnceLock::new();
    *LANES.get_or_init(|| {
        n42_env::parse("N42_TX_QUEUE_PARK_LANES", 0)
    })
}

impl<T: PoolTransaction> Lane<T> {
    /// Whether the chain has passed this nonce, so the lane must not hold it.
    fn is_stale(&self, nonce: u64) -> bool {
        self.mined.is_some_and(|mined| nonce <= mined)
    }

    /// Records that the chain mined this nonce. The watermark only rises:
    /// blocks arrive in order, and a later build's refusal says no less
    /// than an earlier block did.
    fn mine(&mut self, nonce: u64, from_chain: bool) {
        self.mined = Some(self.mined.map_or(nonce, |mined| mined.max(nonce)));
        if from_chain {
            self.chain_mined = Some(self.chain_mined.map_or(nonce, |mined| mined.max(nonce)));
        }
    }

    /// Whether a canonical block is known to have mined this nonce, as
    /// against a build having said so.
    fn chain_mined(&self, nonce: u64) -> bool {
        self.chain_mined.is_some_and(|mined| nonce <= mined)
    }

    /// Why this lane will not take the nonce back: because the chain holds
    /// it, or only because a build said so.
    fn why_stale(&self, nonce: u64, give_back: bool) -> Dropped {
        match (self.chain_mined(nonce), give_back) {
            (true, _) => Dropped::Mined,
            (false, true) => Dropped::StaleGiveBack,
            (false, false) => Dropped::StaleArrival,
        }
    }

    /// A reorg took this nonce back off the chain: the watermark drops below
    /// it, or the transactions the reverted blocks give back would be
    /// filtered as mined the first time a build handed them back.
    fn unmine(&mut self, nonce: u64) {
        if self.mined.is_some_and(|mined| mined >= nonce) {
            self.mined = nonce.checked_sub(1);
        }
        if self.chain_mined.is_some_and(|mined| mined >= nonce) {
            self.chain_mined = nonce.checked_sub(1);
        }
    }

    /// An own block holding this nonce was replaced before the chain settled
    /// it: the build-side watermark drops below it, the chain's does not
    /// ([`TxQueue::release_own_blocks_from`]).
    fn unmine_unconfirmed(&mut self, nonce: u64) {
        if self.chain_mined(nonce) {
            return;
        }
        if self.mined.is_some_and(|mined| mined >= nonce) {
            self.mined = nonce.checked_sub(1).max(self.chain_mined);
        }
    }

    /// Whether this lane's park is still holding at build `build`.
    ///
    /// A pure test: every park is ended through [`Inner::unpark`], which is
    /// what keeps `Inner::parked_len` honest.
    fn park_holds(&self, build: u64) -> bool {
        self.parked.is_some_and(|parked| parked.until_build > build)
    }

    /// A transaction reached the lane by some door: at or below the nonce
    /// the account was waiting for, it is the hole (or what is left of it),
    /// so the lane can be walked again.
    fn hole_filled_by(&self, nonce: u64) -> bool {
        self.parked.is_some_and(|parked| nonce <= parked.wanted)
    }

    /// The chain mined this nonce for the sender: at or above the hole,
    /// there is no hole left -- another leader mined what was missing, and
    /// what the lane still holds above it is next.
    fn chain_passed(&self, nonce: u64) -> bool {
        self.parked.is_some_and(|parked| nonce >= parked.wanted)
    }
}

/// Why the queue let go of a transaction.
///
/// A hole in a lane -- a nonce the generator delivered and got an
/// acknowledgement for, which is then in neither the queue nor a block --
/// can only be made at one of these, so none of them is silent any more.
/// Everything the queue holds is reachable through a lane, and the lane
/// only ever loses a transaction here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dropped {
    /// The lane already held that (sender, nonce). Harmless: the generator
    /// re-sends a frame whose answer it did not hear.
    Duplicate,
    /// A canonical block carries that (sender, nonce). Harmless, and the
    /// common one: a build hands its leftovers back after another build has
    /// mined them, which under the build chain is every block.
    Mined,
    /// An arrival at or below the lane's mined watermark.
    StaleArrival,
    /// A build's give-back at or below the watermark. **This is the one
    /// that makes a hole** when the watermark came from a build's verdict
    /// about a block consensus never committed.
    StaleGiveBack,
    /// A build refused it for a nonce a canonical block confirms is behind
    /// the chain, so the lane drops it and everything below.
    StaleRefusal,
    /// A build refused it as behind the chain, but no canonical block says
    /// so: the build was standing on a block of its own that consensus did
    /// not keep. Given back rather than dropped -- acting on that verdict
    /// is what made loop214's holes. Not a loss; a reading of how often a
    /// build's state runs ahead of the chain.
    StaleUnconfirmed,
    /// A give-back for a sender with no lane at all.
    NoLane,
    /// An own block pushed past the bound on held blocks before the chain
    /// settled its height.
    HeldEvicted,
    /// An own block still held at a height the chain had already passed.
    HeldBehind,
    /// A queued transaction another at its (sender, nonce) outbid by the
    /// pool's price bump (audit 2026-10 round 3, R3-P3). Harmless: the
    /// sender replaced it.
    Outbid,
    /// A transaction builds refused [`REFUSALS_BEFORE_DROP`] times for
    /// something other than its nonce or a full block (R3-P2).
    Refused,
    /// An arrival past the queue's bound or its lane's
    /// ([`TxQueue::with_bounds`], R3-P2).
    Full,
}

impl Dropped {
    /// Every reason, in report order.
    pub const ALL: [Self; 12] = [
        Self::Duplicate,
        Self::Mined,
        Self::StaleArrival,
        Self::StaleGiveBack,
        Self::StaleRefusal,
        Self::StaleUnconfirmed,
        Self::NoLane,
        Self::HeldEvicted,
        Self::HeldBehind,
        Self::Outbid,
        Self::Refused,
        Self::Full,
    ];

    /// The name this reason is reported under.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Duplicate => "duplicate",
            Self::Mined => "mined",
            Self::StaleArrival => "stale_arrival",
            Self::StaleGiveBack => "stale_give_back",
            Self::StaleRefusal => "stale_refusal",
            Self::StaleUnconfirmed => "stale_unconfirmed",
            Self::NoLane => "no_lane",
            Self::HeldEvicted => "held_evicted",
            Self::HeldBehind => "held_behind",
            Self::Outbid => "outbid",
            Self::Refused => "refused",
            Self::Full => "full",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Duplicate => 0,
            Self::Mined => 1,
            Self::StaleArrival => 2,
            Self::StaleGiveBack => 3,
            Self::StaleRefusal => 4,
            Self::StaleUnconfirmed => 5,
            Self::NoLane => 6,
            Self::HeldEvicted => 7,
            Self::HeldBehind => 8,
            Self::Outbid => 9,
            Self::Refused => 10,
            Self::Full => 11,
        }
    }

    /// Whether this reason is ordinary traffic rather than a suspect: not
    /// sampled, and no reason to report the drops.
    const fn harmless(self) -> bool {
        matches!(self, Self::Duplicate | Self::Mined | Self::Outbid)
    }
}

/// How many refusals by builds a transaction takes before the queue drops
/// it, counting those for anything but its nonce or a full block (audit
/// 2026-10 round 3, R3-P2). The builder reports every EVM refusal that is
/// not a nonce's as an unsupported type, so a refusal cannot say whether it
/// is for good (no funds) or for now (a base fee above its cap): it is
/// counted, and given back until the count is reached.
/// `N42_TX_QUEUE_REFUSALS` overrides it; 0 never drops (the old behaviour).
const REFUSALS_BEFORE_DROP: u8 = 4;

fn refusals_before_drop() -> u8 {
    static AT: OnceLock<u8> = OnceLock::new();
    *AT.get_or_init(|| {
        std::env::var("N42_TX_QUEUE_REFUSALS").ok().and_then(|v| v.parse().ok()).unwrap_or(REFUSALS_BEFORE_DROP)
    })
}

/// The most transactions the queue holds from arrivals (R3-P2):
/// `N42_TX_QUEUE_MAX`. A 480M bench block is ~163,000 transactions and the
/// deepest queue measured ~360,000.
const QUEUE_MAX: usize = 4_000_000;

/// The most one sender's lane holds from arrivals: `N42_TX_QUEUE_LANE_MAX`.
/// Generous: the flood keeps deep lanes, and the queue's own bound is what
/// caps memory.
const LANE_MAX: usize = 1 << 20;

fn env_bound(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).filter(|v| *v > 0).unwrap_or(default)
}

/// The most (sender, nonce) refusal counts kept; past it they start over.
const REFUSAL_COUNTS_MAX: usize = 1 << 16;

/// The pool's price bump for a replacement, in percent (reth's
/// `PriceBumpConfig` default).
const REPLACE_PRICE_BUMP: u128 = 10;

/// Whether `new` may take `held`'s place at its (sender, nonce): another
/// transaction whose fee cap and tip both exceed the held one's by
/// [`REPLACE_PRICE_BUMP`] percent, as the pool requires (R3-P3). The same
/// transaction again (equal hashes) never does, so a re-sent frame's
/// duplicates cost one hash comparison.
fn outbids<T: PoolTransaction>(held: &ValidPoolTransaction<T>, new: &ValidPoolTransaction<T>) -> bool {
    if held.hash() == new.hash() {
        return false;
    }
    let bumped = |fee: u128| fee.saturating_mul(100 + REPLACE_PRICE_BUMP) / 100;
    new.max_fee_per_gas() >= bumped(held.max_fee_per_gas())
        && new.priority_fee_or_price() >= bumped(held.priority_fee_or_price())
}

/// The pool [`TxQueue::forget_mined_parallel`] runs on: eight threads of
/// the queue's own, so no job on it ever waits for the queue's lock (the
/// partition runs under it). `None` if the threads could not be started.
fn forget_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .thread_name(|i| format!("n42-queue-forget-{i}"))
            .build()
            .ok()
    })
    .as_ref()
}

/// The pool the frame planner's checks run on ([`plan_parallel_over`]):
/// the queue's own [`forget_pool`], whose other user (the forget's
/// partition) runs under the lanes' lock as the live planner does, so the
/// two never meet, and no executing block's work stands in front of a plan.
/// The global pool when the threads could not be started.
fn in_plan_pool<R: Send>(job: impl FnOnce() -> R + Send) -> R {
    match forget_pool() {
        Some(pool) => pool.install(job),
        None => job(),
    }
}

/// Where [`TxQueue::forget_mined_timed`] spent its time, in microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForgetTimes {
    /// Folding the block's (sender, nonce) pairs into a map, outside the lock.
    pub fold_us: u64,
    /// Waiting for the queue's lock, both times it is taken.
    pub lock_us: u64,
    /// Splitting the taken list into mined and kept, under the lock.
    pub partition_us: u64,
    /// Whether the taken list was the block's body, position by position
    /// (the same sender and nonce at every index): then every transaction
    /// in it is mined and the list is handed over whole, without the fold
    /// or the partition. `partition_us` is the comparison's time then.
    pub whole: bool,
    /// The taken list's length at the hand-off, against the body's: why
    /// the whole hand-over did not match (`docs/BREAKTHROUGH_DESIGN.md` 10.34:
    /// it never did on the fleet), with [`Self::first_miss`].
    pub taken_len: usize,
    /// With equal lengths, the first position whose (sender, nonce) differs
    /// from the body's; `usize::MAX` when not compared or none differs.
    pub first_miss: usize,
}

/// Where [`TxQueue::prune_block`] spent its time, in microseconds, and how
/// much it did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneTimes {
    /// The own block held at the height settled (its own lock).
    pub settle_us: u64,
    /// The block's pairs folded to one nonce a sender, outside the lock.
    pub fold_us: u64,
    /// Waiting for the lanes' lock.
    pub lock_us: u64,
    /// Under it: the inbox drained, the lanes split, the frames swept, the
    /// taken list split.
    pub remove_us: u64,
    /// The by-hash index, one write lock a shard.
    pub forget_us: u64,
    /// Handing what left the queue to the freeing thread (or freeing it
    /// here when that thread is four blocks behind), with no lock held.
    pub free_us: u64,
    /// Frees made here because every freeing thread was full.
    pub free_inline: usize,
    /// Senders in the block.
    pub senders: usize,
    /// Frames the sweep dropped.
    pub frames_swept: usize,
    /// References released by the free (a transaction is freed when its
    /// last one goes).
    pub freed: usize,
    /// `N42_PRUNE_LEAN`: the removals made (one per run of blocks folded
    /// together, see [`TxQueue::prune_blocks`]), and the blocks folded into
    /// them; 0 on the per-block path.
    pub removals: usize,
    /// Blocks folded into those removals.
    pub folded: usize,
    /// `N42_PRUNE_LEAN`: transactions the wake moved from a chunked drain's
    /// remainder (and the inbox as it stood) into their lanes, in bounded
    /// holds after the removal ([`TxQueue::finish_remainder`]), the holds
    /// made and their sum in microseconds.
    pub drained: usize,
    /// Those holds.
    pub drain_holds: usize,
    /// Their sum, lock waits included.
    pub drain_us: u64,
    /// The road's retire of the mined frames, microseconds; their frees go
    /// to the freeing thread with the rest of the prune's garbage unless
    /// `N42_ROAD_RETIRE_INLINE=1`.
    pub retire_us: u64,
    /// Road frames that retire gave back.
    pub retired: usize,
}

/// [`TxQueue::frame_census`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameCensus {
    /// Frames in the live index.
    pub live: usize,
    /// Frames aside: taken whole, kept until mined or given back.
    pub aside: usize,
    /// Frames in a chunked drain's remainder, not indexed yet.
    pub pending: usize,
    /// Frames ever indexed.
    pub inserted: u64,
    /// Frames ever refused at the index's door.
    pub refused: u64,
    /// Of those, refused because the live index was full.
    pub refused_at_cap: u64,
}

/// One canonical block for [`TxQueue::prune_blocks`]: its height and hash,
/// its `(sender, nonce)` pairs and its transaction hashes.
#[derive(Clone, Copy, Debug)]
pub struct PruneInput<'a> {
    /// The block's height.
    pub number: u64,
    /// The block's hash.
    pub hash: B256,
    /// The block's `(sender, nonce)` pairs.
    pub mined: &'a [(Address, u64)],
    /// The block's transaction hashes.
    pub hashes: &'a [B256],
}

/// Whether the canonical pruner runs lean (`N42_PRUNE_LEAN=1`, default off),
/// read and logged once: it does not drain the inbox inside its holds (the
/// builders' drains move it), and the blocks of one wake are folded into one
/// removal ([`TxQueue::prune_blocks`]). The pruner's first hold drained the
/// ingest's backlog and was the lanes lock's longest holder (33-45 ms per
/// 5 s), and a prune per block at ~22 blocks/s kept the pruner at a
/// utilisation of ~1 (`docs/DEGRADED_ONSET_ANALYSIS.md`).
pub fn prune_lean() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = n42_env::flag("N42_PRUNE_LEAN", false);
        tracing::info!(target: "n42.tx_queue", prune_lean = on, "N42_PRUNE_LEAN");
        on
    })
}

/// The lean pruner's drain budget a folded block, in transactions
/// (`N42_PRUNE_LEAN_DRAIN_TXS`, default [`LEAN_DRAIN_PER_BLOCK`]), read and
/// logged once; a wake drains at most this times its blocks, and at most
/// [`LEAN_DRAIN_WAKE_MAX`] ([`TxQueue::finish_remainder`]). 0 drains nothing.
pub fn lean_drain_budget() -> usize {
    static BUDGET: OnceLock<usize> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        let budget = n42_env::parse("N42_PRUNE_LEAN_DRAIN_TXS", LEAN_DRAIN_PER_BLOCK);
        tracing::info!(target: "n42.tx_queue", lean_drain_txs = budget, "N42_PRUNE_LEAN_DRAIN_TXS");
        budget
    })
}

/// [`lean_drain_budget`]'s default: two drainer slices a block. A wake one
/// block behind on loop351 by's lean legs (window 1) drained 2,000-49,000.
pub const LEAN_DRAIN_PER_BLOCK: usize = 2 * DRAINER_SLICE;

/// The most a lean wake drains whatever it folded: eight drainer slices.
pub const LEAN_DRAIN_WAKE_MAX: usize = 8 * DRAINER_SLICE;

/// Frees `garbage` on the queue's freeing threads ([`freeing_threads`]), or
/// here when that thread is full or absent: for a caller off the queue's
/// locks that would otherwise pay a large free on a thread that has other
/// work (the pruner dropping a wake's canonical notifications, whose blocks
/// it holds the last reference to once it is behind the engine).
pub fn free_later<G: Send + 'static>(garbage: G) {
    free_off_path(Box::new(garbage));
}

/// A pushed transaction with its sender and nonce, read when it was pushed
/// (`TxQueue::index_and_stage`, the transaction in the pusher's cache) so
/// the drain under the lanes' lock never reads the transaction itself
/// ([`Inner::insert_keyed`]). Under a deep remainder a transaction drains
/// half a second or more after its push, its memory long out of cache: on
/// loop351 by's lean legs a drained transaction cost 125 ns of the lock in
/// window 1 and 149-155 ns once the remainder held the whole ingest gate
/// (controls 114-115 ns), and the drain took 65% of the lock against 47%.
struct Keyed<T: PoolTransaction> {
    sender: Address,
    nonce: u64,
    valid: Arc<ValidPoolTransaction<T>>,
}

/// A drain slice grouped by sender off the lanes' lock
/// (`N42_TX_QUEUE_DRAIN_RUNS`, [`group_runs`]): the slice's transactions
/// with each sender's together, the senders in the order of their first
/// arrival in the slice, each sender's in nonce order (arrival order among
/// equal nonces), and where each run ends and each transaction arrived.
struct RunSlice<T: PoolTransaction> {
    items: Vec<Keyed<T>>,
    meta: RunMeta,
}

/// A grouped slice's shape, kept beside its transactions in
/// `Inner::pending_drain` ([`PendingSeg::Runs`]).
#[derive(Debug)]
struct RunMeta {
    /// Each transaction's arrival index in the slice, in the grouped order.
    pos: Vec<u32>,
    /// Each run's end, an offset into the grouped order.
    ends: Vec<u32>,
}

/// A stretch of `Inner::pending_drain`: plain transactions in inbox order,
/// inserted one at a time, or a grouped slice inserted run by run and only
/// whole. Only kept while a grouped slice is pending: with none, the whole
/// remainder is plain and this list is empty.
#[derive(Debug)]
enum PendingSeg {
    Plain(usize),
    Runs(RunMeta),
}

/// Groups one drain slice by sender, off the lanes' lock: reads only the
/// sender and nonce the push recorded ([`Keyed`]), never a transaction.
/// Stable: a sender's transactions keep their arrival order among equal
/// nonces, so the first of two duplicates is still the one a lane keeps.
fn group_runs<T: PoolTransaction>(batch: Vec<Keyed<T>>) -> RunSlice<T> {
    let n = batch.len();
    let mut index: AddressHashMap<u32> = AddressHashMap::with_capacity_and_hasher(n, Default::default());
    let mut run_of: Vec<u32> = Vec::with_capacity(n);
    let mut counts: Vec<u32> = Vec::new();
    for keyed in &batch {
        let next = counts.len() as u32;
        let run = *index.entry(keyed.sender).or_insert(next);
        if run == next {
            counts.push(0);
        }
        counts[run as usize] += 1;
        run_of.push(run);
    }
    let mut ends = Vec::with_capacity(counts.len());
    let mut cursor = Vec::with_capacity(counts.len());
    let mut acc = 0u32;
    for count in &counts {
        cursor.push(acc);
        acc += count;
        ends.push(acc);
    }
    let mut slots: Vec<Option<(u32, Keyed<T>)>> = std::iter::repeat_with(|| None).take(n).collect();
    for (pos, (keyed, run)) in batch.into_iter().zip(run_of).enumerate() {
        let at = &mut cursor[run as usize];
        slots[*at as usize] = Some((pos as u32, keyed));
        *at += 1;
    }
    let nonce = |slot: &Option<(u32, Keyed<T>)>| slot.as_ref().map_or(0, |(_, keyed)| keyed.nonce);
    let mut start = 0usize;
    for &end in &ends {
        let run = &mut slots[start..end as usize];
        if !run.windows(2).all(|w| nonce(&w[0]) <= nonce(&w[1])) {
            // Stable: equal nonces stay in arrival order.
            run.sort_by_key(|slot| nonce(slot));
        }
        start = end as usize;
    }
    let (pos, items): (Vec<u32>, Vec<Keyed<T>>) = slots.into_iter().flatten().unzip();
    RunSlice { items, meta: RunMeta { pos, ends } }
}

/// What a prune took out of the queue, held until every lock is released.
struct PruneGarbage<T: PoolTransaction> {
    lanes: Vec<BTreeMap<u64, Arc<ValidPoolTransaction<T>>>>,
    taken: Vec<Arc<ValidPoolTransaction<T>>>,
    frames: Vec<FrameTxs<T>>,
    index: Vec<Arc<ValidPoolTransaction<T>>>,
}

impl<T: PoolTransaction> Default for PruneGarbage<T> {
    fn default() -> Self {
        Self { lanes: Vec::new(), taken: Vec::new(), frames: Vec::new(), index: Vec::new() }
    }
}

/// Whether the road frames a prune retires are dropped where the prune
/// runs (`N42_ROAD_RETIRE_INLINE=1`, default off: their transactions go to
/// the freeing thread with the rest of the prune's garbage), read and
/// logged once. Stage fg: the retired frames held the last references of
/// their pooled transactions, and their frees were most of the canonical
/// pruner thread's cycles.
fn road_retire_inline() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = std::env::var("N42_ROAD_RETIRE_INLINE").is_ok_and(|v| v == "1");
        tracing::info!(target: "n42.tx_queue", road_retire_inline = on, "N42_ROAD_RETIRE_INLINE");
        on
    })
}

/// Garbage on its way to the freeing thread, type-erased: one thread serves
/// whatever transaction type the queue holds.
type Freeable = Box<dyn Send>;

/// The queue's freeing thread (`n42-queue-free`): what a prune took out of
/// the queue is released there, off the prune and off every lock. A
/// 200,000-transaction block is 600,000 references and 200,000
/// transactions freed, 27-31 ms on one thread with the system allocator
/// (`prune_tests::bench_prune_block`) -- most of the prune once nothing was
/// freed under a lock. Freeing in parallel was worse (110-150 ms: frees of
/// one allocator's objects from several threads contend). The channel holds
/// four blocks; a prune that finds it full frees its own garbage, so a
/// freeing thread that falls behind slows the prune down rather than letting
/// memory grow. `None` if the thread could not be started.
///
/// `N42_QUEUE_FREE_THREADS=<n>` (default 1) runs `n` of them, a channel of
/// four each, offered in turn and the next tried when one is full. Round
/// 10.173: on loop351 a folded wake of 10-12 blocks found the one thread
/// behind the previous wake's garbage every time and freed 13-15 ms a
/// block inline, 40% of the wake. The 2026-09 contention measurement was
/// with the system allocator; the fleet runs jemalloc.
fn freeing_threads() -> &'static [std::sync::mpsc::SyncSender<Freeable>] {
    static SENDERS: OnceLock<Vec<std::sync::mpsc::SyncSender<Freeable>>> = OnceLock::new();
    SENDERS.get_or_init(|| {
        let threads =
            n42_env::parse::<usize>("N42_QUEUE_FREE_THREADS", 1).max(1);
        if threads > 1 {
            tracing::info!(target: "n42.tx_queue", threads, "N42_QUEUE_FREE_THREADS");
        }
        (0..threads)
            .filter_map(|i| {
                let (tx, rx) = std::sync::mpsc::sync_channel::<Freeable>(4);
                let name = if i == 0 { "n42-queue-free".to_owned() } else { format!("n42-queue-free{i}") };
                std::thread::Builder::new()
                    .name(name)
                    .spawn(move || {
                        while let Ok(garbage) = rx.recv() {
                            drop(garbage);
                        }
                    })
                    .ok()
                    .map(|_| tx)
            })
            .collect()
    })
}

/// Offers `garbage` to the freeing threads in turn; `Some` gives it back
/// when every one is full (or none could be started), to be dropped here.
fn offer_to_freeing(mut garbage: Freeable) -> Option<Freeable> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let senders = freeing_threads();
    if senders.is_empty() {
        return Some(garbage);
    }
    let first = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    for i in 0..senders.len() {
        match senders[(first + i) % senders.len()].try_send(garbage) {
            Ok(()) => return None,
            Err(std::sync::mpsc::TrySendError::Full(back) | std::sync::mpsc::TrySendError::Disconnected(back)) => {
                garbage = back;
            }
        }
    }
    Some(garbage)
}

/// Hands `garbage` to the queue's freeing threads ([`freeing_threads`]), or
/// drops it here when that thread is full or absent.
fn free_off_path(garbage: Freeable) {
    if let Some(garbage) = offer_to_freeing(garbage) {
        drop(garbage);
    }
}

/// `N42_HOLD_FREE_SPILL=<n>` (default 0, off), read and logged once: the
/// most spill threads an own block's hold may have freeing at once.
///
/// The hold ([`TxQueue::hold_own_block_timed`]) runs inside the hand-off of
/// the parent, and the execution layer's answer to a chained build -- with
/// the header frame that starts the next build -- waits for that hand-off.
/// When every freeing thread is full the hold frees an evicted 200,000-
/// transaction block itself: 40-60 ms on 6-16% of the builds on loop351
/// FUA/FUB (`evict_free_us`), 86-88% of the start wait of the builds that
/// started only at the seal trigger. With a spill allowance that garbage is
/// dropped on a short-lived thread of its own instead (`n42-hold-spill`);
/// past `n` in flight it is freed here as before, so memory stays bounded.
fn hold_free_spill() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| {
        let max = n42_env::parse::<usize>("N42_HOLD_FREE_SPILL", 0);
        tracing::info!(target: "n42.tx_queue", hold_free_spill = max, "N42_HOLD_FREE_SPILL");
        max
    })
}

/// Spill threads of [`hold_free_spill`] still freeing.
static HOLD_SPILLS_IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Drops `garbage` on a thread of its own when fewer than `max` such
/// threads (counted in `in_flight`) are running; otherwise gives it back.
/// A thread that cannot be started drops it on the way out of the spawn.
fn spill_free(garbage: Freeable, max: usize, in_flight: &'static std::sync::atomic::AtomicUsize) -> Option<Freeable> {
    use std::sync::atomic::Ordering;
    /// Releases the slot when the spill thread ends, however it ends.
    struct Slot(&'static std::sync::atomic::AtomicUsize);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    if in_flight.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < max).then_some(n + 1)).is_err() {
        return Some(garbage);
    }
    let slot = Slot(in_flight);
    let _ = std::thread::Builder::new().name("n42-hold-spill".to_owned()).spawn(move || {
        let _slot = slot;
        drop(garbage);
    });
    None
}

/// [`free_off_path`] for the own-block hold: the freeing threads first,
/// then a spill thread ([`hold_free_spill`]), and only then here.
fn free_off_path_or_spill(garbage: Freeable) {
    let Some(garbage) = offer_to_freeing(garbage) else { return };
    let max = hold_free_spill();
    if max == 0 {
        drop(garbage);
        return;
    }
    if let Some(garbage) = spill_free(garbage, max, &HOLD_SPILLS_IN_FLIGHT) {
        drop(garbage);
    }
}

/// `N42_BUILD_AHEAD_GATE=seal` (two-ahead) on the execution layer: a build
/// starting at a height gives back the own blocks held at that height or
/// above ([`TxQueue::release_own_blocks_from`]). Off by default.
///
/// Why only there: under two-ahead the build of N+1 starts on sealed N before
/// N is proposed, and that start holds N's transactions. When N is then not
/// proposed (a tenure end, a timeout) the leader builds the height again on
/// another parent, and N's transactions stayed held until the chain settled
/// the height -- out of the replacement's reach, then offered again as "an own
/// block at this height was not the one committed" (stage w's block 1024).
/// Under the default gate an own block is held only once its proposal is
/// handed off, so a build at its height replacing it is a view change.
pub fn release_replaced_own_blocks() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_BUILD_AHEAD_GATE").is_ok_and(|v| v.trim() == "seal"))
}

/// Whether an own block's hand-off signals the next build before holding
/// the block (`N42_HANDOFF_DONE_FIRST=1`, default off), read and logged
/// once. On, [`TxQueue::hold_own_block`] also folds an eviction's drop
/// accounting into one add and frees the evicted transactions on the
/// queue's freeing thread: after the degraded onset every hold evicts a
/// 200,000-transaction block, and the next build's selector waited on that
/// eviction (`start_handoff_ms` 2 -> 10-12, `docs/DEGRADED_ONSET_ANALYSIS.md`).
pub fn handoff_done_first() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = n42_env::flag("N42_HANDOFF_DONE_FIRST", false);
        tracing::info!(target: "n42.tx_queue", handoff_done_first = on, "N42_HANDOFF_DONE_FIRST");
        on
    })
}

/// Where [`TxQueue::hold_own_block_timed`] spent its time, microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HoldTimes {
    /// The whole hold, the eviction and its free included.
    pub hold_us: u64,
    /// The evicted blocks' free (or its hand-over to the freeing thread).
    pub evict_free_us: u64,
    /// Transactions evicted.
    pub evicted: usize,
}

impl<T: PoolTransaction + 'static> PruneGarbage<T> {
    /// Releases everything on the freeing thread ([`freeing_threads`]), or
    /// here when it is full or absent. The by-hash index's references go
    /// last: they are usually the last ones, so that is where the
    /// transactions themselves are freed.
    /// `true` when it was freed here (every freeing thread full or absent).
    fn free(self) -> bool {
        if self.lanes.is_empty() && self.taken.is_empty() && self.frames.is_empty() && self.index.is_empty() {
            return false;
        }
        match offer_to_freeing(Box::new(self)) {
            None => false,
            Some(garbage) => {
                drop(garbage);
                true
            }
        }
    }

    fn len(&self) -> usize {
        self.lanes.iter().map(BTreeMap::len).sum::<usize>()
            + self.taken.len()
            + self.frames.iter().map(|frame| frame.len()).sum::<usize>()
            + self.index.len()
    }
}

/// Each sender's highest nonce in `mined`. A block is runs of one sender's
/// consecutive nonces (a frame is one sender's run on the bench), so the
/// map is touched once a run, not once a transaction.
fn fold_highest(mined: impl IntoIterator<Item = (Address, u64)>) -> AddressHashMap<u64> {
    let mut highest: AddressHashMap<u64> = AddressHashMap::default();
    let mut run: Option<(Address, u64)> = None;
    let flush = |highest: &mut AddressHashMap<u64>, (sender, nonce): (Address, u64)| {
        let entry = highest.entry(sender).or_insert(nonce);
        *entry = (*entry).max(nonce);
    };
    for (sender, nonce) in mined {
        match run.as_mut() {
            Some((current, top)) if *current == sender => *top = (*top).max(nonce),
            _ => {
                if let Some(done) = run.replace((sender, nonce)) {
                    flush(&mut highest, done);
                }
            }
        }
    }
    if let Some(done) = run {
        flush(&mut highest, done);
    }
    highest
}

/// How many transactions the queue let go of since the last report, by
/// reason, with the first few named.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropReport {
    /// Counts in [`Dropped::ALL`] order.
    pub counts: [u64; 12],
    /// The first few, as (reason, sender, nonce): enough to take one sender
    /// to the generator's own log and see which nonce went missing.
    pub samples: Vec<(Dropped, Address, u64)>,
}

impl DropReport {
    /// Whether anything was let go of that a hole could be hiding behind.
    ///
    /// A duplicate is the generator re-sending, and a transaction the chain
    /// holds is the build chain handing back what the next build mined:
    /// both are the queue working. Everything else is worth a line.
    pub fn interesting(&self) -> bool {
        self.counts
            .iter()
            .enumerate()
            .any(|(i, n)| !Dropped::ALL[i].harmless() && *n > 0)
    }

    /// The reasons that fired, as `name=count` pairs.
    pub fn named(&self) -> Vec<(&'static str, u64)> {
        Dropped::ALL
            .into_iter()
            .filter(|reason| self.counts[reason.index()] > 0)
            .map(|reason| (reason.name(), self.counts[reason.index()]))
            .collect()
    }
}

/// How many (reason, sender, nonce) triples a report carries.
const DROP_SAMPLES: usize = 8;

/// What a give-back did: how many went back to the lanes, and how many were
/// dropped because the chain had already mined them (or their sender has no
/// lane left to go back to).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GaveBack {
    offered: usize,
    filtered: usize,
}

/// The lanes' lock as [`TxQueue::lock_inner`] hands it out: the guard, when
/// it was taken, how long the caller waited for it, and who the caller is.
struct TimedInner<'a, T: PoolTransaction> {
    guard: parking_lot::MutexGuard<'a, Inner<T>>,
    at: std::time::Instant,
    waited: std::time::Duration,
    caller: &'static std::panic::Location<'static>,
    /// The queue's depth mirror ([`TxQueue::gate_len`]), stored from the
    /// lanes as the guard is released.
    mirror: &'a std::sync::atomic::AtomicU64,
}

/// `len` and `parked_len` packed into one word for the depth mirror: the
/// parked total in the high half, the queued total in the low half, each
/// saturated at `u32::MAX` (a queue of four billion is not a state this
/// node reaches; saturating keeps a wrong value from wrapping into the
/// other half).
const fn pack_depth(len: usize, parked: usize) -> u64 {
    let len = if len > u32::MAX as usize { u32::MAX as u64 } else { len as u64 };
    let parked = if parked > u32::MAX as usize { u32::MAX as u64 } else { parked as u64 };
    (parked << 32) | len
}

/// The (len, parked) a packed mirror holds.
const fn unpack_depth(packed: u64) -> (u64, u64) {
    (packed & 0xffff_ffff, packed >> 32)
}

/// The lanes' lock and the inbox drain, measured for the 5 s report
/// ([`take_lock_stats`]): how often the lock was held and for how long in
/// all, its longest hold (and who held it) and its longest wait, and the
/// drains' count, transactions and hold time. Process-wide: a node has one
/// queue.
struct LockCounters {
    holds: std::sync::atomic::AtomicU64,
    hold_ns: std::sync::atomic::AtomicU64,
    hold_max_ns: std::sync::atomic::AtomicU64,
    wait_max_ns: std::sync::atomic::AtomicU64,
    wait_ns: std::sync::atomic::AtomicU64,
    drains: std::sync::atomic::AtomicU64,
    drain_txs: std::sync::atomic::AtomicU64,
    drain_ns: std::sync::atomic::AtomicU64,
    drain_max_ns: std::sync::atomic::AtomicU64,
    drain_chunks: std::sync::atomic::AtomicU64,
    drain_chunk_max_txs: std::sync::atomic::AtomicU64,
    drain_finished: std::sync::atomic::AtomicU64,
    drain_group_ns: std::sync::atomic::AtomicU64,
    drain_insert_ns: std::sync::atomic::AtomicU64,
    drain_runs: std::sync::atomic::AtomicU64,
    drain_run_txs: std::sync::atomic::AtomicU64,
}

static LOCK_COUNTERS: LockCounters = LockCounters {
    holds: std::sync::atomic::AtomicU64::new(0),
    hold_ns: std::sync::atomic::AtomicU64::new(0),
    hold_max_ns: std::sync::atomic::AtomicU64::new(0),
    wait_max_ns: std::sync::atomic::AtomicU64::new(0),
    wait_ns: std::sync::atomic::AtomicU64::new(0),
    drains: std::sync::atomic::AtomicU64::new(0),
    drain_txs: std::sync::atomic::AtomicU64::new(0),
    drain_ns: std::sync::atomic::AtomicU64::new(0),
    drain_max_ns: std::sync::atomic::AtomicU64::new(0),
    drain_chunks: std::sync::atomic::AtomicU64::new(0),
    drain_chunk_max_txs: std::sync::atomic::AtomicU64::new(0),
    drain_finished: std::sync::atomic::AtomicU64::new(0),
    drain_group_ns: std::sync::atomic::AtomicU64::new(0),
    drain_insert_ns: std::sync::atomic::AtomicU64::new(0),
    drain_runs: std::sync::atomic::AtomicU64::new(0),
    drain_run_txs: std::sync::atomic::AtomicU64::new(0),
};

/// The caller that set the current longest hold, beside it.
static HOLD_MAX_AT: Mutex<Option<&'static std::panic::Location<'static>>> = Mutex::new(None);

/// `N42_LOCK_SITES=1`: the lanes' lock's holds summed by the caller that
/// took them (`file:line`, holds, held and waited nanoseconds), so the 5 s
/// `ingest` line can be followed by who holds the lock's duty. A few dozen
/// sites, searched linearly under a lock of their own at each release.
static HOLD_SITES: Mutex<Vec<LockSite>> = Mutex::new(Vec::new());

/// One caller's share of the lanes' lock since the last [`take_lock_sites`].
#[derive(Clone, Copy, Debug)]
pub struct LockSite {
    /// Where the lock was taken.
    pub at: &'static std::panic::Location<'static>,
    /// Holds taken there.
    pub holds: u64,
    /// Their holds' sum, nanoseconds.
    pub hold_ns: u64,
    /// Their waits' sum, nanoseconds.
    pub wait_ns: u64,
}

fn lock_sites_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_LOCK_SITES").is_ok_and(|v| v == "1"))
}

fn note_lock_site(at: &'static std::panic::Location<'static>, hold_ns: u64, wait_ns: u64) {
    let mut sites = HOLD_SITES.lock();
    if let Some(site) = sites.iter_mut().find(|site| std::ptr::eq(site.at, at)) {
        site.holds += 1;
        site.hold_ns += hold_ns;
        site.wait_ns += wait_ns;
    } else {
        sites.push(LockSite { at, holds: 1, hold_ns, wait_ns });
    }
}

/// The lanes' lock by caller since the last call, which resets it, the
/// largest duty first; empty unless `N42_LOCK_SITES=1`.
#[allow(clippy::unnecessary_sort_by)] // diagnostic dump; sort call kept as written
pub fn take_lock_sites() -> Vec<LockSite> {
    let mut sites = std::mem::take(&mut *HOLD_SITES.lock());
    sites.sort_unstable_by(|a, b| b.hold_ns.cmp(&a.hold_ns));
    sites
}

/// What [`take_lock_stats`] reports: the lanes' lock and the inbox drain
/// since the previous call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockStats {
    /// Times the lanes' lock was taken and released.
    pub holds: u64,
    /// Their holds' sum, nanoseconds: over the interval, the lock's duty.
    pub hold_ns: u64,
    /// The longest single hold, nanoseconds, and where it was taken.
    pub hold_max_ns: u64,
    /// `file:line` of the longest hold's caller, when one was recorded.
    pub hold_max_at: Option<&'static std::panic::Location<'static>>,
    /// The longest wait for the lock, nanoseconds, and the waits' sum.
    pub wait_max_ns: u64,
    /// Sum of every wait for the lock, nanoseconds.
    pub wait_ns: u64,
    /// Inbox drains that moved anything into the lanes, the transactions
    /// they moved, their time under the lock in all and the longest one.
    pub drains: u64,
    /// Transactions those drains moved.
    pub drain_txs: u64,
    /// The drains' time under the lock, nanoseconds.
    pub drain_ns: u64,
    /// The longest drain, nanoseconds.
    pub drain_max_ns: u64,
    /// Holds of the lanes' lock a chunked drainer made
    /// (`N42_TX_QUEUE_DRAIN_CHUNK`); each is also one of `drains`.
    pub drain_chunks: u64,
    /// The most transactions one of those holds moved.
    pub drain_chunk_max_txs: u64,
    /// Chunked remainders another lock holder finished before draining the
    /// inbox (a build's start, a prune): those holds are not bounded.
    pub drain_finished: u64,
    /// Time the drains spent grouping their batches into per-sender runs
    /// off the lanes' lock (`N42_TX_QUEUE_DRAIN_RUNS`), nanoseconds.
    pub drain_group_ns: u64,
    /// Time the drains spent inserting transactions into the lanes under
    /// the lock (per transaction or run by run), nanoseconds: `drain_ns`
    /// without the frame indexing and the remainder's bookkeeping.
    pub drain_insert_ns: u64,
    /// Per-sender runs inserted whole under the lock, and the transactions
    /// they carried (the rest of `drain_txs` went in one at a time).
    pub drain_runs: u64,
    /// Transactions inserted as part of a run.
    pub drain_run_txs: u64,
}

/// The lanes' lock and drain counters since the last call, which resets
/// them: the 5 s `ingest` line reports one interval each.
pub fn take_lock_stats() -> LockStats {
    use std::sync::atomic::Ordering::Relaxed;
    let c = &LOCK_COUNTERS;
    let hold_max_at = HOLD_MAX_AT.lock().take();
    LockStats {
        holds: c.holds.swap(0, Relaxed),
        hold_ns: c.hold_ns.swap(0, Relaxed),
        hold_max_ns: c.hold_max_ns.swap(0, Relaxed),
        hold_max_at,
        wait_max_ns: c.wait_max_ns.swap(0, Relaxed),
        wait_ns: c.wait_ns.swap(0, Relaxed),
        drains: c.drains.swap(0, Relaxed),
        drain_txs: c.drain_txs.swap(0, Relaxed),
        drain_ns: c.drain_ns.swap(0, Relaxed),
        drain_max_ns: c.drain_max_ns.swap(0, Relaxed),
        drain_chunks: c.drain_chunks.swap(0, Relaxed),
        drain_chunk_max_txs: c.drain_chunk_max_txs.swap(0, Relaxed),
        drain_finished: c.drain_finished.swap(0, Relaxed),
        drain_group_ns: c.drain_group_ns.swap(0, Relaxed),
        drain_insert_ns: c.drain_insert_ns.swap(0, Relaxed),
        drain_runs: c.drain_runs.swap(0, Relaxed),
        drain_run_txs: c.drain_run_txs.swap(0, Relaxed),
    }
}

/// Counts `n` into an in-hand counter for as long as it lives, so every way
/// out of the holder (an early return, a panic) lowers it again.
#[derive(Debug)]
struct InHandGuard<'a> {
    counter: &'a std::sync::atomic::AtomicUsize,
    n: usize,
}

impl<'a> InHandGuard<'a> {
    fn raise(counter: &'a std::sync::atomic::AtomicUsize, n: usize) -> Self {
        counter.fetch_add(n, std::sync::atomic::Ordering::AcqRel);
        Self { counter, n }
    }
}

impl Drop for InHandGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.n, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Raises `max` to `value` if it is larger; returns whether it did. A load
/// first, so the common case (not a new maximum) writes nothing to a line
/// every lock of the queue would otherwise share.
fn raise_max(max: &std::sync::atomic::AtomicU64, value: u64) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    value > max.load(Relaxed) && max.fetch_max(value, Relaxed) < value
}

/// A hold or a wait of the queue's lock this long is said.
const SLOW_LOCK: std::time::Duration = std::time::Duration::from_secs(1);

impl<T: PoolTransaction> std::ops::Deref for TimedInner<'_, T> {
    type Target = Inner<T>;
    fn deref(&self) -> &Inner<T> {
        &self.guard
    }
}

impl<T: PoolTransaction> std::ops::DerefMut for TimedInner<'_, T> {
    fn deref_mut(&mut self) -> &mut Inner<T> {
        &mut self.guard
    }
}

impl<T: PoolTransaction> Drop for TimedInner<'_, T> {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::{Relaxed, Release};
        // Still under the lock: mirror stores are ordered by it, so the
        // mirror only ever holds a depth the lanes really had at a release.
        // A chunked drain's remainder is queued as far as the gate is
        // concerned: it left `staged` and is on its way into the lanes.
        let queued = self.guard.len + self.guard.pending_drain.len();
        self.mirror.store(pack_depth(queued, self.guard.parked_len), Release);
        // Road transactions a flush put in the lanes leave the road's count
        // only now, after the mirror counts them: a gate reading the road's
        // count before the mirror never misses them (`N42_FRAME_ROAD`).
        if self.guard.road_unaccounted != 0 {
            let moved = std::mem::take(&mut self.guard.road_unaccounted);
            self.guard.road.sub_len(moved);
        }
        let held = self.at.elapsed();
        let held_ns = held.as_nanos() as u64;
        let waited_ns = self.waited.as_nanos() as u64;
        let c = &LOCK_COUNTERS;
        c.holds.fetch_add(1, Relaxed);
        c.hold_ns.fetch_add(held_ns, Relaxed);
        if waited_ns > 0 {
            c.wait_ns.fetch_add(waited_ns, Relaxed);
            raise_max(&c.wait_max_ns, waited_ns);
        }
        if raise_max(&c.hold_max_ns, held_ns) {
            *HOLD_MAX_AT.lock() = Some(self.caller);
        }
        if lock_sites_on() {
            note_lock_site(self.caller, held_ns, waited_ns);
        }
        if held >= SLOW_LOCK || self.waited >= SLOW_LOCK {
            tracing::warn!(
                target: "n42.tx_queue",
                held_ms = held.as_millis() as u64,
                waited_ms = self.waited.as_millis() as u64,
                caller = %self.caller,
                "the queue's lock was held or waited for a second or more"
            );
        }
    }
}

struct Inner<T: PoolTransaction> {
    // Keyed by address with alloy's fixed-bytes hasher: the builder looks a
    // lane up per transaction, and std's SipHash was 3% of its thread.
    //
    // A lane never holds a transaction at or below its sender's mined
    // watermark, whichever door it came in by -- an arrival, a build's
    // give-back, an own block the chain settled elsewhere. The give-back is
    // the door that mattered: what a build took is outside the lanes, so a
    // canonical prune cannot see it, and a take handed back after its block
    // was pruned used to stay queued for the rest of the leg.
    lanes: AddressHashMap<Lane<T>>,
    /// Senders with queued transactions, in the order their queued run began;
    /// a sender taken from the front goes to the back if it has more.
    arrivals: VecDeque<Address>,
    len: usize,
    /// What the last build took, and the parent it built on.
    last_build: Option<(B256, Vec<Arc<ValidPoolTransaction<T>>>)>,
    /// A frame build's takes not yet applied to the lanes: (frame id, how
    /// many of its transactions from its start). Applied by
    /// [`Inner::settle`] at the next lock ([`TxQueue::lock_inner`]).
    pending: Vec<(B256, usize)>,
    /// A batched off-lock settle's runs not yet out of their lanes
    /// ([`TxQueue::settle_offlock`]): (sender, first nonce, end), each one
    /// sender's whole noted run, so a lane is either settled or untouched.
    /// Their transactions are already in the build's taken list (in plan
    /// order) and out of `len`. Applied by [`Inner::settle`] like `pending`,
    /// so every hold but the drainer's and the settle's own batches finishes
    /// them first.
    settling: Vec<(Address, u64, u64)>,
    /// Holes a build ran into: (sender, the account's next nonce, the lowest
    /// queued nonce above it). The feed fills them from the pool.
    gaps: Vec<(Address, u64, u64)>,
    /// Builds' refusals of a (sender, nonce) for anything but its nonce or
    /// a full block ([`REFUSALS_BEFORE_DROP`]). Kept at the count once
    /// reached, so a copy the gap fill brings back goes at its next refusal.
    refusals: alloy_primitives::map::HashMap<(Address, u64), u8>,
    /// The most transactions arrivals fill the queue to ([`QUEUE_MAX`]).
    max_len: usize,
    /// The most one lane holds from arrivals ([`LANE_MAX`]).
    lane_max: usize,
    /// Transactions this node's own built blocks took out of the queue before
    /// the chain committed them: (block number, block hash, the
    /// transactions). A block that consensus never commits -- its view timed
    /// out, another leader's block took its height -- would otherwise have
    /// carried them away for good, and every affected sender's lane would
    /// start above the chain's nonce (round 43: whole legs of 40,000
    /// nonce refusals a block after a stall). Settled by the canonical
    /// pruner: the same hash drops them, another hash at the height gives
    /// back the ones it does not carry. Bounded to the last few blocks.
    #[allow(clippy::type_complexity)] // hot-path queue field; its type is kept inline
    held: VecDeque<(u64, B256, Vec<Arc<ValidPoolTransaction<T>>>)>,
    /// Lanes stepped over behind a hole ([`Parked`]), roughly in the order
    /// their parks expire -- a park always ends `PARK_BUILDS` builds after
    /// the build that set it, and this is walked from the front, so an
    /// entry behind a younger one waits at most a few builds longer. A
    /// parked lane is out of `arrivals` entirely, so the walk does not step
    /// over it once per transaction: at the bench tier a build takes
    /// 163,000 transactions, and re-walking even a few hundred parked lanes
    /// for each of them would cost more than the defect. Drained at the
    /// start of every build ([`Inner::readmit_parked`]), which is also what
    /// makes a park impossible to lose.
    parked_order: VecDeque<Address>,
    /// How many transactions the parked lanes hold, as a running total.
    ///
    /// The ingest's gate reads the queue's depth once per frame -- thousands
    /// of times a second -- and what it must not count is supply no build
    /// can take. On loop209 Pa it did: node3's lanes parked, its depth stayed
    /// at 569,520 above the gate's 543,333, the gate shut, nothing arrived,
    /// its own blocks were empty so nothing was pruned, and the node
    /// proposed empty blocks for fifteen seconds until the tenure changed
    /// (`usable=0 queued=569520` on every build, `ingest ... rate=30591
    /// gate_us_per_frame=86660`). Walking the lanes per frame is not an
    /// option, so this is kept up to date at the few places a parked lane's
    /// contents or its park can change, and a test pins it against the walk.
    parked_len: usize,
    /// What the queue has let go of since the last report ([`Dropped`]).
    drops: DropReport,
    /// Parks refused by the cap since the process started; on the prune
    /// line, because a cap that keeps firing means something is asking for
    /// far more parking than a hole would explain. With parking off it
    /// counts every park that was asked for, which is the same reading.
    park_capped: u64,
    /// How many lanes this queue may park at once; 0 is no parking.
    /// [`park_lane_cap`] unless a test said otherwise.
    park_lanes: usize,
    /// The highest block number a canonical prune has taken out of the
    /// lanes.
    ///
    /// A build standing on a parent below this is standing behind its own
    /// queue: the lanes no longer hold what that parent's state is waiting
    /// for, so every lane's head is above its account nonce and the build
    /// can use none of them. See [`TxQueue::pruned_through`].
    pruned_through: u64,
    /// The sender a build is taking a run from, and how much of the run is
    /// left. See [`run_length`].
    current: Option<(Address, usize)>,
    /// Consecutive nonces a build takes from one sender before moving on.
    run: usize,
    /// Builds this queue has served, so a give-back line names the build
    /// that asked: two builds in flight on one parent are the shape this
    /// node's stale give-back came from, and the numbers tell them apart.
    builds: u64,
    /// The frames the ingest admitted whole ([`frames`]). Kept whether or
    /// not the chain builds frame blocks; nothing reads it unless asked.
    frames: frames::FrameIndex<T>,
    /// A chunked drain's remainder (`N42_TX_QUEUE_DRAIN_CHUNK`, see
    /// [`TxQueue::drain_now`]): transactions taken out of the inbox and not
    /// yet in their lanes, in inbox order. Counted in the depth mirror. Any
    /// other drain finishes it first, so the inbox's order is the lanes'
    /// order whoever drains.
    pending_drain: VecDeque<Keyed<T>>,
    /// How `pending_drain` divides into plain stretches and grouped slices
    /// (`N42_TX_QUEUE_DRAIN_RUNS`), front to back; empty while no grouped
    /// slice is pending, and then all of `pending_drain` is plain.
    pending_segs: VecDeque<PendingSeg>,
    /// The frames noted with that remainder, each with the count of
    /// remainder transactions ever queued ([`Inner::pending_in`]) once its
    /// own were in the remainder: indexed when [`Inner::pending_out`]
    /// reaches that mark, i.e. once its last transaction is in its lane (a
    /// frame is never indexed before its transactions are queued, as in
    /// the one-hold drain). Marks never decrease, front to back.
    pending_frames: VecDeque<(u64, NewFrame, Option<FrameTxs<T>>)>,
    /// Transactions ever put in `pending_drain`, and ever moved out of it
    /// into the lanes: the frame marks above count on these.
    pending_in: u64,
    pending_out: u64,
    /// The last walk of the lanes [`TxQueue::usable`] made
    /// (`N42_QUEUE_OFFLOCK`): reused while [`Inner::lanes_gen`] has not
    /// moved, with what the quiet holds inserted since added.
    usable_cache: Option<UsableWalk>,
    /// The child's frame plan, prepared while the build it follows is still
    /// executing (`N42_PLAN_AHEAD`, [`Prepared`]).
    prepared: Option<Prepared<T>>,
    /// The plan of the build after next (`N42_PLAN_AHEAD_DEPTH=2`,
    /// [`TxQueue::prepare_second_in`]): made, with `prepared` full, on the
    /// lanes as `prepared` left them. Promoted to `prepared` by the next
    /// build that uses `prepared` whole, given back first (before
    /// `prepared`, before any top-up or fresh plan) by every other path.
    prepared2: Option<Prepared<T>>,
    /// [`Inner::builds`] when a second plan was last tried: at most one try
    /// a build.
    second_tried: u64,
    /// The last hand-off that forgot a build's whole take as mined by an own
    /// block, and that block's hash ([`TxQueue::hold_own_block`]): what a
    /// prepared plan is accepted against.
    handed: Option<Handed>,
    /// Raised by every hold of the lanes' lock that may take, remove,
    /// re-insert or park a lane's entries: every [`TxQueue::lock_inner`]
    /// and a [`Inner::settle`] that applied anything. Not raised by the
    /// holds that only drain the inbox (arrivals are inserted, never
    /// replace an entry) or read and touch nothing of the lanes
    /// ([`TxQueue::lock_inner_quiet`]). An off-lock preparation
    /// (`N42_QUEUE_OFFLOCK`) applies its plan only if this has not moved
    /// since the hold it planned under.
    lanes_gen: u64,
    /// The highest nonce per sender of a canonical block an off-lock prune
    /// is splitting the lanes for, while it runs: a prepared plan holding
    /// any of them is refused at once ([`Inner::prepared_verdict`]), not
    /// after the prune's last batch.
    pruning: Option<Arc<AddressHashMap<u64>>>,
    /// [`frames::FrameIndex::swept_at_take`] at the last build start.
    swept_reported: u64,
    /// The frame road (`N42_FRAME_ROAD`), shared with [`TxQueue`].
    road: Arc<road::Road<T>>,
    /// The road's epoch while it runs as the road (`N42_FRAME_ROAD=1`), 0
    /// otherwise: every road hook under this lock is off at 0. Raised only
    /// under this lock ([`Inner::road_flush`]).
    road_epoch: u64,
    /// Road senders that may hold lane entries -- the lane debt of
    /// invariant R1 -- kept loosely: a sender is added when an entry
    /// reaches its lane by any door, and dropped by
    /// [`Inner::road_gate_open`] once its lane is empty.
    road_debt: AddressHashSet,
    /// Road frames the last [`Inner::plan_frames`] took.
    road_planned: usize,
    /// Road transactions this hold moved into the lanes (a flush), lowered
    /// from the road's count after the depth mirror counts them.
    road_unaccounted: usize,
    /// Since which build the road's gate has been shut with the debt not
    /// shrinking, and the debt then ([`Inner::road_note_stuck`]).
    road_stuck: Option<RoadStuck>,
    /// Frames frame plans took from the index and the lanes (not the
    /// road's), a running total: the progress a stuck gate is judged by.
    frames_planned: u64,
    /// The build before which no stuck flush fires: the cool-down after a
    /// flush, long enough to take the frames it moved into the lanes.
    road_stuck_armed: u64,
    /// The build of the last flush (the flush's log line).
    road_last_flush: u64,
    /// The transactions of the last debt sweep ([`Self::sweep_road_debt`]),
    /// by sender and nonce: one of them given back is a lane entry below its
    /// sender's road frames again (debt for the next sweep), not a road
    /// frame given back in part, so it does not invalidate the road.
    /// Cleared by a flush.
    road_swept: std::collections::HashSet<(Address, u64)>,
}

/// A shut gate's mark ([`Inner::road_note_stuck`]): since which build the
/// debt has not shrunk and what it was then, and the last build that saw
/// a frame plan take from the index or the lanes.
#[derive(Clone, Copy, Debug)]
struct RoadStuck {
    since: u64,
    owed: u64,
    planned: u64,
    planned_at: u64,
}

/// Road transactions a plan takes at which their taken-list entries are
/// made on the planner's pool ([`Inner::plan_road`]).
const ROAD_PARALLEL_CLONE: usize = 16_384;

/// Builds the road's gate may stay shut with its debt not shrinking before
/// the road is invalidated ([`Inner::road_note_stuck`]).
const ROAD_STUCK_BUILDS: u64 = 8;

/// Builds the debt may stay flat while frame plans keep taking from the
/// index before the road is invalidated anyway: debt no plan can take
/// beside takeable frames of other senders must not shut the road for good.
const ROAD_STUCK_BACKSTOP_BUILDS: u64 = 64;

/// Frames a build takes off the index, about, for a flush's cool-down
/// ([`Inner::road_flush`]): the cool-down is one stuck window plus the
/// builds the flushed frames need.
const ROAD_FLUSH_FRAMES_PER_BUILD: u64 = 400;

/// A whole take handed off to an own block: the build counter of the build
/// that took it, and the block's sealed hash once
/// [`TxQueue::hold_own_block`] names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Handed {
    build: u64,
    block: Option<B256>,
}

/// The next build's frame plan, made right after the plan of the build it
/// follows (`N42_PLAN_AHEAD=1`, `docs/SHARED_EXECUTION_SCOPE.md` 12).
///
/// Made exactly as [`TxQueue::frames_for_build`] makes a plan, on the lanes
/// as they stand once the current build's take has left them: its frames
/// leave the lanes into `taken` (not the current build's taken list), so no
/// other build can take them, and the depth counts them as taken. Used by
/// the next frame build only when nothing that could make it differ from a
/// plan the fresh path could have made on that state has happened since
/// ([`Inner::prepared_verdict`]); otherwise given back, minus what the chain
/// has mined, before that build plans afresh.
struct Prepared<T: PoolTransaction> {
    /// `Inner::builds` when it was made: the build it follows.
    after: u64,
    /// The gas its frames take.
    gas_used: u64,
    /// Whether its last frame was cut to the gas (no top-up may follow a cut
    /// frame: the body would not be a run of frames).
    cut: bool,
    segments: Vec<(FrameTxs<T>, usize)>,
    plan: FramePlan,
    /// The lanes' `Arc`s it took, in plan order.
    taken: Vec<Arc<ValidPoolTransaction<T>>>,
    /// Per sender, the lowest nonce it took: nothing at or below the lane's
    /// mined watermark, and nothing below it in the lane, may exist when it
    /// is used.
    lowest: AddressHashMap<u64>,
    made_at: std::time::Instant,
    /// Its preparation, lock wait included.
    prep_us: u64,
    /// The body the plan-ahead hook makes from it (`N42_PLAN_AHEAD_BODY`),
    /// `None` without a hook.
    body: Option<Arc<Mutex<BodySlot>>>,
    /// The road's epoch when it holds road frames (`N42_FRAME_ROAD=1`), 0
    /// when it holds none, `u64::MAX` when a top-up mixed two epochs.
    road_epoch: u64,
    /// 1 made for the next build, 2 made as the second plan
    /// (`N42_PLAN_AHEAD_DEPTH=2`) and since promoted.
    depth: u8,
}

impl<T: PoolTransaction> Prepared<T> {
    #[cfg(test)]
    fn tx_count_for_test(&self) -> usize {
        self.plan.tx_count()
    }

    /// Whether a build with `gas_limit` would take nothing more after it:
    /// its last frame was cut, or no transaction's gas is left.
    const fn full(&self, gas_limit: u64) -> bool {
        self.cut || gas_limit.saturating_sub(self.gas_used) < MIN_FRAME_TX_GAS
    }
}

/// A frame build's noted takes as its selection left them
/// ([`TxQueue::settle_offlock`]): the build, how many frames, the first and
/// last frame ids.
#[derive(Clone, Copy, Debug)]
struct SettleMark {
    build: u64,
    count: usize,
    first: B256,
    last: B256,
}

/// The first hold of an off-lock preparation (`N42_QUEUE_OFFLOCK`,
/// [`TxQueue::offlock_plan`]): a plan stored there already, or one whose
/// takes are noted and still in the lanes, for [`TxQueue::offlock_commit`].
enum OffPlanned<T: PoolTransaction> {
    Done(bool),
    Planned(OffPlan<T>),
}

/// A plan made under the first hold of an off-lock preparation, its takes
/// not yet out of the lanes, and what its commit checks against.
struct OffPlan<T: PoolTransaction> {
    segments: Vec<(FrameTxs<T>, usize)>,
    plan: FramePlan,
    gas_left: u64,
    gas_limit: u64,
    /// Transactions the plan takes.
    count: usize,
    /// [`Inner::lanes_gen`] and [`Inner::builds`] when it was made.
    lanes_gen: u64,
    after: u64,
    at: std::time::Instant,
    hook: Option<PlanAheadHook<T>>,
}

/// What the builder made of a prepared plan's transactions while the parent
/// executed (`N42_PLAN_AHEAD_BODY=1`, `docs/SHARED_EXECUTION_SCOPE.md` 16.4
/// item 2): opaque to the queue, made by the hook the builder installed
/// ([`TxQueue::set_plan_ahead_hook`]) and handed back with the plan it was
/// made from ([`QueueBest::take_prepared_body`]). It lives in the
/// [`Prepared`] plan, so every discard of the plan drops it too.
pub type PreparedBody = Box<dyn Any + Send + Sync>;

/// The hook that makes a [`PreparedBody`] from a prepared plan's segments
/// (each frame's transactions and how many the plan takes from its start,
/// in plan order), with the plan itself (its frames and hashes, for what
/// the builder can make of the layout ahead). Run on the thread that
/// prepared the plan, after the lanes' lock is released; `None` makes no
/// body.
pub type PlanAheadHook<T> = Arc<dyn Fn(&[(FrameTxs<T>, usize)], &FramePlan) -> Option<PreparedBody> + Send + Sync>;

/// A prepared plan's segments, a copy of the plan (its frames and the
/// frames' shared hash lists, by `Arc`) and its body's slot, for the hook
/// to fill after the lanes' lock is released.
type BodyJob<T> = (Vec<(FrameTxs<T>, usize)>, FramePlan, Arc<Mutex<BodySlot>>);

/// A prepared plan's body, filled by the hook once it ran.
#[derive(Default)]
struct BodySlot {
    body: Option<PreparedBody>,
    /// The hook's own time.
    made_us: u64,
    /// The hook has run (with or without a body).
    done: bool,
    /// When the hook ended.
    done_at: Option<std::time::Instant>,
    /// Attached by a continuous preparation deferring its bodies
    /// (`N42_PLAN_AHEAD_ROAD_RETRY`) right before it runs the hook itself:
    /// a build that takes the plan while the body is being made waits for
    /// it ([`DEFERRED_BODY_WAIT_CAP`]).
    deferred: bool,
}

/// How long a build waits, at most, for a deferred plan-ahead body whose
/// hook is running ([`QueueBest::take_prepared_body_probed`]), whatever
/// `N42_PLAN_BODY_WAIT_US` says. The body is made from the plan the build
/// took, and making its parts inline instead costs the build more (the
/// pull and preparation ~12 ms and, with `N42_PLAN_AHEAD_PARTS=1`, the frame
/// layout and transactions root at the seal ~7 ms) than what is left of a
/// running body (loop351 FUL: p50 0.2 ms past an 8 ms wait, p90 17 ms).
/// Before the hook's lock was released during the hook (166eecf8e) a build
/// start waited for such a body without a bound on that lock.
const DEFERRED_BODY_WAIT_CAP: std::time::Duration = std::time::Duration::from_millis(50);

/// A plan-ahead body a build found not ready ([`PreparedBodyTake::Late`]),
/// kept to see when its hook ended
/// ([`QueueBest::take_prepared_body_probed`]).
pub struct LateBody(Arc<Mutex<BodySlot>>);

impl LateBody {
    /// When the hook ended and its own time (us), `None` while it runs.
    pub fn finished(&self) -> Option<(std::time::Instant, u64)> {
        let slot = self.0.lock();
        slot.done_at.map(|at| (at, slot.made_us))
    }
}

impl std::fmt::Debug for LateBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LateBody").field(&self.finished().map(|(_, made_us)| made_us)).finish()
    }
}

/// What a build found of its plan's prepared body
/// ([`QueueBest::take_prepared_body`]).
pub enum PreparedBodyTake {
    /// The build did not stand on a prepared plan, the plan was topped up,
    /// or no hook was installed.
    None,
    /// The hook had not finished when the build asked: the build makes its
    /// body itself.
    Late,
    /// The body made with the plan, and the hook's time.
    Ready(PreparedBody, u64),
}

impl std::fmt::Debug for PreparedBodyTake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Late => f.write_str("Late"),
            Self::Ready(_, made_us) => f.debug_tuple("Ready").field(made_us).finish(),
        }
    }
}

/// Why a prepared plan was not used ([`FrameSelectTimes::ahead_discard`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AheadDiscard {
    /// Another build began after it was made.
    OtherBuild,
    /// The build it follows was not handed off whole to the block the new
    /// build stands on (refused, abandoned, another block at the height).
    NotOnItsParent,
    /// The previous build's take is still (partly) out: its block did not
    /// carry all of it.
    TakeLeft,
    /// The new build's gas limit is below what the plan takes.
    Gas,
    /// The chain mined a nonce the plan holds (a prune).
    Mined,
    /// A lane holds a nonce below the plan's (a give-back, an untake, a late
    /// arrival filling a hole).
    Below,
    /// A build that does not take frames (`best_for_build`).
    NotFrames,
}

impl AheadDiscard {
    /// The name it is logged under.
    pub const fn name(self) -> &'static str {
        match self {
            Self::OtherBuild => "other_build",
            Self::NotOnItsParent => "not_on_its_parent",
            Self::TakeLeft => "take_left",
            Self::Gas => "gas",
            Self::Mined => "mined",
            Self::Below => "below",
            Self::NotFrames => "not_frames",
        }
    }
}

/// The gas of the cheapest transaction: a prepared plan with less room
/// than this left is full, and no top-up is tried.
const MIN_FRAME_TX_GAS: u64 = 21_000;

/// Prepared plans discarded, by [`AheadDiscard`] reason, since the last
/// [`take_ahead_discards`].
static AHEAD_DISCARDS: [std::sync::atomic::AtomicU64; 7] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

const AHEAD_REASONS: [AheadDiscard; 7] = [
    AheadDiscard::OtherBuild,
    AheadDiscard::NotOnItsParent,
    AheadDiscard::TakeLeft,
    AheadDiscard::Gas,
    AheadDiscard::Mined,
    AheadDiscard::Below,
    AheadDiscard::NotFrames,
];

fn note_ahead_discard(reason: AheadDiscard) {
    if let Some(at) = AHEAD_REASONS.iter().position(|r| *r == reason) {
        AHEAD_DISCARDS[at].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What became of second plans (`N42_PLAN_AHEAD_DEPTH=2`, [`Inner::prepared2`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ahead2Discard {
    /// One was made and stored.
    Made,
    /// The next build used its plan whole and promoted it.
    Promoted,
    /// It went back with the plan it stood on (that plan's discard: its
    /// reason is the build's `ahead_discard`, or a prune, a walk, an
    /// unused plan).
    WithFirst,
    /// The plan it stood on was topped up at the next build's start (a
    /// gas limit above the one it was made for): it went back first.
    FirstToppedUp,
}

impl Ahead2Discard {
    /// The name it is logged under.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Made => "d2_made",
            Self::Promoted => "d2_promoted",
            Self::WithFirst => "d2_with_first",
            Self::FirstToppedUp => "d2_first_topped_up",
        }
    }
}

const AHEAD2_KINDS: [Ahead2Discard; 4] =
    [Ahead2Discard::Made, Ahead2Discard::Promoted, Ahead2Discard::WithFirst, Ahead2Discard::FirstToppedUp];

static AHEAD2_COUNTS: [std::sync::atomic::AtomicU64; 4] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

fn note_ahead2(kind: Ahead2Discard) {
    if let Some(at) = AHEAD2_KINDS.iter().position(|k| *k == kind) {
        AHEAD2_COUNTS[at].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Prepared plans discarded since the last call, by reason (name, count),
/// the zero ones left out, then the second plans' counts
/// (`N42_PLAN_AHEAD_DEPTH=2`, [`Ahead2Discard`]: `d2_*`); the call resets
/// them.
pub fn take_ahead_discards() -> Vec<(&'static str, u64)> {
    let take = |count: &std::sync::atomic::AtomicU64| count.swap(0, std::sync::atomic::Ordering::Relaxed);
    AHEAD_REASONS
        .iter()
        .zip(&AHEAD_DISCARDS)
        .filter_map(|(reason, count)| {
            let n = take(count);
            (n > 0).then_some((reason.name(), n))
        })
        .chain(AHEAD2_KINDS.iter().zip(&AHEAD2_COUNTS).filter_map(|(kind, count)| {
            let n = take(count);
            (n > 0).then_some((kind.name(), n))
        }))
        .collect()
}

/// `N42_PLAN_AHEAD`, read once: a frame build prepares its child's plan
/// right after its own ([`Prepared`]). Off by default.
pub fn plan_ahead() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_PLAN_AHEAD", false))
}

/// `N42_PLAN_AHEAD_WAIT_MS=<ms>`, read once (unset or 0: off). With
/// `N42_PLAN_AHEAD=1`, the next build's plan is prepared continuously from
/// the take of the build it follows until it is full or the next build
/// begins (planned again whenever a frame arrives, a short plan topped up
/// in place, [`TxQueue::prepare_continuously`]), and a frame build that
/// starts while that preparation is in flight and its plan is not yet full
/// waits up to this many milliseconds for it ([`TxQueue::wait_for_plan`]);
/// `docs/SHARED_EXECUTION_SCOPE.md` 16.4.1.
pub fn plan_ahead_wait_ms() -> u64 {
    static MS: OnceLock<u64> = OnceLock::new();
    *MS.get_or_init(|| n42_env::parse("N42_PLAN_AHEAD_WAIT_MS", 0))
}

/// `N42_PLAN_AHEAD_ROAD_RETRY=1`, read once (default off). With
/// `N42_PLAN_AHEAD_WAIT_MS`, the continuous preparation
/// ([`TxQueue::prepare_continuously`]) plans again or tops up when a frame
/// is admitted to the frame road (or handed back to it), not only when one
/// enters the frame index: with `N42_FRAME_ROAD=1` every frame goes to the
/// road, the index stays empty, and a plan short at the take was never
/// filled -- the build waited out the whole wait and topped it up itself,
/// without its body (loop351 FTC/FTD: 1 build in 7, ~70 ms instead of 28).
/// It also defers the plan-ahead body (`N42_PLAN_AHEAD_BODY`) of a short
/// plan until the plan is full (or [`plan_ahead_body_defer_ms`] has passed
/// since the take), so the body is made once, for the plan the build
/// takes, and a stale body a build or a top-up discards is freed off the
/// lanes' lock and off the build's thread.
pub fn plan_ahead_road_retry() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_PLAN_AHEAD_ROAD_RETRY", false))
}

/// `N42_PLAN_AHEAD_BODY_DEFER_MS=<ms>`, read once (default 8): with
/// `N42_PLAN_AHEAD_ROAD_RETRY=1`, how long after the take a short
/// continuously prepared plan waits to fill before its body is made for
/// what it holds (the body a build gets when nothing more arrives).
pub fn plan_ahead_body_defer_ms() -> u64 {
    static MS: OnceLock<u64> = OnceLock::new();
    *MS.get_or_init(|| n42_env::parse("N42_PLAN_AHEAD_BODY_DEFER_MS", 8))
}

/// `N42_PLAN_AHEAD_DEPTH=<1|2>`, read once (default 1, any other value is
/// clamped into 1..=2). With `N42_PLAN_AHEAD=1` and 2, the preparation that
/// follows a frame build's take also makes the plan (and body) of the build
/// after next, once the next build's plan is full: the "second plan"
/// ([`Inner::prepared2`]). It is planned on the lanes as the next build's
/// plan leaves them, so it is the plan the depth-1 path would prepare right
/// after the next build's take, provided that build uses its plan whole
/// (no top-up); the next build's start promotes it to the prepared plan
/// then, and gives it back before anything else otherwise. At its own use
/// it passes the same verdict ([`Inner::prepared_verdict`]) as a depth-1
/// plan. Not made with `N42_QUEUE_PLAN_SNAPSHOT=1`.
pub fn plan_ahead_depth() -> u64 {
    static DEPTH: OnceLock<u64> = OnceLock::new();
    *DEPTH.get_or_init(|| n42_env::parse::<u64>("N42_PLAN_AHEAD_DEPTH", 1).clamp(1, 2))
}

std::thread_local! {
    /// Set while this thread runs a continuous preparation that defers its
    /// plans' bodies ([`TxQueue::prepare_continuously`]): the preparation
    /// paths store their plan without a body, the preparer makes it later.
    static DEFER_BODY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Drops a discarded plan-ahead body on the body-drop thread: a body holds a
/// block's candidates (~200,000 `Arc`s on cold memory) and its envelopes,
/// and freeing it inline cost the thread that discarded it ~10 ms. One
/// long-lived thread (`n42-body-drop`) frees them in arrival order; before,
/// every discarded body spawned a thread of its own. Dropped here when the
/// thread cannot be started.
fn drop_body_off_thread(slot: Option<Arc<Mutex<BodySlot>>>) {
    /// The body-drop thread's inbox (`None`: the thread could not start).
    type Dropper = Option<std::sync::Mutex<std::sync::mpsc::Sender<Arc<Mutex<BodySlot>>>>>;
    static DROPPER: OnceLock<Dropper> = OnceLock::new();
    let Some(slot) = slot else { return };
    let dropper = DROPPER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Arc<Mutex<BodySlot>>>();
        std::thread::Builder::new()
            .name("n42-body-drop".to_owned())
            .spawn(move || {
                while let Ok(slot) = rx.recv() {
                    drop(slot);
                }
            })
            .ok()
            .map(|_| std::sync::Mutex::new(tx))
    });
    let unsent = match dropper {
        Some(tx) => tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).send(slot).err().map(|err| err.0),
        None => Some(slot),
    };
    drop(unsent);
}

/// The continuous preparer's poll ([`TxQueue::prepare_continuously`]):
/// how often it looks for newly indexed frames.
const AHEAD_POLL: std::time::Duration = std::time::Duration::from_millis(1);

/// The longest a continuous preparation runs for one build: a bound for a
/// chain that stopped building, not a tuning knob.
const AHEAD_LOOP_MAX: std::time::Duration = std::time::Duration::from_secs(2);

/// `N42_QUEUE_OFFLOCK`, read once (default off): the queue's heavy steps
/// run off the lanes' lock or in short bounded holds instead of one long
/// one -- the plan-ahead preparation plans under one hold, groups its takes
/// per sender outside it and applies them under a second hold that checks
/// nothing moved the lanes in between ([`Inner::lanes_gen`], retried once, then
/// the one-hold path); the canonical prune splits the lanes, sweeps the
/// frame index and splits the taken list in batches with the lock released
/// between them; the hand-off's `forget_mined_*` compares and partitions
/// the taken list with the lock released. At 45 ms pacing the one-hold
/// steps kept the lock 94% busy and the builder's start waiting behind
/// holds of 50-110 ms (`docs/BREAKTHROUGH_DESIGN.md` 10.99). Results are
/// the one-hold path's. A test sets it per queue ([`TxQueue::with_offlock`]).
fn queue_offlock() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_QUEUE_OFFLOCK", false))
}

/// Senders whose lanes one hold of an off-lock prune splits
/// (`N42_QUEUE_OFFLOCK`).
const OFFLOCK_PRUNE_SENDERS: usize = 256;

/// Senders whose noted runs one hold of an off-lock settle splits out of
/// their lanes (`N42_QUEUE_OFFLOCK`, [`TxQueue::settle_offlock`]): a
/// 200,000-transfer build applied in one hold took 13 ms in the debug
/// bench, the longest hold left on the block path.
const OFFLOCK_SETTLE_SENDERS: usize = 8192;

/// Frames one hold of an off-lock prune's sweep checks against the lanes
/// (`N42_QUEUE_OFFLOCK`): a frame of the flood's shape is ~500 runs, so
/// this is ~16,000 lane look-ups a hold.
const OFFLOCK_SWEEP_FRAMES: usize = 32;

/// Off-lock plan-ahead preparations whose commit found the lanes moved
/// (and retried), and those that then fell back to the one-hold path,
/// since the last [`take_offlock_stats`].
static OFFLOCK_RACED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static OFFLOCK_FALLBACK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `(raced, fell_back)` of the off-lock preparation since the last call,
/// which resets them.
pub fn take_offlock_stats() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (OFFLOCK_RACED.swap(0, Relaxed), OFFLOCK_FALLBACK.swap(0, Relaxed))
}

/// `N42_TX_QUEUE_DRAIN_CHUNK=<n>`, read once: the drainer
/// ([`TxQueue::drain_now`]) holds the lanes' lock for at most `n`
/// transactions at a time. 0 (the default) drains the whole inbox in one
/// hold, as before.
fn drain_chunk() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| n42_env::parse("N42_TX_QUEUE_DRAIN_CHUNK", 0))
}

/// `N42_TX_QUEUE_DRAIN_RUNS=1`, read once: the drainer's chunked and sliced
/// drains ([`TxQueue::drain_now`]) take their batch off the lanes' lock,
/// group it by sender into nonce-ordered runs there ([`group_runs`]), and
/// insert it run by run under the lock ([`Inner::insert_run_slice`]): one
/// lane look-up a run instead of one a transaction
/// (`docs/LANES_LOCK_SPLIT_DESIGN.md` stage 2). Off by default.
fn drain_runs() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let on = n42_env::flag("N42_TX_QUEUE_DRAIN_RUNS", false);
        tracing::info!(target: "n42.tx_queue", drain_runs = on, "N42_TX_QUEUE_DRAIN_RUNS");
        on
    })
}

/// How many consecutive nonces a build takes from one sender before moving
/// to the next: `N42_TX_QUEUE_RUN`, 1 by default (strict rotation).
///
/// A block drawn from a deep queue by strict rotation alternates among
/// every queued sender -- 6,000 of them at the bench tier -- so each
/// transaction touches two cold accounts; a block drawn from a shallow queue
/// alternates among the few dozen senders that have arrived, and the same
/// follower imports it at half the cost per transaction (round gcA1/gcB:
/// 2.1-2.3 us/tx for partial blocks, 4.0 for full ones of any size). Runs
/// keep a sender's account hot across its consecutive transactions.
fn run_length() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::env::var("N42_TX_QUEUE_RUN").ok().and_then(|v| v.parse().ok()).filter(|n: &usize| *n > 0).unwrap_or(1)
    })
}

/// `N42_COMPACT_BODY`, read once: the compact block body assembles a block
/// out of the by-hash index. `N42_BLOCK_BY_DESCRIPTION=1` implies it: that
/// road reads the same index, by reference instead of by copy.
fn compact_body() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_COMPACT_BODY", false) || block_by_description())
}

/// `N42_BLOCK_BY_DESCRIPTION`, read once: a follower checks a compact body
/// against the block's transactions held by reference in this queue, and
/// copies them out for the execution beside the rest of its vote road.
///
/// Read here, as [`senders_from_queue`] is, so the execution layer's road and
/// the index it needs cannot disagree about whether the index is kept.
pub fn block_by_description() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_BLOCK_BY_DESCRIPTION", false))
}

/// `N42_SENDERS_FROM_QUEUE`, read once: a follower takes the senders of a
/// foreign block out of the by-hash index instead of looking each one up in
/// the recovery caches. The whole block arrives as it always did; only the
/// senders come from here.
///
/// Read in this crate because the index it needs is this crate's, and the
/// follower's import asks the same function: one flag, one reading of the
/// environment, no way for the two to disagree about whether the index is
/// being kept.
pub fn senders_from_queue() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("N42_SENDERS_FROM_QUEUE").is_ok_and(|v| v == "1"))
}

/// The by-hash index's bound, when one is kept: `N42_COMPACT_BODY=1`,
/// `N42_BLOCK_BY_DESCRIPTION=1` or `N42_SENDERS_FROM_QUEUE=1` turns it on
/// and `N42_COMPACT_BODY_INDEX` sets the bound. Either reader wants the same index over the same window, so
/// they share the bound as well as the switch.
///
/// The default holds about six full blocks at the bench tier, against a pool
/// the bench sizes at four (loop194 X2): the index must comfortably outlast
/// the deepest the queue runs, because the transactions a block names are
/// the *oldest* the queue holds and an index evicting in arrival order would
/// drop exactly those first. Only the map entries are new memory -- the
/// transactions themselves are the lanes' -- about 56 bytes each.
fn hash_index_capacity() -> Option<usize> {
    static CAP: OnceLock<Option<usize>> = OnceLock::new();
    *CAP.get_or_init(|| {
        if !(compact_body() || senders_from_queue()) {
            return None;
        }
        Some(
            std::env::var("N42_COMPACT_BODY_INDEX")
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|n: &usize| *n > 0)
                .unwrap_or(1_000_000),
        )
    })
}

/// `N42_INGEST_SHORT_ADMIT=1` (off by default, a bench switch): the ingest
/// prepares a frame for the queue on its recovery thread
/// ([`TxQueue::prepare_frame`]), so that the one admitter a connection has,
/// and the road's shard locks, are held for the admission alone.
pub fn short_admit() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_INGEST_SHORT_ADMIT", false))
}

/// A frame made ready for [`TxQueue::push_prepared`] by
/// [`TxQueue::prepare_frame`]. Nothing of it is in the lanes or on the road
/// yet: frames of one sender must be pushed in the order they arrived,
/// whatever order they were prepared in.
pub struct PreparedFrame<T: PoolTransaction> {
    /// The transactions as they were recovered; `None` when `txs` holds them
    /// in that very order.
    staged: Option<Vec<Arc<ValidPoolTransaction<T>>>>,
    /// Their number.
    count: usize,
    frame: Option<NewFrame>,
    txs: Option<FrameTxs<T>>,
    /// What the road's admission needs, when the frame can go on the road.
    ready: Option<ReadyFrame<T>>,
}

/// The road's part of a [`PreparedFrame`].
struct ReadyFrame<T: PoolTransaction> {
    senders: road::SenderRuns,
    queued: road::RoadFrame<T>,
}

impl<T: PoolTransaction> PreparedFrame<T> {
    /// How many transactions it holds.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether it holds none.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether the ingest described it as a whole frame.
    pub const fn is_noted(&self) -> bool {
        self.frame.is_some()
    }

    /// The transactions in the order they were recovered.
    fn into_staged(self) -> Vec<Arc<ValidPoolTransaction<T>>> {
        match (self.staged, self.txs) {
            (Some(staged), _) => staged,
            (None, Some(txs)) => txs.to_vec(),
            (None, None) => Vec::new(),
        }
    }
}

impl<T: PoolTransaction> std::fmt::Debug for PreparedFrame<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedFrame")
            .field("count", &self.count)
            .field("frame", &self.frame.as_ref().map(|frame| frame.id))
            .field("ready", &self.ready.is_some())
            .finish()
    }
}

/// Whether a frame's record describes `txs` exactly: the road plans by the
/// members' nonces and hands out the transactions.
fn record_matches<T: PoolTransaction>(frame: &NewFrame, txs: Option<&FrameTxs<T>>) -> bool {
    !frame.members.is_empty()
        && frame.members.len() == frame.hashes.len()
        && txs.is_some_and(|txs| {
            txs.len() == frame.members.len()
                && txs.iter().zip(&frame.members).all(|(t, (sender, nonce))| t.sender() == *sender && t.nonce() == *nonce)
        })
}

/// Wraps a transaction the way a lane holds it.
///
/// `transaction_id`'s sender part is derived from the address rather than
/// handed out by the lane, because the lane is not known here and nothing in
/// this queue or its builder ever reads it -- reth's `ValidPoolTransaction`
/// requires one, and its pool, which does read it, is not this. Two senders
/// may share it; nothing compares them.
/// Whether the frame index keeps each frame's transactions
/// ([`TxQueue::push_frame`]): `N42_FRAME_ARCS`, on unless `0`.
fn frame_arcs() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_FRAME_ARCS", true))
}

/// `staged` put in the order of `hashes`, the frame's: as it is when the
/// recovery kept the frame's order, matched by hash when it did not.
/// `None` when the two are not the same transactions.
fn frame_txs_in_order<T: PoolTransaction>(
    hashes: &[B256],
    staged: &[Arc<ValidPoolTransaction<T>>],
) -> Option<FrameTxs<T>> {
    if hashes.len() != staged.len() || hashes.is_empty() {
        return None;
    }
    if staged.iter().zip(hashes).all(|(tx, hash)| tx.hash() == hash) {
        return Some(FrameTxs::from(staged));
    }
    let by_hash: alloy_primitives::map::B256HashMap<&Arc<ValidPoolTransaction<T>>> =
        staged.iter().map(|tx| (*tx.hash(), tx)).collect();
    let ordered: Option<Vec<_>> = hashes.iter().map(|hash| by_hash.get(hash).map(|tx| Arc::clone(tx))).collect();
    ordered.map(FrameTxs::from)
}

fn valid_for<T: PoolTransaction>(
    transaction: T,
    now: std::time::Instant,
    origin: TransactionOrigin,
) -> Arc<ValidPoolTransaction<T>> {
    let sender = transaction.sender();
    let nonce = transaction.nonce();
    let id = SenderId::from(u64::from_be_bytes(
        sender.as_slice()[12..20].try_into().unwrap_or([0u8; 8]),
    ));
    Arc::new(ValidPoolTransaction {
        transaction,
        transaction_id: TransactionId::new(id, nonce),
        propagate: false,
        timestamp: now,
        origin,
        authority_ids: None,
    })
}

/// How many shards the by-hash index is split into. A block's assembly looks
/// up 163,000 hashes at once on the worker pool while the drain is inserting
/// the next block's worth, and the hashes spread evenly over the shards by
/// their first byte. One lock for the whole index serialises the two.
const HASH_INDEX_SHARDS: usize = 64;

/// One shard of the by-hash index: the transactions under their hashes, and
/// the order they were indexed in, so the oldest are evicted first.
struct HashShard<T: PoolTransaction> {
    by_hash: alloy_primitives::map::B256HashMap<Arc<ValidPoolTransaction<T>>>,
    order: VecDeque<B256>,
    /// Hashes dropped by [`TxQueue::forget_hashes`] whose place in `order`
    /// is still there; the bound skips them.
    removed: usize,
}

/// A by-hash view of the transactions that have passed through this queue.
///
/// Only ever a cache: a miss costs the caller a fallback, never correctness,
/// which is why eviction is a plain bound rather than a removal wired into
/// every path that takes a transaction out of the lanes. What it is for is
/// the compact block body (`N42_COMPACT_BODY`): a follower that has already
/// ingested, verified and queued every transaction of the block a leader is
/// proposing assembles that block from here, by the hashes the proposal
/// names, instead of receiving and decoding 26 MB of transactions it holds.
///
/// It deliberately keeps what a *build* took and what an own block holds:
/// those leave the lanes (`best_for_build`, `remove_mined_batch_collecting`)
/// but are exactly the transactions the next block names, and a follower
/// that was leader a moment ago must be able to assemble its successor's
/// block. Only the bound drops them.
struct HashIndex<T: PoolTransaction> {
    shards: Vec<parking_lot::RwLock<HashShard<T>>>,
    /// The bound per shard: the whole index holds `HASH_INDEX_SHARDS` times
    /// this many.
    per_shard: usize,
}

impl<T: PoolTransaction> HashIndex<T> {
    fn new(cap: usize) -> Self {
        let per_shard = cap.div_ceil(HASH_INDEX_SHARDS).max(1);
        Self {
            shards: (0..HASH_INDEX_SHARDS)
                .map(|_| {
                    parking_lot::RwLock::new(HashShard {
                        by_hash: Default::default(),
                        order: VecDeque::new(),
                        removed: 0,
                    })
                })
                .collect(),
            per_shard,
        }
    }

    fn shard_of(&self, hash: &B256) -> &parking_lot::RwLock<HashShard<T>> {
        // A transaction hash is a keccak output, so any byte of it spreads
        // evenly; the first is as good as any.
        &self.shards[usize::from(hash.0[0]) % HASH_INDEX_SHARDS]
    }

    fn insert(&self, transaction: &Arc<ValidPoolTransaction<T>>) {
        let hash = *transaction.hash();
        let mut shard = self.shard_of(&hash).write();
        if shard.by_hash.insert(hash, Arc::clone(transaction)).is_none() {
            shard.order.push_back(hash);
            // The bound counts what is *held*, so the places a canonical
            // prune has already emptied are stepped over rather than
            // counted.
            while shard.order.len().saturating_sub(shard.removed) > self.per_shard {
                let Some(oldest) = shard.order.pop_front() else { break };
                if shard.by_hash.remove(&oldest).is_none() {
                    shard.removed = shard.removed.saturating_sub(1);
                }
            }
        }
    }

    /// [`Self::insert`] for a whole frame: one hold of each shard the frame
    /// has hashes in, instead of one a transaction. What a shard holds
    /// afterwards, and in which order, is what single inserts leave.
    // Measured only, so far: no caller outside the tests.
    #[cfg(test)]
    fn insert_all(&self, transactions: &[Arc<ValidPoolTransaction<T>>]) {
        // Which shard each transaction goes to, sorted by counting, so a
        // shard's keep their order.
        let mut ends = [0usize; HASH_INDEX_SHARDS];
        let shard_at = |valid: &Arc<ValidPoolTransaction<T>>| usize::from(valid.hash().0[0]) % HASH_INDEX_SHARDS;
        for valid in transactions {
            ends[shard_at(valid)] += 1;
        }
        let mut sum = 0;
        for end in &mut ends {
            sum += std::mem::replace(end, sum);
        }
        let mut sorted: Vec<Option<(B256, Arc<ValidPoolTransaction<T>>)>> = Vec::new();
        sorted.resize_with(transactions.len(), || None);
        for valid in transactions {
            let place = &mut ends[shard_at(valid)];
            sorted[*place] = Some((*valid.hash(), Arc::clone(valid)));
            *place += 1;
        }
        // Freed with no shard locked.
        let mut freed = Vec::new();
        let mut from = 0;
        for (shard, end) in self.shards.iter().zip(ends) {
            if from == end {
                continue;
            }
            let mut shard = shard.write();
            for (hash, valid) in sorted[from..end].iter_mut().filter_map(Option::take) {
                if let Some(known) = shard.by_hash.insert(hash, valid) {
                    freed.push(known);
                    continue;
                }
                shard.order.push_back(hash);
                while shard.order.len().saturating_sub(shard.removed) > self.per_shard {
                    let Some(oldest) = shard.order.pop_front() else { break };
                    match shard.by_hash.remove(&oldest) {
                        Some(evicted) => freed.push(evicted),
                        None => shard.removed = shard.removed.saturating_sub(1),
                    }
                }
            }
            from = end;
        }
        drop(freed);
    }

    /// Removes every one of `hashes` the index holds and hands their `Arc`s
    /// back, to be freed by the caller with no shard locked.
    ///
    /// Grouped by shard first, then one write lock a shard -- not one a
    /// hash, 200,000 lock takes a block -- with the shards visited on the
    /// queue's small pool when the batch is large. Removing a hash the
    /// index does not hold is a no-op. The order list is walked only when
    /// the bound bites, and a hash no longer in the map is skipped there,
    /// so a removal costs one map operation rather than a scan.
    fn remove_all(&self, hashes: &[B256]) -> Vec<Arc<ValidPoolTransaction<T>>> {
        /// Below this a batch is removed in place, hash by hash.
        const BY_SHARD_FROM: usize = 1_024;
        if hashes.len() < BY_SHARD_FROM {
            let mut out = Vec::with_capacity(hashes.len());
            for hash in hashes {
                let mut shard = self.shard_of(hash).write();
                if let Some(held) = shard.by_hash.remove(hash) {
                    shard.removed = shard.removed.saturating_add(1);
                    out.push(held);
                }
            }
            return out;
        }
        let mut buckets: Vec<Vec<B256>> =
            (0..HASH_INDEX_SHARDS).map(|_| Vec::with_capacity(hashes.len() / HASH_INDEX_SHARDS + 16)).collect();
        for hash in hashes {
            buckets[usize::from(hash.0[0]) % HASH_INDEX_SHARDS].push(*hash);
        }
        let one_shard = |(at, bucket): (usize, &Vec<B256>)| {
            let mut out = Vec::with_capacity(bucket.len());
            if bucket.is_empty() {
                return out;
            }
            let mut shard = self.shards[at].write();
            for hash in bucket {
                if let Some(held) = shard.by_hash.remove(hash) {
                    out.push(held);
                }
            }
            shard.removed = shard.removed.saturating_add(out.len());
            out
        };
        let parts: Vec<Vec<Arc<ValidPoolTransaction<T>>>> = match forget_pool() {
            Some(pool) => {
                use rayon::prelude::*;
                pool.install(|| buckets.par_iter().enumerate().map(one_shard).collect())
            }
            None => buckets.iter().enumerate().map(one_shard).collect(),
        };
        let mut out = Vec::with_capacity(parts.iter().map(Vec::len).sum());
        for part in parts {
            out.extend(part);
        }
        out
    }

    fn get(&self, hash: &B256) -> Option<Arc<ValidPoolTransaction<T>>> {
        // A read lock, so the worker pool's 163,000 look-ups do not
        // serialise against each other while the drain writes the next
        // block's worth into another shard: 41-47 ns each at the bench tier
        // (`bench_hash_index`).
        self.shard_of(hash).read().by_hash.get(hash).cloned()
    }

    /// The sender alone, copied out under the read lock.
    ///
    /// Deliberately not `get(..).map(..)`: that clones the `Arc` -- a write
    /// to a refcount 163,000 times, on a line sixteen workers share with
    /// the ingest -- to read twenty bytes and drop it again. Here nothing
    /// leaves the index but the address.
    fn sender_of(&self, hash: &B256) -> Option<Address> {
        self.shard_of(hash).read().by_hash.get(hash).map(|held| held.transaction.sender())
    }

    fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.read().by_hash.len()).sum()
    }
}

/// The queue. Cheap to clone; every clone is the same queue.
///
/// Pushes go to an inbox under their own lock, held for a `Vec` push; the
/// lanes' lock is taken only by the builder, the pruner and the feed's
/// drain. Sixty-four ingest connections pushing straight into the lanes
/// while a build took the lock 163,000 times and a prune held it for tens
/// of milliseconds put every node's runtime threads into a spin (round
/// prof3: 72% of a follower's samples on one kernel address).
pub struct TxQueue<T: PoolTransaction> {
    inner: Arc<Mutex<Inner<T>>>,
    inbox: Arc<Mutex<Vec<Keyed<T>>>>,
    staged: Arc<std::sync::atomic::AtomicUsize>,
    /// The by-hash index, when this queue keeps one. `None` is the default
    /// and costs the drain nothing at all -- not a lock, not a hash.
    by_hash: Option<Arc<HashIndex<T>>>,
    /// Frames noted since the last drain, under their own lock for the same
    /// reason as `inbox`: the ingest notes one per frame, thousands a
    /// second, and must not wait on the lanes.
    frame_inbox: FrameInbox<T>,
    frames_staged: Arc<std::sync::atomic::AtomicUsize>,
    /// `Inner::pruned_through`, readable without the lanes' lock: a build
    /// reads it right after its selection, while the selection's takes may
    /// still be leaving the lanes ([`Inner::settle`]).
    pruned_mirror: Arc<std::sync::atomic::AtomicU64>,
    /// The lanes' `len` and `parked_len` as of the last release of their
    /// lock ([`pack_depth`]), and raised by a drain before it subtracts what
    /// it takes from `staged`: what [`Self::gate_len`] reads instead of
    /// taking the lock.
    depth: Arc<std::sync::atomic::AtomicU64>,
    /// A chunked drain's batch between the inbox and `Inner::pending_drain`
    /// (taken out of `staged`, not yet under the lanes' lock): counted by
    /// [`Self::gate_len`], so the batch is never in none of the readings.
    in_hand: Arc<std::sync::atomic::AtomicUsize>,
    /// Frames a chunked drain took off `frame_inbox` (out of
    /// `frames_staged`) and has not yet handed to `Inner::pending_frames`:
    /// while the drainer waits for the lanes' lock they are in neither, and
    /// [`Self::frames_arriving`] must still see them
    /// (`docs/LANE_WALK_COLLAPSE.md` 2).
    frames_in_hand: Arc<std::sync::atomic::AtomicUsize>,
    /// `N42_TX_QUEUE_DRAIN_CHUNK` unless a test said otherwise.
    drain_chunk: Arc<std::sync::atomic::AtomicUsize>,
    /// `N42_TX_QUEUE_DRAIN_RUNS` unless a test said otherwise ([`drain_runs`]).
    drain_runs: Arc<std::sync::atomic::AtomicBool>,
    /// Held by a grouped drain ([`TxQueue::drain_grouped`]) from before it
    /// takes the inbox until the hold that puts its batch in the remainder:
    /// while it is held no other drain takes the inbox or the frame inbox,
    /// so nothing pushed after the grouped batch reaches the lanes before
    /// it, and no frame whose transactions are in the batch is indexed
    /// before they are. Others only ever try it, under the lanes' lock.
    drain_gate: Arc<Mutex<()>>,
    /// The builder's plan-ahead hook ([`Self::set_plan_ahead_hook`]).
    ahead_hook: Arc<Mutex<Option<PlanAheadHook<T>>>>,
    /// `N42_QUEUE_OFFLOCK` unless a test said otherwise ([`queue_offlock`]).
    offlock: Arc<std::sync::atomic::AtomicBool>,
    /// `N42_QUEUE_PLAN_SNAPSHOT` unless a test said otherwise
    /// ([`snapshot::queue_plan_snapshot`]).
    plan_snapshot: Arc<std::sync::atomic::AtomicBool>,
    /// The dedicated drainer's state and wake-up ([`TxQueue::run_drainer`]).
    drainer: Arc<DrainerSignal>,
    /// The continuous plan-ahead preparation's state and its waiters
    /// (`N42_PLAN_AHEAD_WAIT_MS`, [`AheadWait`]).
    ahead_wait: Arc<AheadWait>,
    /// The frame road (`N42_FRAME_ROAD`, [`road`]).
    road: Arc<road::Road<T>>,
}

/// `N42_PLAN_AHEAD_WAIT_MS`: the wait (0 = off; the environment's unless a
/// test said otherwise), how many continuous preparations are running, and
/// the condition a build start waits on, raised whenever one stores or
/// tops up a plan or ends.
#[derive(Debug, Default)]
struct AheadWait {
    wait_ms: std::sync::atomic::AtomicU64,
    /// `N42_PLAN_AHEAD_ROAD_RETRY` ([`plan_ahead_road_retry`]).
    road_retry: std::sync::atomic::AtomicBool,
    /// `N42_PLAN_AHEAD_BODY_DEFER_MS` ([`plan_ahead_body_defer_ms`]).
    body_defer_ms: std::sync::atomic::AtomicU64,
    /// `N42_PLAN_AHEAD_DEPTH` ([`plan_ahead_depth`]).
    depth: std::sync::atomic::AtomicU64,
    inflight: std::sync::atomic::AtomicUsize,
    lock: Mutex<()>,
    cv: parking_lot::Condvar,
}

impl AheadWait {
    fn notify(&self) {
        let _held = self.lock.lock();
        self.cv.notify_all();
    }
}

/// The dedicated drainer's state ([`TxQueue::run_drainer`]): whether one
/// runs (then the block path's holds drain only a bounded slice of the
/// inbox, [`TxQueue::drain_inbox_block`]), and the flag and condition it
/// sleeps on between ticks, raised by a push that takes the inbox past
/// [`DRAINER_WAKE`].
#[derive(Debug, Default)]
struct DrainerSignal {
    running: std::sync::atomic::AtomicBool,
    woken: Mutex<bool>,
    wake: parking_lot::Condvar,
}

/// The last walk of the lanes [`TxQueue::usable`] made: at which
/// [`Inner::lanes_gen`], what it counted, and `len` and `parked_len` then.
#[derive(Debug, Clone, Copy)]
struct UsableWalk {
    lanes_gen: u64,
    usable: usize,
    len: usize,
    parked_len: usize,
}

/// Transactions one hold on the block path moves from the inbox into the
/// lanes when a dedicated drainer runs (`N42_QUEUE_OFFLOCK`,
/// [`TxQueue::drain_inbox_block`]). At ~80 ns an insert in release this is
/// ~0.2 ms; loop351 X8 measured whole-inbox drains of 23,000 transactions
/// mean and 28.5 ms at worst inside the plan's, the snapshot's and
/// `usable()`'s holds.
const BLOCK_DRAIN_SLICE: usize = 2048;

/// Transactions the dedicated drainer moves per hold, the lock released
/// (and the thread yielding) between holds, when `N42_TX_QUEUE_DRAIN_CHUNK`
/// does not say otherwise.
const DRAINER_SLICE: usize = 8192;

/// Inbox depth at which a push wakes the dedicated drainer before its tick.
const DRAINER_WAKE: usize = 8192;

/// Holds one call of the dedicated drainer makes at most, so a flood it
/// cannot outrun still returns to its tick (and to the gate's readings)
/// rather than looping in one call for ever.
/// The default of [`own_hold_blocks`].
pub const OWN_HOLD_BLOCKS: usize = 16;

/// `N42_OWN_HOLD_BLOCKS`, read once: how many own blocks
/// [`TxQueue::hold_own_block`] keeps until the chain settles their heights
/// (default [`OWN_HOLD_BLOCKS`], valid `4..=1024`).
///
/// A block is settled by the canonical pruner, so the bound has to cover
/// the blocks in flight (the vote window, `N42_FAR_AHEAD_BLOCKS` + 3) plus
/// however far the pruner runs behind the chain. Past it the oldest held
/// block is evicted: harmless when that block was committed (its
/// transactions are mined), a hole in every lane it took from when
/// another block was committed at its height.
pub fn own_hold_blocks() -> usize {
    static BOUND: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BOUND.get_or_init(|| own_hold_blocks_from(std::env::var("N42_OWN_HOLD_BLOCKS").ok().as_deref()))
}

/// Parses an `N42_OWN_HOLD_BLOCKS` value; anything outside `4..=1024` is
/// refused loudly and the default kept.
pub fn own_hold_blocks_from(value: Option<&str>) -> usize {
    let Some(text) = value else { return OWN_HOLD_BLOCKS };
    match text.trim().parse::<usize>() {
        Ok(n) if (4..=1024).contains(&n) => n,
        _ => {
            tracing::warn!(target: "n42.tx_queue", value = text, default = OWN_HOLD_BLOCKS, "invalid N42_OWN_HOLD_BLOCKS (want 4..=1024)");
            OWN_HOLD_BLOCKS
        }
    }
}

const DRAINER_MAX_HOLDS: usize = 256;

/// Frames noted since the last drain, each with its transactions when the
/// ingest handed them over ([`TxQueue::push_frame`]).
type FrameInbox<T> = Arc<Mutex<Vec<(NewFrame, Option<FrameTxs<T>>)>>>;

impl<T: PoolTransaction> Clone for TxQueue<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            inbox: Arc::clone(&self.inbox),
            staged: Arc::clone(&self.staged),
            by_hash: self.by_hash.clone(),
            frame_inbox: Arc::clone(&self.frame_inbox),
            pruned_mirror: Arc::clone(&self.pruned_mirror),
            frames_staged: Arc::clone(&self.frames_staged),
            depth: Arc::clone(&self.depth),
            in_hand: Arc::clone(&self.in_hand),
            frames_in_hand: Arc::clone(&self.frames_in_hand),
            drain_chunk: Arc::clone(&self.drain_chunk),
            drain_runs: Arc::clone(&self.drain_runs),
            drain_gate: Arc::clone(&self.drain_gate),
            ahead_hook: Arc::clone(&self.ahead_hook),
            offlock: Arc::clone(&self.offlock),
            plan_snapshot: Arc::clone(&self.plan_snapshot),
            drainer: Arc::clone(&self.drainer),
            ahead_wait: Arc::clone(&self.ahead_wait),
            road: Arc::clone(&self.road),
        }
    }
}

impl<T: PoolTransaction> std::fmt::Debug for TxQueue<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxQueue").field("len", &self.len()).finish()
    }
}

impl<T: PoolTransaction> Default for TxQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: PoolTransaction> TxQueue<T> {
    /// An empty queue, taking runs of `N42_TX_QUEUE_RUN` per sender, with
    /// the by-hash index iff `N42_COMPACT_BODY=1` asked for one.
    pub fn new() -> Self {
        let queue = Self::with_run_length(run_length());
        // The process's queue: its road's counters go on the ingest's line.
        if queue.road.mode() != RoadMode::Off {
            road::register(&queue.road.counters);
        }
        match hash_index_capacity() {
            Some(cap) => queue.with_hash_index(cap),
            None => queue,
        }
    }

    /// The same queue keeping a by-hash index of up to `cap` transactions.
    /// What a test uses to choose the path without the process environment
    /// deciding for it.
    #[must_use]
    pub fn with_hash_index(mut self, cap: usize) -> Self {
        self.by_hash = Some(Arc::new(HashIndex::new(cap)));
        self
    }

    /// The same queue parking at most `lanes` lanes behind a hole; 0 is no
    /// parking, which is the default ([`park_lane_cap`]). What a test uses
    /// to choose the path without the process environment deciding for it.
    #[must_use]
    pub fn with_park_lanes(self, lanes: usize) -> Self {
        self.lock_inner().park_lanes = lanes;
        self
    }

    /// Whether this queue keeps a by-hash index.
    pub const fn has_hash_index(&self) -> bool {
        self.by_hash.is_some()
    }

    /// How many transactions the by-hash index holds; 0 without one.
    pub fn hash_index_len(&self) -> usize {
        self.by_hash.as_ref().map_or(0, |index| index.len())
    }

    /// The transactions for `hashes`, in the same order, `None` where the
    /// index does not hold one -- the transaction never reached this node,
    /// is still in the inbox, or has been evicted. Nothing is removed: the
    /// canonical prune is what takes a block's transactions out, as it
    /// always was.
    ///
    /// Looked up on the worker pool: 163,000 of them sequentially is 10-16
    /// ms of a vote road whose whole budget is ~140.
    pub fn get_by_hashes(&self, hashes: &[B256]) -> Vec<Option<Arc<ValidPoolTransaction<T>>>>
    where
        T: Send + Sync,
    {
        let Some(index) = self.by_hash.as_ref() else {
            return vec![None; hashes.len()];
        };
        use rayon::prelude::*;
        hashes.par_iter().map(|hash| index.get(hash)).collect()
    }

    /// [`Self::get_by_hashes`] for one hash, on the caller's thread: what a
    /// caller that walks a block in chunks on the worker pool uses, so the
    /// look-up and whatever it does with the transaction happen on the same
    /// worker while the transaction is in its cache.
    pub fn get_by_hash(&self, hash: &B256) -> Option<Arc<ValidPoolTransaction<T>>> {
        self.by_hash.as_ref().and_then(|index| index.get(hash))
    }

    /// The sender this node recorded for `hash` when the transaction came
    /// in, or `None` where the index does not hold it -- no index kept, the
    /// transaction never reached this node, it is still in the inbox, or it
    /// has been evicted.
    ///
    /// The sender is this node's own recovery from the signature (the
    /// ingest's, the pool's, or a reverted block's), never a peer's word for
    /// it: nothing puts a transaction in this queue without having recovered
    /// its sender first. Copies nothing but the address.
    pub fn sender_of(&self, hash: &B256) -> Option<Address> {
        self.by_hash.as_ref().and_then(|index| index.sender_of(hash))
    }

    /// [`Self::get_by_hashes`], handing back what a block's assembly
    /// actually wants -- the transaction and the sender this node recorded
    /// for it -- rather than the queue's `Arc`.
    ///
    /// One pass, not two. Taking the `Arc`s first and copying out of them
    /// afterwards touches each of 163,000 transactions twice, and the second
    /// touch is a serial walk over objects a dozen ingest threads allocated
    /// at arbitrary times: on the fleet that pass was most of a 112-116 ms
    /// assembly (loop196) against 22 ms on an idle box, where the same
    /// objects are contiguous and warm. Here the copy happens on the worker
    /// that did the look-up, while the transaction is in its cache.
    pub fn recovered_by_hashes(
        &self,
        hashes: &[B256],
    ) -> Vec<Option<(T::Consensus, Address)>>
    where
        T: Send + Sync,
        T::Consensus: Send,
    {
        let Some(index) = self.by_hash.as_ref() else {
            return (0..hashes.len()).map(|_| None).collect();
        };
        use rayon::prelude::*;
        hashes
            .par_iter()
            .map(|hash| index.get(hash).map(|held| held.transaction.clone_into_consensus().into_parts()))
            .collect()
    }

    /// An empty queue taking `run` consecutive nonces per sender per turn.
    pub fn with_run_length(run: usize) -> Self {
        // The plan snapshot plans from its own copy of the lanes and never
        // takes from the road: with it on, the road only counts.
        let road_mode = match road::road_mode_env() {
            RoadMode::On if snapshot::queue_plan_snapshot() => RoadMode::Count,
            mode => mode,
        };
        let road = Arc::new(road::Road::new(road_mode));
        Self {
            inner: Arc::new(Mutex::new(Inner {
                lanes: AddressHashMap::default(),
                arrivals: VecDeque::new(),
                len: 0,
                last_build: None,
                pending: Vec::new(),
                settling: Vec::new(),
                gaps: Vec::new(),
                refusals: Default::default(),
                max_len: env_bound("N42_TX_QUEUE_MAX", QUEUE_MAX),
                lane_max: env_bound("N42_TX_QUEUE_LANE_MAX", LANE_MAX),
                held: VecDeque::new(),
                parked_order: VecDeque::new(),
                parked_len: 0,
                drops: DropReport::default(),
                park_capped: 0,
                park_lanes: park_lane_cap(),
                pruned_through: 0,
                current: None,
                run: run.max(1),
                builds: 0,
                frames: frames::FrameIndex::default(),
                pending_drain: VecDeque::new(),
                pending_segs: VecDeque::new(),
                pending_frames: VecDeque::new(),
                pending_in: 0,
                pending_out: 0,
                usable_cache: None,
                prepared: None,
                prepared2: None,
                second_tried: u64::MAX,
                handed: None,
                lanes_gen: 0,
                pruning: None,
                swept_reported: 0,
                road: Arc::clone(&road),
                road_epoch: if road_mode == RoadMode::On { road.epoch() } else { 0 },
                road_debt: AddressHashSet::default(),
                road_planned: 0,
                road_unaccounted: 0,
                road_stuck: None,
                frames_planned: 0,
                road_stuck_armed: 0,
                road_last_flush: 0,
                road_swept: std::collections::HashSet::new(),
            })),
            inbox: Arc::new(Mutex::new(Vec::new())),
            staged: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            by_hash: None,
            frame_inbox: Arc::new(Mutex::new(Vec::new())),
            frames_staged: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            pruned_mirror: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            depth: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            in_hand: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            frames_in_hand: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            drain_chunk: Arc::new(std::sync::atomic::AtomicUsize::new(drain_chunk())),
            drain_runs: Arc::new(std::sync::atomic::AtomicBool::new(drain_runs())),
            drain_gate: Arc::new(Mutex::new(())),
            ahead_hook: Arc::new(Mutex::new(None)),
            offlock: Arc::new(std::sync::atomic::AtomicBool::new(queue_offlock())),
            plan_snapshot: Arc::new(std::sync::atomic::AtomicBool::new(snapshot::queue_plan_snapshot())),
            drainer: Arc::new(DrainerSignal::default()),
            ahead_wait: Arc::new(AheadWait {
                wait_ms: std::sync::atomic::AtomicU64::new(plan_ahead_wait_ms()),
                road_retry: std::sync::atomic::AtomicBool::new(plan_ahead_road_retry()),
                body_defer_ms: std::sync::atomic::AtomicU64::new(plan_ahead_body_defer_ms()),
                depth: std::sync::atomic::AtomicU64::new(plan_ahead_depth()),
                ..AheadWait::default()
            }),
            road,
        }
    }

    /// The same queue with `N42_FRAME_ROAD` set to `mode` whatever the
    /// environment says. What a test uses to choose the path.
    #[must_use]
    pub fn with_frame_road(self, mode: RoadMode) -> Self {
        self.road.set_mode(mode);
        {
            let mut inner = self.lock_inner_quiet();
            inner.road_epoch = if mode == RoadMode::On { self.road.epoch() } else { 0 };
        }
        self
    }

    /// The road's counters: running totals since the queue was made, and
    /// its gauges ([`RoadStats`]).
    pub fn road_stats(&self) -> RoadStats {
        self.road.counters.read()
    }

    /// The same queue with `N42_PLAN_AHEAD_WAIT_MS` set to `ms` whatever the
    /// environment says (0 = off). What a test uses to choose the path.
    #[must_use]
    pub fn with_plan_ahead_wait(self, ms: u64) -> Self {
        self.ahead_wait.wait_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
        self
    }

    /// The same queue with `N42_FRAME_SWEEP_AT_TAKE` set to `on` whatever
    /// the environment says. What a test uses to choose the path.
    #[must_use]
    pub fn with_frame_sweep_at_take(self, on: bool) -> Self {
        self.lock_inner_quiet().frames.sweep_at_take = on;
        self
    }

    fn plan_wait_ms(&self) -> u64 {
        self.ahead_wait.wait_ms.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The same queue with `N42_PLAN_AHEAD_ROAD_RETRY` set to `on` and
    /// `N42_PLAN_AHEAD_BODY_DEFER_MS` to `defer_ms`, whatever the
    /// environment says. What a test uses to choose the path.
    #[must_use]
    pub fn with_plan_ahead_road_retry(self, on: bool, defer_ms: u64) -> Self {
        self.ahead_wait.road_retry.store(on, std::sync::atomic::Ordering::Relaxed);
        self.ahead_wait.body_defer_ms.store(defer_ms, std::sync::atomic::Ordering::Relaxed);
        self
    }

    fn plan_road_retry(&self) -> bool {
        self.ahead_wait.road_retry.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The same queue with `N42_PLAN_AHEAD_DEPTH` set to `depth` (clamped
    /// into 1..=2) whatever the environment says. What a test uses to
    /// choose the path.
    #[must_use]
    pub fn with_plan_ahead_depth(self, depth: u64) -> Self {
        self.ahead_wait.depth.store(depth.clamp(1, 2), std::sync::atomic::Ordering::Relaxed);
        self
    }

    /// Whether a second plan is made (`N42_PLAN_AHEAD_DEPTH=2`, never with
    /// the snapshot planner).
    fn plan_depth_two(&self) -> bool {
        self.ahead_wait.depth.load(std::sync::atomic::Ordering::Relaxed) >= 2 && !self.plan_snapshot_on()
    }

    /// Frames that reached the road's FIFO since the queue was made: admitted
    /// or handed back. What the continuous preparation retries on
    /// (`N42_PLAN_AHEAD_ROAD_RETRY`).
    fn road_arrivals(&self) -> u64 {
        use std::sync::atomic::Ordering;
        let counters = &self.road.counters;
        counters.frames.load(Ordering::Acquire).wrapping_add(counters.handed_back.load(Ordering::Acquire))
    }

    /// The plan-ahead hook for a preparation on this thread: none while a
    /// continuous preparation defers its plans' bodies ([`DEFER_BODY`]).
    fn prep_hook(&self) -> Option<PlanAheadHook<T>> {
        if DEFER_BODY.with(std::cell::Cell::get) {
            return None;
        }
        self.ahead_hook.lock().clone()
    }

    /// The same queue draining at most `chunk` transactions per hold of the
    /// lanes' lock in [`Self::drain_now`]; 0 is one hold. What a test uses to
    /// choose the path without the process environment deciding for it.
    #[must_use]
    pub fn with_drain_chunk(self, chunk: usize) -> Self {
        self.drain_chunk.store(chunk, std::sync::atomic::Ordering::Relaxed);
        self
    }

    /// The queue's bound and each lane's on arrivals, whatever the
    /// environment says (`N42_TX_QUEUE_MAX`, `N42_TX_QUEUE_LANE_MAX`).
    #[must_use]
    pub fn with_bounds(self, total: usize, lane: usize) -> Self {
        {
            let mut inner = self.inner.lock();
            inner.max_len = total;
            inner.lane_max = lane;
        }
        self
    }

    /// `N42_TX_QUEUE_DRAIN_RUNS` for this queue, whatever the environment says.
    pub fn with_drain_runs(self, on: bool) -> Self {
        self.drain_runs.store(on, std::sync::atomic::Ordering::Relaxed);
        self
    }

    fn drain_runs_on(&self) -> bool {
        self.drain_runs.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The lanes' lock, with a frame build's noted takes applied first
    /// ([`Inner::settle`]): every lock of the queue goes through here, so
    /// no caller ever sees the lanes before them.
    ///
    /// Timed ([`TimedInner`]): a hold or a wait of a second or more is said
    /// once, naming the caller, so a multi-second stall of everything that
    /// touches the queue (loop320 FAS, loop322 CTRL: the new leader's queue
    /// prune 5 s, the own block's hand-off and every finish behind it) names
    /// its holder.
    #[track_caller]
    fn lock_inner(&self) -> TimedInner<'_, T> {
        let mut inner = self.lock_inner_quiet();
        inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
        inner
    }

    /// [`Self::lock_inner`] without raising [`Inner::lanes_gen`]: for the holds
    /// that only drain the inbox, or read, or touch nothing of the lanes
    /// (the drainer, the hand-off's whole take, the own-block hold, the
    /// depth readings), so an off-lock preparation is not refused for them.
    /// A hold that takes, removes, re-inserts or parks lane entries raises
    /// it itself. Measured by the lock sampler like any other hold.
    #[track_caller]
    fn lock_inner_quiet(&self) -> TimedInner<'_, T> {
        let caller = std::panic::Location::caller();
        let asked = std::time::Instant::now();
        let mut inner = self.inner.lock();
        let at = std::time::Instant::now();
        inner.settle();
        TimedInner { guard: inner, at, waited: at.saturating_duration_since(asked), caller, mirror: &self.depth }
    }

    /// The lanes' lock for the drainer: with `N42_QUEUE_OFFLOCK`, without
    /// applying a frame build's noted takes first, so the drainer never
    /// pays for a selection's settle and [`Self::settle_offlock`] can apply
    /// them in its own short hold. Arrivals do not need them applied: an
    /// arrival at a noted (sender, nonce) is a duplicate either way, one
    /// below is inserted below, and `len` already left them out. Without
    /// the switch this is [`Self::lock_inner_quiet`].
    #[track_caller]
    fn lock_inner_unsettled(&self) -> TimedInner<'_, T> {
        if !self.offlock() {
            return self.lock_inner_quiet();
        }
        let caller = std::panic::Location::caller();
        let asked = std::time::Instant::now();
        let inner = self.inner.lock();
        let at = std::time::Instant::now();
        TimedInner { guard: inner, at, waited: at.saturating_duration_since(asked), caller, mirror: &self.depth }
    }

    /// Whether this queue runs its heavy steps off the lanes' lock
    /// ([`queue_offlock`]).
    fn offlock(&self) -> bool {
        self.offlock.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The same queue with `N42_QUEUE_OFFLOCK` set to `on` whatever the
    /// environment says. What a test uses to choose the path.
    #[must_use]
    pub fn with_offlock(self, on: bool) -> Self {
        self.offlock.store(on, std::sync::atomic::Ordering::Relaxed);
        self
    }

    /// Moves what was pushed since the last drain into the lanes. Called
    /// with the lanes' lock held; a no-op when nothing was pushed.
    fn drain_inbox(&self, inner: &mut Inner<T>) {
        self.drain_inbox_upto(inner, usize::MAX);
    }

    /// The block path's drain: the whole inbox, unless a dedicated drainer
    /// runs under `N42_QUEUE_OFFLOCK` ([`Self::run_drainer`]) -- then at most
    /// [`BLOCK_DRAIN_SLICE`] transactions, the rest left in order for the
    /// drainer. An arrival left in the inbox is one that arrived a moment
    /// later, which any arrival may: the lanes are always a prefix of the
    /// arrivals in inbox order, whoever drained.
    fn drain_inbox_block(&self, inner: &mut Inner<T>) {
        let bound = if self.bounded_drains() { BLOCK_DRAIN_SLICE } else { usize::MAX };
        self.drain_inbox_upto(inner, bound);
    }

    /// Whether the block path's holds drain a bounded slice
    /// ([`Self::drain_inbox_block`]): `N42_QUEUE_OFFLOCK` and a dedicated
    /// drainer running. Without the drainer nothing else would move the
    /// rest, so every hold drains it all as before.
    fn bounded_drains(&self) -> bool {
        self.offlock() && self.drainer.running.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Moves at most `budget` transactions of what was pushed into the
    /// lanes, oldest first: a chunked drain's remainder before the inbox,
    /// the inbox (and the frames noted with it) appended to that remainder
    /// first, so what this hold leaves is the next drain's start whoever
    /// makes it. A frame is indexed in the hold that moves its last
    /// transaction. Called with the lanes' lock held; returns how many it
    /// moved.
    fn drain_inbox_upto(&self, inner: &mut Inner<T>, budget: usize) -> usize {
        self.drain_inbox_upto_in(inner, budget, false)
    }

    /// [`Self::drain_inbox_upto`]; `gate_held` says the caller holds the
    /// drain gate itself (the road's seeding, [`Self::road_seed`]), so the
    /// inbox is taken without trying it.
    fn drain_inbox_upto_in(&self, inner: &mut Inner<T>, budget: usize, gate_held: bool) -> usize {
        use std::sync::atomic::Ordering;
        let had_pending = !inner.pending_drain.is_empty() || !inner.pending_frames.is_empty();
        // A grouped drain holding the gate has taken (or is taking) the
        // inbox off the lock: what is in the inbox now arrived after its
        // batch, so this hold leaves the inbox and the frame inbox alone and
        // only works the remainder, as if the arrivals came a moment later.
        let gate = if !gate_held && self.drain_runs_on() { self.drain_gate.try_lock() } else { None };
        let may_take = gate_held || gate.is_some() || !self.drain_runs_on();
        // Frames before the inbox: a frame is noted after its transactions
        // were pushed, so every transaction of a frame taken here is in the
        // inbox taken after it, or drained before.
        let frames = if may_take && self.frames_staged.load(Ordering::Acquire) != 0 {
            let mut noted = self.frame_inbox.lock();
            let frames = std::mem::take(&mut *noted);
            self.frames_staged.fetch_sub(frames.len(), Ordering::AcqRel);
            frames
        } else {
            Vec::new()
        };
        let staged = if may_take && self.staged.load(Ordering::Acquire) != 0 {
            // Taken and counted down under the inbox's lock, as a push adds
            // under it: a drain that took a batch a push had already put in
            // the inbox but not yet counted subtracted more than the counter
            // held, and `staged` -- which the ingest gate reads through
            // `len` -- wrapped to about 2^64 until the push's own increment
            // landed.
            let mut inbox = self.inbox.lock();
            let staged = std::mem::take(&mut *inbox);
            // The depth mirror counts the batch before `staged` lets go of
            // it, so a gate reading the two without the lanes' lock never
            // sees the batch in neither (an undercount that would open the
            // gate for the drain's length). Between the two it is counted
            // twice -- the safe side -- and the release of this lock stores
            // the exact value again (the remainder counted with the lanes).
            self.depth.fetch_add(staged.len() as u64, Ordering::AcqRel);
            self.staged.fetch_sub(staged.len(), Ordering::AcqRel);
            staged
        } else {
            Vec::new()
        };
        drop(gate);
        if !had_pending && frames.is_empty() && staged.is_empty() {
            return 0;
        }
        inner.push_pending(staged, frames);
        // Lanes only. Nothing here touches the by-hash index: this runs
        // under the lanes' lock, with the builder's puller waiting on it.
        let at = std::time::Instant::now();
        let moved = inner.drain_pending(budget) as u64;
        let took = at.elapsed().as_nanos() as u64;
        let c = &LOCK_COUNTERS;
        if had_pending {
            c.drain_finished.fetch_add(1, Ordering::Relaxed);
        }
        if moved > 0 {
            c.drains.fetch_add(1, Ordering::Relaxed);
            c.drain_txs.fetch_add(moved, Ordering::Relaxed);
            c.drain_ns.fetch_add(took, Ordering::Relaxed);
            raise_max(&c.drain_max_ns, took);
        }
        moved as usize
    }

    /// Notes a frame the ingest admitted whole: its id (root), its
    /// transactions' hashes and (sender, nonce) in frame order, and its gas.
    /// Call it after the frame's transactions were pushed. O(1) on the
    /// caller's side: the frame waits in an inbox for the next drain, as the
    /// transactions do. A frame already indexed, or one whose record is
    /// malformed, is ignored.
    pub fn note_frame(&self, frame: NewFrame) {
        self.stage_frame(frame, None);
    }

    fn stage_frame(&self, frame: NewFrame, txs: Option<FrameTxs<T>>) {
        let mut noted = self.frame_inbox.lock();
        noted.push((frame, txs));
        self.frames_staged.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// [`Self::push`] and then [`Self::note_frame`] for a frame the ingest
    /// admitted whole, with the index keeping the queue's own `Arc`s of the
    /// frame's transactions in frame order ([`FrameTxs`]): what
    /// [`Self::take_frames`] then hands out, one clone a frame, instead of
    /// finding each transaction in its lane.
    ///
    /// The transactions are matched to the frame's hashes here, on the
    /// caller's thread (in order, or by hash when the recovery reordered
    /// them); a list that does not match is not kept and the frame reads
    /// from the lanes. `N42_FRAME_ARCS=0` keeps no `Arc`s at all.
    pub fn push_frame(&self, transactions: Vec<T>, frame: Option<NewFrame>) {
        let now = std::time::Instant::now();
        let staged: Vec<Arc<ValidPoolTransaction<T>>> = transactions
            .into_iter()
            .map(|transaction| valid_for(transaction, now, TransactionOrigin::External))
            .collect();
        let txs = frame.as_ref().filter(|_| frame_arcs()).and_then(|frame| frame_txs_in_order(&frame.hashes, &staged));
        self.push_staged(staged, frame, txs);
    }

    /// The road first, the lanes' path otherwise.
    fn push_staged(&self, staged: Vec<Arc<ValidPoolTransaction<T>>>, frame: Option<NewFrame>, txs: Option<FrameTxs<T>>) {
        let mode = self.road.mode();
        if mode != RoadMode::Off {
            // `N42_FRAME_ROAD=count` decides and counts, and the frame still
            // goes the lanes' path below; `=1` keeps an admitted frame out
            // of the lanes: it waits on the road for a frame plan.
            let consume = mode == RoadMode::On;
            if self.road_admit(frame.as_ref(), txs.as_ref(), &staged, consume) && consume {
                if let Some(index) = self.by_hash.as_ref() {
                    for valid in &staged {
                        index.insert(valid);
                    }
                }
                return;
            }
        }
        self.index_and_stage(staged);
        if let Some(frame) = frame {
            self.stage_frame(frame, txs);
        }
    }

    /// The part of [`Self::push_frame`] that touches no other frame, for the
    /// thread that recovered the transactions (`N42_INGEST_SHORT_ADMIT`):
    /// the queue's entries, the frame's order, its senders reduced to one
    /// check each, and, for a frame that can go on the road, its hashes in
    /// the by-hash index. The lanes and the road see nothing of it until
    /// [`Self::push_prepared`].
    pub fn prepare_frame(&self, transactions: Vec<T>, frame: Option<NewFrame>) -> PreparedFrame<T> {
        let now = std::time::Instant::now();
        let staged: Vec<Arc<ValidPoolTransaction<T>>> = transactions
            .into_iter()
            .map(|transaction| valid_for(transaction, now, TransactionOrigin::External))
            .collect();
        let count = staged.len();
        let kept = frame.as_ref().filter(|frame| frame_arcs() && !staged.is_empty() && frame.hashes.len() == count);
        let (staged, txs) = match kept {
            // In frame order already: one list, not two that share.
            Some(frame) if staged.iter().zip(&frame.hashes).all(|(tx, hash)| tx.hash() == hash) => {
                (None, Some(FrameTxs::from(staged)))
            }
            Some(frame) => {
                let txs = frame_txs_in_order(&frame.hashes, &staged);
                (Some(staged), txs)
            }
            None => (Some(staged), None),
        };
        let ready = match (&frame, &txs) {
            (Some(frame), Some(txs)) if self.road.mode() == RoadMode::On && record_matches(frame, Some(txs)) => {
                if let Some(index) = self.by_hash.as_ref() {
                    for valid in txs.iter() {
                        index.insert(valid);
                    }
                }
                Some(ReadyFrame {
                    senders: road::SenderRuns::of(&frame.members),
                    queued: road::RoadFrame::of(frame, Arc::clone(txs)),
                })
            }
            _ => None,
        };
        PreparedFrame { staged, count, frame, txs, ready }
    }

    /// Pushes a frame [`Self::prepare_frame`] made ready: what
    /// [`Self::push_frame`] does with it, whole on the road or whole on the
    /// lanes' path. Frames of one sender are to be pushed in their order.
    pub fn push_prepared(&self, mut prepared: PreparedFrame<T>) {
        if let (Some(ready), Some(frame), RoadMode::On) = (prepared.ready.take(), prepared.frame.as_ref(), self.road.mode()) {
            let ReadyFrame { senders, queued } = ready;
            let mut queued = Some(queued);
            let mut admit = |seed: bool| {
                self.road.admit_runs(&senders, frame.gas, frame.members.len(), true, seed, || {
                    if let Some(frame) = queued.take() {
                        self.road.queue_frame(frame);
                    }
                })
            };
            let mut outcome = admit(true);
            if let road::Admit::Seed(unknown) = &outcome {
                self.road_seed(unknown);
                outcome = admit(false);
            }
            if self.road_admitted(frame, outcome) {
                return;
            }
            // Refused: the lanes' path, all of it, as an unprepared frame.
            // The index holds its hashes already and takes none twice.
            let (frame, txs) = (prepared.frame.take(), prepared.txs.clone());
            self.index_and_stage(prepared.into_staged());
            if let Some(frame) = frame {
                self.stage_frame(frame, txs);
            }
            return;
        }
        let (frame, txs) = (prepared.frame.take(), prepared.txs.clone());
        self.push_staged(prepared.into_staged(), frame, txs);
    }

    /// The road's admission of a frame the ingest pushed
    /// (`docs/FRAME_ROAD_DESIGN.md` 2): whether it was admitted. Unknown
    /// senders are seeded first, in one hold of the lanes' lock for the
    /// frame ([`Self::road_seed`]); a frame refused with a member already
    /// on the road invalidates the road ([`Self::road_flush`]). A push
    /// without a frame record is a lanes' arrival for every sender in it.
    fn road_admit(
        &self,
        frame: Option<&NewFrame>,
        txs: Option<&FrameTxs<T>>,
        staged: &[Arc<ValidPoolTransaction<T>>],
        consume: bool,
    ) -> bool {
        let Some(frame) = frame else {
            self.road_note_frameless(staged);
            return false;
        };
        let matched = record_matches(frame, txs);
        // Made before the shard locks; queued under them if admitted.
        let mut queued = txs.filter(|_| consume && matched).map(|txs| road::RoadFrame::of(frame, Arc::clone(txs)));
        let road = &self.road;
        let mut outcome = road.admit(frame, matched, true, || {
            if let Some(frame) = queued.take() {
                road.queue_frame(frame);
            }
        });
        if let road::Admit::Seed(unknown) = &outcome {
            self.road_seed(unknown);
            outcome = road.admit(frame, matched, false, || {
                if let Some(frame) = queued.take() {
                    road.queue_frame(frame);
                }
            });
        }
        self.road_admitted(frame, outcome)
    }

    /// Whether `outcome` put `frame` on the road; a refusal's flush is made
    /// here.
    fn road_admitted(&self, frame: &NewFrame, outcome: road::Admit) -> bool {
        match outcome {
            road::Admit::Admitted => true,
            road::Admit::Refused { reason, flush } => {
                if reason == road::Refusal::Oversize {
                    self.road.warn_oversize(frame);
                }
                if flush {
                    self.road_flush(road::FlushReason::Refused);
                }
                false
            }
            road::Admit::Seed(_) => false,
        }
    }

    /// Transactions pushed without a frame (the pool's listener, a reorg,
    /// a frameless push): a sender on the road among them invalidates it,
    /// so none of them is planned from the lanes ahead of that sender's
    /// road frames.
    fn road_note_frameless(&self, staged: &[Arc<ValidPoolTransaction<T>>]) {
        if self.road.mode() == RoadMode::Off || staged.is_empty() {
            return;
        }
        let arrivals: Vec<(Address, u64)> = staged.iter().map(|t| (t.sender(), t.nonce())).collect();
        if self.road.note_lanes_arrivals(&arrivals) {
            self.road_flush(road::FlushReason::Frameless);
        }
    }

    /// Seeds the road with `unknown` senders (`docs/FRAME_ROAD_DESIGN.md`
    /// 2, "Seeding"): in one hold of the lanes' lock with everything pushed
    /// so far drained into them (the drain gate held, so no grouped drain
    /// has a batch in hand), each sender's `next` is its lane's highest
    /// nonce + 1; a sender the lanes have never seen starts at its nonce in
    /// the frame (the first it ever sent). A sender with an empty lane is
    /// left unknown: what it has in flight (a build's take, an own block)
    /// is not in the lanes, so its lane cannot say where it is. A chunked
    /// drain holding a batch off the lock (without the gate) makes the
    /// hold try again, a few times.
    fn road_seed(&self, unknown: &[(Address, u64)]) {
        use std::sync::atomic::Ordering;
        for _ in 0..4 {
            let gate = self.drain_gate.lock();
            let mut inner = self.lock_inner_quiet();
            self.drain_inbox_upto_in(&mut inner, usize::MAX, true);
            if self.in_hand.load(Ordering::Acquire) != 0 || self.frames_in_hand.load(Ordering::Acquire) != 0 {
                drop(inner);
                drop(gate);
                std::thread::yield_now();
                continue;
            }
            let counters = &self.road.counters;
            counters.seed_holds.fetch_add(1, Ordering::Relaxed);
            let mut shards = self.road.lock_senders(unknown.iter().map(|(sender, _)| sender));
            // With the road on, a joining sender's lane is marked: what it
            // still holds is lane debt (the gate stays shut until a build
            // has taken it), and anything that reaches it later is too. A
            // sender the lanes never saw gets an empty lane, so the chain's
            // watermark and a give-back have a lane to land in.
            let epoch = inner.road_epoch;
            let Inner { lanes, road_debt, .. } = &mut *inner;
            for (sender, nonce) in unknown {
                if shards.get(sender).is_some() {
                    continue;
                }
                let next = match lanes.get_mut(sender) {
                    Some(lane) => match lane.by_nonce.last_key_value() {
                        Some((last, _)) => {
                            let next = last.saturating_add(1);
                            if epoch != 0 {
                                lane.road = epoch;
                                road_debt.insert(*sender);
                            }
                            next
                        }
                        None => continue,
                    },
                    None => {
                        if epoch != 0 {
                            lanes.insert(
                                *sender,
                                Lane {
                                    by_nonce: BTreeMap::new(),
                                    queued: false,
                                    mined: None,
                                    chain_mined: None,
                                    parked: None,
                                    road: epoch,
                                },
                            );
                        }
                        *nonce
                    }
                };
                shards.insert(*sender, road::RoadSender { next, ..road::RoadSender::default() });
                counters.seeded.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
    }

    /// Invalidates the road ([`Inner::road_flush`]): its queued frames go
    /// to the lanes, and every sender seeds again from them.
    fn road_flush(&self, reason: road::FlushReason) {
        let mut inner = self.lock_inner_quiet();
        inner.road_flush(reason);
    }

    /// Whether frames are on their way into the index: noted in the frame
    /// inbox, or waiting in a chunked drain's remainder for their last
    /// transaction to reach its lane.
    ///
    /// A build whose frame plan came back empty while this holds must not
    /// walk the lanes instead: the walk takes the heads of lanes whose
    /// frames are about to be indexed, one frame's prefix per sender, and
    /// every frame of those senders is then unusable to the planner (its
    /// first nonce is no longer a lane head) for the rest of the leg
    /// (loop351 stage bh: legs whose first full block was walked read
    /// 2.3-2.9M with ~20,000 frames skipped a build; the others 4.0-4.4M
    /// with none).
    pub fn frames_arriving(&self) -> bool {
        use std::sync::atomic::Ordering;
        // In hand before staged: a drain raises `frames_in_hand` before it
        // lowers `frames_staged`, so reading in this order never misses a
        // batch between the two.
        if self.frames_in_hand.load(Ordering::Acquire) != 0
            || self.frames_staged.load(Ordering::Acquire) != 0
            || self.road.len_txs() != 0
        {
            return true;
        }
        !self.lock_inner_quiet().pending_frames.is_empty()
    }

    /// Where the frame index's entries are, for the pruner's per-block line:
    /// live, aside (taken whole, `N42_FRAME_SWEEP_AT_TAKE`), waiting in a
    /// chunked drain's remainder, and the running totals of frames indexed
    /// and refused (an id already live or aside, a malformed record, or a
    /// full index). A queue deep in transactions whose frames are neither
    /// live nor waiting holds them frameless, where no frame build takes
    /// them.
    pub fn frame_census(&self) -> FrameCensus {
        let inner = self.lock_inner_quiet();
        FrameCensus {
            live: inner.frames.len(),
            aside: inner.frames.retired_len(),
            pending: inner.pending_frames.len(),
            inserted: inner.frames.inserted,
            refused: inner.frames.refused,
            refused_at_cap: inner.frames.refused_at_cap,
        }
    }

    /// How many frames the index holds, counting those still in its inbox.
    pub fn frames_indexed(&self) -> usize {
        use std::sync::atomic::Ordering;
        self.lock_inner_quiet().frames.len()
            + self.frames_in_hand.load(Ordering::Acquire)
            + self.frames_staged.load(Ordering::Acquire)
    }

    /// The indexed frames in the order they arrived, each with its count,
    /// gas and whether a build could take it whole right now
    /// ([`FrameRef::whole_usable`]).
    ///
    /// One pass over the index under the lanes' lock; the whole-usable test
    /// walks each run's lane from its head to the run, so this costs about
    /// one lane step per queued transaction -- a per-build call, not a
    /// per-transaction one.
    pub fn frames_in_arrival_order(&self) -> impl Iterator<Item = FrameRef> + use<T> {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        inner.frames.in_arrival_order(&inner.lanes).into_iter()
    }

    /// The transactions of each frame in `ids`, in frame order, by
    /// reference: the queue's own `Arc`s, shared, nothing copied. Nothing
    /// is taken out of the lanes -- this is a read for the vote road.
    ///
    /// A frame noted with its transactions ([`Self::push_frame`]) is one
    /// map look-up and one clone of its [`FrameTxs`]: the transactions are
    /// the frame's whatever has happened to the lanes since (a build took
    /// them, an own block not yet committed holds them), and they leave
    /// with the frame when the chain mines any of them.
    ///
    /// A frame noted without them: each transaction is found in its lane by
    /// (sender, nonce) and checked against the frame's hash; one that is
    /// not there (a build took it) is looked up in the by-hash index when
    /// the queue keeps one. `None` for a frame the index does not hold or
    /// one with any transaction found in neither place.
    pub fn take_frames(&self, ids: &[B256]) -> Vec<Option<FrameTxs<T>>> {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        ids.iter()
            .map(|id| {
                if let Some(txs) = inner.frames.txs_of(id) {
                    return Some(txs);
                }
                // A frame a build took off the road is in no index.
                if inner.road_epoch != 0
                    && let Some(txs) = self.road.taken_txs(id)
                {
                    return Some(txs);
                }
                let members = inner.frames.members_of(id)?;
                let mut out = Vec::with_capacity(members.len());
                for (sender, nonce, hash) in members {
                    let held = inner
                        .lanes
                        .get(&sender)
                        .and_then(|lane| lane.by_nonce.get(&nonce))
                        .filter(|held| *held.hash() == hash)
                        .cloned()
                        .or_else(|| self.by_hash.as_ref().and_then(|index| index.get(&hash)))?;
                    out.push(held);
                }
                Some(FrameTxs::from(out))
            })
            .collect()
    }

    /// How many indexed frames hold their transactions ([`Self::push_frame`]).
    /// For tests and the prune's report.
    pub fn frames_with_txs(&self) -> usize {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        inner.frames.with_txs()
    }

    /// Records that a canonical block at `number` has been pruned out of the
    /// lanes. Only the highest is kept.
    pub fn note_pruned(&self, number: u64) {
        let mut inner = self.lock_inner_quiet();
        inner.pruned_through = inner.pruned_through.max(number);
        self.pruned_mirror.fetch_max(number, std::sync::atomic::Ordering::AcqRel);
    }

    /// The highest block a canonical prune has taken out of the lanes.
    ///
    /// What a build compares its parent against: a parent below this is
    /// behind the queue, and every lane will look gapped to it whatever the
    /// lanes actually hold. Nothing here acts on that -- it is a reading for
    /// the builder to take.
    pub fn pruned_through(&self) -> u64 {
        self.pruned_mirror.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The holes builds ran into since the last call: (sender, first missing
    /// nonce, first queued nonce above the hole). A hole is a transaction the
    /// queue never saw -- the pool's listener drops on a full channel -- or
    /// one still on its way in; the feed looks the pool up for it.
    pub fn take_gaps(&self) -> Vec<(Address, u64, u64)> {
        std::mem::take(&mut self.lock_inner_quiet().gaps)
    }

    /// How many transactions are queued.
    pub fn len(&self) -> usize {
        use std::sync::atomic::Ordering;
        let inner = self.lock_inner_quiet();
        inner.len
            + inner.pending_drain.len()
            + self.staged.load(Ordering::Acquire)
            + self.in_hand.load(Ordering::Acquire)
            + self.road.len_txs()
    }

    /// How many of them a build could take now: what [`Self::len`] counts,
    /// less the lanes parked behind a hole ([`Parked`]) and less the inbox,
    /// which the next drain moves into the lanes.
    ///
    /// Beside `queued` this is what says whether a short block was the
    /// queue running dry or the queue being deep and unusable -- the two
    /// look identical from the builder's side, and loop207's defect 13 was
    /// the second (`queued=334-360k` with every build finding nothing).
    /// One walk of the lanes (~6,000 at the bench tier), so it belongs on a
    /// per-block line and not in a loop.
    ///
    /// Under `N42_QUEUE_OFFLOCK` nothing is drained: the inbox, the
    /// remainder and a chunked drain's batch in hand are counted as they
    /// stand (an arrival a drain would drop as a duplicate or park is
    /// counted too, and a parked lane whose hole an arrival still in the
    /// inbox fills is counted parked until that arrival is in its lane),
    /// and the walk is reused while [`Inner::lanes_gen`] has
    /// not moved ([`Inner::usable_walked`]). loop351 X8: this hold, drain
    /// and walk, was the lock's longest at 46.5 ms median.
    pub fn usable(&self) -> usize {
        use std::sync::atomic::Ordering;
        if self.offlock() {
            let mut inner = self.lock_inner_quiet();
            let inbox = inner.pending_drain.len()
                + self.staged.load(Ordering::Acquire)
                + self.in_hand.load(Ordering::Acquire);
            // The road's frames are a frame plan away, as the inbox is.
            return inner.usable_walked() + inbox + self.road.len_txs();
        }
        let mut inner = self.lock_inner_quiet();
        // What is in the inbox is a build away from the lanes -- the next
        // pull drains it -- so it counts, and counting it means draining
        // it. The drainer task normally leaves nothing to do here.
        self.drain_inbox(&mut inner);
        inner.usable() + self.road.len_txs()
    }

    /// The depth the ingest's gate is held against: everything queued, less
    /// what no build can take because its lane is parked behind a hole
    /// ([`Parked`]).
    ///
    /// O(1) -- the gate asks once per frame. Counting the parked lanes here
    /// is what stops a hole from starving a node: on loop209 Pa node3's
    /// parked lanes held its depth at 569,520 against a gate of 543,333,
    /// the flood was held off, nothing was mined so nothing was pruned, and
    /// the node built empty blocks until its tenure ended.
    ///
    /// Read without the lanes' lock: the lanes' part is the depth mirror,
    /// stored at every release of the lock, and the inbox's part is the
    /// live `staged` counter. So the reading is exact whenever nobody holds
    /// the lock, and while somebody does it is the depth as of the last
    /// release (the staleness is one hold: a build's take, a prune's
    /// removal, a give-back are seen when their hold ends). A drain is the
    /// exception that is never undercounted: it raises the mirror before it
    /// takes its batch out of `staged` ([`Self::drain_inbox`]). Taking the
    /// lock here put every ingest connection behind any 17-24 ms removal
    /// (`docs/SHARED_EXECUTION_SCOPE.md` 10.2).
    pub fn gate_len(&self) -> usize {
        use std::sync::atomic::Ordering;
        // `staged` first: a drain moves a batch from it into the mirror,
        // and with the mirror read second the batch is in at least one of
        // the two readings (the mirror is raised before `staged` drops).
        let staged = self.staged.load(Ordering::Acquire) as u64;
        // A chunked drain's batch moves `staged` -> `in_hand` -> the mirror,
        // each step adding to the next before taking from the last: read in
        // that order, the batch is in at least one of the readings.
        let in_hand = self.in_hand.load(Ordering::Acquire) as u64;
        // The road's queued transactions before the mirror: a flush raises
        // the mirror before it lowers the road's count (`TimedInner::drop`).
        let road = self.road.len_txs() as u64;
        let (len, parked) = unpack_depth(self.depth.load(Ordering::Acquire));
        usize::try_from((len + staged + in_hand + road).saturating_sub(parked)).unwrap_or(usize::MAX)
    }

    /// [`Self::gate_len`] read under the lanes' lock, as it was before the
    /// mirror: the reference the tests hold the mirror against.
    pub fn gate_len_locked(&self) -> usize {
        use std::sync::atomic::Ordering;
        let inner = self.lock_inner_quiet();
        (inner.len
            + inner.pending_drain.len()
            + self.staged.load(Ordering::Acquire)
            + self.in_hand.load(Ordering::Acquire)
            + self.road.len_txs())
        .saturating_sub(inner.parked_len)
    }

    /// What the queue has let go of since the last call, by reason, with
    /// the first few named ([`Dropped`]). Taking it clears it, so a caller
    /// logging this reports a window and not a running total.
    pub fn take_drops(&self) -> DropReport {
        std::mem::take(&mut self.lock_inner_quiet().drops)
    }

    /// The lanes parked behind a hole, how many transactions they hold, and
    /// how many parks the cap has refused since the process started.
    pub fn parked(&self) -> (usize, usize, u64) {
        let inner = self.lock_inner_quiet();
        (inner.parked_order.len(), inner.parked_len, inner.park_capped)
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Queues validated, recovered transactions. A (sender, nonce) already
    /// queued keeps its first arrival.
    ///
    /// The `Arc` a lane will hold is made here, on the caller's thread --
    /// the ingest's -- rather than in the drain: the drain runs under the
    /// lanes' lock, and the builder's puller is what waits behind it
    /// (`QueueBest::next`). Making it here also lets the by-hash index be
    /// written here, off every lock this queue has. See [`HashIndex`].
    pub fn push(&self, transactions: impl IntoIterator<Item = T>) {
        let now = std::time::Instant::now();
        let staged: Vec<Arc<ValidPoolTransaction<T>>> = transactions
            .into_iter()
            .map(|transaction| valid_for(transaction, now, TransactionOrigin::External))
            .collect();
        self.road_note_frameless(&staged);
        self.index_and_stage(staged);
    }

    /// Queues transactions the pool has already validated, as the pool holds
    /// them. What the pool's new-transaction listener yields; the queue is a
    /// view of the pool's arrivals, whichever door they came in by.
    pub fn push_valid(&self, transactions: impl IntoIterator<Item = Arc<ValidPoolTransaction<T>>>) {
        let staged: Vec<Arc<ValidPoolTransaction<T>>> = transactions.into_iter().collect();
        self.road_note_frameless(&staged);
        self.index_and_stage(staged);
    }

    /// Indexes what was pushed and puts it in the inbox.
    ///
    /// The index first and outside the inbox's lock, because it is the one
    /// thing here that another thread can be reading at the same time: a
    /// block's assembly takes 163,000 read locks across the worker pool, and
    /// a writer that held the queue's lock while waiting for them put the
    /// builder's pull from 22 ms to 103 (loop195 P2).
    fn index_and_stage(&self, staged: Vec<Arc<ValidPoolTransaction<T>>>) {
        let index = self.by_hash.as_ref();
        // Keyed here, while the pusher has the transaction in cache.
        let staged: Vec<Keyed<T>> = staged
            .into_iter()
            .map(|valid| {
                if let Some(index) = index {
                    index.insert(&valid);
                }
                Keyed { sender: valid.sender(), nonce: valid.nonce(), valid }
            })
            .collect();
        let count = staged.len();
        // Counted under the inbox's lock, so the counter and the inbox
        // always agree for a drain that holds it (see `drain_inbox`).
        let mut inbox = self.inbox.lock();
        inbox.extend(staged);
        let before = self.staged.fetch_add(count, std::sync::atomic::Ordering::AcqRel);
        drop(inbox);
        // The dedicated drainer is woken once as the inbox crosses its mark,
        // not on every push past it.
        if before < DRAINER_WAKE
            && before + count >= DRAINER_WAKE
            && self.drainer.running.load(std::sync::atomic::Ordering::Relaxed)
        {
            *self.drainer.woken.lock() = true;
            self.drainer.wake.notify_one();
        }
    }

    /// Forgets `hashes`, for a block the chain has committed: nothing will
    /// ever name those transactions in a new block again, so the index need
    /// not carry them until its bound reaches them.
    ///
    /// Only for canonical blocks. An own block whose height the chain has
    /// not settled must stay findable: its transactions go back to the lanes
    /// if another block takes the height, and the block after that names
    /// them.
    pub fn forget_hashes(&self, hashes: impl IntoIterator<Item = B256>) {
        let Some(index) = self.by_hash.as_ref() else { return };
        let hashes: Vec<B256> = hashes.into_iter().collect();
        // One write lock a shard; what leaves is freed after the locks.
        drop(index.remove_all(&hashes));
    }

    /// Puts transactions a build took but will not offer to the builder back
    /// where they were, and forgets that the build took them.
    ///
    /// What [`QueueBest`] does for its own buffer when a build ends early,
    /// for a caller that buffers between the two -- the builder's check of
    /// claimed senders, which pulls a batch ahead of what the build asks
    /// for. Without it those transactions would sit in the build's taken
    /// list for ever: not in a lane, not in a block.
    pub fn untake(&self, transactions: Vec<Arc<ValidPoolTransaction<T>>>) {
        if transactions.is_empty() {
            return;
        }
        let returned = Returned::new(transactions);
        let mut inner = self.lock_inner();
        inner.untake_all(returned);
    }

    /// Forgets a transaction a build took and will not use: it leaves the
    /// build's taken list without going back to the lanes, and its hash
    /// leaves the by-hash index.
    ///
    /// The one caller is the builder's check of a claimed sender
    /// (`N42_INGEST_VERIFY=leader`): a transaction whose signature names a
    /// different sender than the frame claimed can never be mined under the
    /// lane it sits in, so giving it back would offer it to every later
    /// build, and leaving it in the taken list would let the next give-back
    /// put it in the lanes again (the shape section 2ad of the plan took
    /// apart). Its sender's other nonces are untouched: the claim was wrong
    /// about this transaction and says nothing about them.
    pub fn forget_taken(&self, transaction: &Arc<ValidPoolTransaction<T>>) {
        {
            let mut inner = self.lock_inner();
            if let Some((_, taken)) = inner.last_build.as_mut()
                && let Some(at) = taken.iter().rposition(|t| Arc::ptr_eq(t, transaction))
            {
                taken.remove(at);
            }
        }
        self.forget_hashes([*transaction.hash()]);
    }

    /// Queues the transactions of reverted blocks. The chain no longer holds
    /// them, so each sender's mined watermark drops below what comes back:
    /// otherwise the give-back filter would treat them as mined the first
    /// time a build handed one back, and the reorg's whole point (round 43:
    /// half-empty blocks for the rest of the leg) would be lost again.
    pub fn push_reverted(&self, transactions: Vec<T>) {
        {
            let mut inner = self.lock_inner();
            for transaction in &transactions {
                let sender = transaction.sender();
                let nonce = transaction.nonce();
                if let Some(lane) = inner.lanes.get_mut(&sender) {
                    lane.unmine(nonce);
                }
            }
        }
        self.push(transactions);
    }

    /// Drops everything at or below `nonce` for `sender`, and records it as
    /// the sender's mined watermark: a block carrying (sender, nonce) has
    /// made every lower nonce unusable as well, for good.
    pub fn remove_mined(&self, sender: Address, nonce: u64) {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        inner.remove_mined(sender, nonce);
        let Inner { frames, lanes, .. } = &mut *inner;
        frames.sweep(lanes);
    }

    /// Drops a batch of mined (sender, nonce) pairs and raises the senders'
    /// mined watermarks, so nothing at or below them can be queued again.
    /// For canonical blocks only -- see [`Self::remove_mined_batch_collecting`]
    /// for a block of this node's that consensus has not committed yet.
    pub fn remove_mined_batch(&self, mined: impl IntoIterator<Item = (Address, u64)>)
    where
        T: 'static,
    {
        // Folded to the highest nonce per sender first, outside the lock: a
        // lane is split once per sender, not once per transaction.
        // Splitting per transaction was 163,000 tree splits and as many
        // allocations a block, 54-128 ms under the lock the next build's
        // puller is waiting on.
        let highest = fold_highest(mined);
        let mut garbage = PruneGarbage::default();
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        inner.remove_mined_highest(&highest, &mut garbage);
        drop(inner);
        let _ = garbage.free();
    }

    /// A canonical block's whole prune, in the order the node's pruner ran
    /// its three steps: the own block held at `number` settled
    /// ([`Self::settle_own_block`]), the block's `(sender, nonce)` pairs out
    /// of the lanes, the frame index and the build's taken list
    /// ([`Self::remove_mined_batch`]), and its `hashes` out of the by-hash
    /// index ([`Self::forget_hashes`]). Returns how many transactions the
    /// settle gave back, and where the time went.
    ///
    /// The result is that of the three calls in sequence; what differs is
    /// the cost (`docs/SHARED_EXECUTION_SCOPE.md` 10.1 and 11: 49-65 ms per
    /// 200,000-transaction block, serial, on a runtime worker):
    /// - the fold of the block's pairs runs outside the lock and follows the
    ///   block's runs (a frame is one sender's consecutive nonces), so a
    ///   200,000-transaction block is a few hundred map operations;
    /// - a lane whose head is already above the mined nonce (the leader's
    ///   case: its build took them) is not split;
    /// - the build's taken list is split in one pass, again by runs;
    /// - the frame sweep drops each dead frame's own `by_first` entry
    ///   instead of re-walking every frame's;
    /// - the by-hash index is visited one shard at a time (one write lock a
    ///   shard, not one a hash), on the queue's small pool;
    /// - nothing is freed under a lock: every `Arc` that leaves the lanes,
    ///   the taken list, the frame index or the by-hash index is collected
    ///   and handed at the end (`free_us`) to the queue's freeing thread,
    ///   with no lock held ([`freeing_threads`]).
    pub fn prune_block(
        &self,
        number: u64,
        hash: B256,
        mined: &[(Address, u64)],
        hashes: &[B256],
    ) -> (usize, PruneTimes)
    where
        T: 'static,
    {
        let mut times = PruneTimes::default();
        let at = std::time::Instant::now();
        // Built only if an own block is held at this height (rarely): a
        // 200,000-entry set every block on every node was 10-20 ms.
        let carried = std::cell::OnceCell::new();
        let back = self.settle_own_block(number, hash, |sender, nonce| {
            carried
                .get_or_init(|| mined.iter().copied().collect::<std::collections::HashSet<(Address, u64)>>())
                .contains(&(*sender, nonce))
        });
        times.settle_us = at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        let highest = fold_highest(mined.iter().copied());
        times.senders = highest.len();
        times.fold_us = at.elapsed().as_micros() as u64;
        // The road's taken frames this block carries are retired, off the
        // lanes' lock (their transactions live on in the own block's hold).
        let mut garbage = PruneGarbage::default();
        self.retire_road(&highest, &mut garbage, &mut times);
        let at = std::time::Instant::now();
        if self.offlock() {
            let (swept, lock_us, remove_us) = self.remove_mined_offlock(highest, &mut garbage);
            times.frames_swept = swept;
            times.lock_us = lock_us;
            times.remove_us = remove_us;
        } else {
            let mut inner = self.lock_inner();
            times.lock_us = at.elapsed().as_micros() as u64;
            let held = std::time::Instant::now();
            self.drain_inbox(&mut inner);
            times.frames_swept = inner.remove_mined_highest(&highest, &mut garbage);
            times.remove_us = held.elapsed().as_micros() as u64;
        }
        let at = std::time::Instant::now();
        if let Some(index) = self.by_hash.as_ref() {
            garbage.index = index.remove_all(hashes);
        }
        times.forget_us = at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        times.freed = garbage.len();
        let _ = garbage.free();
        times.free_us = at.elapsed().as_micros() as u64;
        (back, times)
    }

    /// The lean prune of several canonical blocks in order
    /// (`N42_PRUNE_LEAN`): each block's own-block settle in order, and the
    /// blocks' removals folded into one -- one fold of every pair to the
    /// highest nonce a sender, one removal under the lock (or one bounded
    /// pass under `N42_QUEUE_OFFLOCK`), one by-hash pass -- with no inbox
    /// drain inside the holds.
    ///
    /// The result is that of [`Self::prune_block`] on each block in turn:
    /// - a split at a sender's highest nonce over the blocks is the splits
    ///   at each block's, and the watermark is their maximum;
    /// - a settle that gives transactions back (an own block held at the
    ///   height whose hash is not the committed one) needs the earlier
    ///   blocks' removals made first, so the run folded so far is removed
    ///   before such a settle; a settle that gives nothing back commutes
    ///   with the removals;
    /// - the inbox is not drained: a mined transaction still in it is left
    ///   for the next drain, which refuses it against its lane's watermark
    ///   (counted as `Dropped::Mined`), so a sender the block mined that has
    ///   no lane yet gets an empty one carrying the watermark. The lanes,
    ///   their depth and watermarks after that drain are the per-block
    ///   path's; a frame of such transactions is indexed by that drain and
    ///   swept by the next prune instead of this one.
    ///
    /// Returns how many transactions the settles gave back, and the times
    /// summed (`removals`, `folded` say how the blocks were folded).
    pub fn prune_blocks(&self, blocks: &[PruneInput<'_>]) -> (usize, PruneTimes)
    where
        T: 'static,
    {
        let mut times = PruneTimes::default();
        let mut back = 0usize;
        let mut run: Vec<PruneInput<'_>> = Vec::new();
        for block in blocks {
            if self.held_other_at(block.number, block.hash) && !run.is_empty() {
                self.remove_folded(&run, &mut times);
                run.clear();
            }
            let at = std::time::Instant::now();
            let mined = block.mined;
            let carried = std::cell::OnceCell::new();
            back += self.settle_own_block(block.number, block.hash, |sender, nonce| {
                carried
                    .get_or_init(|| mined.iter().copied().collect::<std::collections::HashSet<(Address, u64)>>())
                    .contains(&(*sender, nonce))
            });
            times.settle_us += at.elapsed().as_micros() as u64;
            run.push(*block);
        }
        if !run.is_empty() {
            self.remove_folded(&run, &mut times);
        }
        let at = std::time::Instant::now();
        let budget = lean_drain_budget().saturating_mul(blocks.len().max(1)).min(LEAN_DRAIN_WAKE_MAX);
        let (drained, holds) = self.finish_remainder(budget);
        times.drained += drained;
        times.drain_holds += holds;
        times.drain_us += at.elapsed().as_micros() as u64;
        (back, times)
    }

    /// The lean prune's drain (`N42_PRUNE_LEAN`): what a chunked drain left
    /// in the remainder, and the inbox as it stands now, moved into the
    /// lanes in holds of at most one drainer slice each, the lock released
    /// between them, until everything that was pending when the first hold
    /// began is in its lane (what arrives after is the drainer's).
    ///
    /// The per-block path's first hold drained all of it at once (the
    /// pruner's 33-45 ms hold). Without any such drain the remainder is
    /// moved only by the drainer's and the block path's bounded holds,
    /// which under a lock at ~99% duty move what the builds take and no
    /// more: on loop351 bw's lean leg the remainder held ~4,900 frames
    /// (~2.4M transactions, the whole ingest gate) while the live index
    /// held 20-130, because a remainder frame is indexed only once its last
    /// transaction is in its lane. Returns the transactions moved and the
    /// holds made.
    ///
    /// At most `budget` transactions a wake ([`lean_drain_budget`] a folded
    /// block, [`LEAN_DRAIN_WAKE_MAX`] in all); what is left is the
    /// dedicated drainer's. Unbounded, the drain was "everything pending at
    /// the wake", which grows with the time since the last wake: on loop351
    /// by's lean legs a pruner one block behind folded 2-3 blocks, drained
    /// what had piled up meanwhile and fell further behind, until a wake
    /// folded 25 blocks and drained 1.1M transactions in 135 holds (449 of
    /// its 885 ms). At a lanes lock near 99% duty those holds only take the
    /// lock's share from the drainer and the builders; they add no drain
    /// rate, and they made the pruner a second drainer.
    fn finish_remainder(&self, budget: usize) -> (usize, usize) {
        if budget == 0 {
            return (0, 0);
        }
        let chunk = self.drain_chunk.load(std::sync::atomic::Ordering::Relaxed);
        let slice = if chunk > 0 { chunk } else { DRAINER_SLICE };
        let (mut moved, mut holds) = (0usize, 0usize);
        let mut target = None;
        loop {
            let done = {
                let mut inner = self.lock_inner_unsettled();
                holds += 1;
                let slice = slice.min(budget - moved);
                if target.is_none() {
                    // The first hold takes the inbox into the remainder:
                    // everything pending now is at or before this mark.
                    moved += self.drain_inbox_upto(&mut inner, slice);
                    target = Some(inner.pending_in);
                } else {
                    let at = std::time::Instant::now();
                    let n = inner.drain_pending(slice);
                    if n > 0 {
                        use std::sync::atomic::Ordering::Relaxed;
                        let took = at.elapsed().as_nanos() as u64;
                        let c = &LOCK_COUNTERS;
                        c.drains.fetch_add(1, Relaxed);
                        c.drain_chunks.fetch_add(1, Relaxed);
                        c.drain_txs.fetch_add(n as u64, Relaxed);
                        c.drain_ns.fetch_add(took, Relaxed);
                        raise_max(&c.drain_max_ns, took);
                        raise_max(&c.drain_chunk_max_txs, n as u64);
                    }
                    moved += n;
                }
                moved >= budget
                    || target.is_some_and(|mark| inner.pending_out >= mark)
                    || (inner.pending_drain.is_empty() && inner.pending_frames.is_empty())
            };
            if done {
                return (moved, holds);
            }
            std::thread::yield_now();
        }
    }

    /// Whether an own block other than `hash` is held at `number`: its
    /// settle would give transactions back ([`Self::prune_blocks`]).
    fn held_other_at(&self, number: u64, hash: B256) -> bool {
        let inner = self.lock_inner_quiet();
        inner.held.iter().any(|(held_number, held_hash, _)| *held_number == number && *held_hash != hash)
    }

    /// The road's frames `highest` mined retired, timed into `times`; the
    /// frames' transactions are moved into `garbage` (freed with the rest
    /// of the prune's garbage, off this thread), or dropped here under
    /// `N42_ROAD_RETIRE_INLINE=1`.
    fn retire_road(&self, highest: &AddressHashMap<u64>, garbage: &mut PruneGarbage<T>, times: &mut PruneTimes) {
        let at = std::time::Instant::now();
        let retired = self.road.retire(highest);
        times.retire_us += at.elapsed().as_micros() as u64;
        times.retired += retired.len();
        if road_retire_inline() {
            drop(retired);
        } else {
            garbage.frames.extend(retired.into_iter().map(|frame| frame.txs));
        }
    }

    /// One folded removal of `run`'s blocks ([`Self::prune_blocks`]).
    fn remove_folded(&self, run: &[PruneInput<'_>], times: &mut PruneTimes)
    where
        T: 'static,
    {
        let at = std::time::Instant::now();
        let highest = fold_highest(run.iter().flat_map(|block| block.mined.iter().copied()));
        times.senders += highest.len();
        times.fold_us += at.elapsed().as_micros() as u64;
        let mut garbage = PruneGarbage::default();
        self.retire_road(&highest, &mut garbage, times);
        let at = std::time::Instant::now();
        if self.offlock() {
            let (swept, lock_us, remove_us) = self.remove_mined_offlock_with(highest, &mut garbage, false);
            times.frames_swept += swept;
            times.lock_us += lock_us;
            times.remove_us += remove_us;
        } else {
            let mut inner = self.lock_inner();
            times.lock_us += at.elapsed().as_micros() as u64;
            let held = std::time::Instant::now();
            inner.lane_every_mined(&highest);
            times.frames_swept += inner.remove_mined_highest(&highest, &mut garbage);
            times.remove_us += held.elapsed().as_micros() as u64;
        }
        let at = std::time::Instant::now();
        if let Some(index) = self.by_hash.as_ref() {
            for block in run {
                garbage.index.extend(index.remove_all(block.hashes));
            }
        }
        times.forget_us += at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        times.freed += garbage.len();
        if garbage.free() {
            times.free_inline += 1;
        }
        times.free_us += at.elapsed().as_micros() as u64;
        times.removals += 1;
        times.folded += run.len();
    }

    /// [`Inner::remove_mined_highest`] in bounded holds of the lanes' lock
    /// with the lock released between them (`N42_QUEUE_OFFLOCK`): a first
    /// hold drains the inbox, names the block's nonces as being pruned
    /// ([`Inner::pruning`], so no build accepts a prepared plan holding one
    /// meanwhile) and discards a prepared plan that holds one; then the
    /// lanes are split [`OFFLOCK_PRUNE_SENDERS`] senders a hold; a last
    /// hold discards a plan prepared in between that holds a mined nonce
    /// and splits the build's taken list; then the frame index is swept
    /// [`OFFLOCK_SWEEP_FRAMES`] frames a hold and its order compacted once.
    ///
    /// The result is the one-hold removal's. What a hold in between can see
    /// is a prune part-applied: a sender not yet split still holds its mined
    /// nonces, and a build may take them (its block refuses them as stale,
    /// as when the prune runs a little later) -- a give-back or untake in
    /// between puts nothing mined back for good, because every sender's
    /// split comes after the first hold and the taken list's after the
    /// last. Returns the frames swept, the waits for the lock and the holds'
    /// sum, in microseconds.
    fn remove_mined_offlock(&self, highest: AddressHashMap<u64>, garbage: &mut PruneGarbage<T>) -> (usize, u64, u64) {
        self.remove_mined_offlock_with(highest, garbage, true)
    }

    /// [`Self::remove_mined_offlock`]; `drain` false is the lean prune's
    /// (`N42_PRUNE_LEAN`): the first hold gives every mined sender a lane
    /// for its watermark instead of draining the inbox.
    fn remove_mined_offlock_with(
        &self,
        highest: AddressHashMap<u64>,
        garbage: &mut PruneGarbage<T>,
        drain: bool,
    ) -> (usize, u64, u64) {
        let (mut lock_us, mut held_us) = (0u64, 0u64);
        let highest = Arc::new(highest);
        let senders: Vec<(Address, u64)> = highest.iter().map(|(sender, nonce)| (*sender, *nonce)).collect();
        let timed = |lock_us: &mut u64| {
            let at = std::time::Instant::now();
            let inner = self.lock_inner_quiet();
            *lock_us += at.elapsed().as_micros() as u64;
            (inner, std::time::Instant::now())
        };
        {
            let (mut inner, held) = timed(&mut lock_us);
            if drain {
                self.drain_inbox(&mut inner);
            } else {
                inner.lane_every_mined(&highest);
            }
            inner.pruning = Some(Arc::clone(&highest));
            if inner.prepared_holds_mined(&highest) {
                garbage.taken.extend(inner.discard_prepared());
                note_ahead_discard(AheadDiscard::Mined);
                inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
            }
            held_us += held.elapsed().as_micros() as u64;
        }
        for chunk in senders.chunks(OFFLOCK_PRUNE_SENDERS) {
            std::thread::yield_now();
            let (mut inner, held) = timed(&mut lock_us);
            let mut moved = false;
            for (sender, nonce) in chunk {
                if let Some(gone) = inner.remove_mined_taking(*sender, *nonce, true) {
                    moved = true;
                    garbage.lanes.push(gone);
                }
            }
            if moved {
                inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
            }
            held_us += held.elapsed().as_micros() as u64;
        }
        let ids = {
            std::thread::yield_now();
            let (mut inner, held) = timed(&mut lock_us);
            if inner.prepared_holds_mined(&highest) {
                garbage.taken.extend(inner.discard_prepared());
                note_ahead_discard(AheadDiscard::Mined);
                inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
            }
            inner.forget_taken_mined(&highest, garbage);
            inner.pruning = None;
            let ids = inner.frames.ids_in_arrival_order();
            held_us += held.elapsed().as_micros() as u64;
            ids
        };
        let mut swept = 0usize;
        for chunk in ids.chunks(OFFLOCK_SWEEP_FRAMES) {
            std::thread::yield_now();
            let (mut inner, held) = timed(&mut lock_us);
            let Inner { frames, lanes, .. } = &mut *inner;
            swept += frames.sweep_ids_into(chunk, lanes, &mut garbage.frames);
            held_us += held.elapsed().as_micros() as u64;
        }
        {
            // The frames aside (`N42_FRAME_SWEEP_AT_TAKE`) the chain mined.
            let (mut inner, held) = timed(&mut lock_us);
            let Inner { frames, lanes, .. } = &mut *inner;
            swept += frames.sweep_retired_into(lanes, &mut garbage.frames);
            held_us += held.elapsed().as_micros() as u64;
        }
        if swept > 0 {
            let (mut inner, held) = timed(&mut lock_us);
            inner.frames.compact_order();
            held_us += held.elapsed().as_micros() as u64;
        }
        (swept, lock_us, held_us)
    }

    /// [`Self::remove_mined_batch`], returning what it removed from the
    /// lanes and from the build's taken list, for [`Self::hold_own_block`].
    ///
    /// The block is this node's own and not committed yet, so unlike the
    /// canonical prune this does *not* raise the senders' mined watermarks:
    /// [`Self::settle_own_block`] has to be able to give these back if
    /// consensus commits another block at the height.
    pub fn remove_mined_batch_collecting(
        &self,
        mined: impl IntoIterator<Item = (Address, u64)>,
    ) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        let mut highest: AddressHashMap<u64> = AddressHashMap::default();
        for (sender, nonce) in mined {
            let entry = highest.entry(sender).or_insert(nonce);
            *entry = (*entry).max(nonce);
        }
        let mut removed = Vec::new();
        for (sender, nonce) in &highest {
            if let Some(lane) = inner.lanes.get_mut(sender) {
                let keep = lane.by_nonce.split_off(&(nonce + 1));
                let gone = std::mem::replace(&mut lane.by_nonce, keep);
                // A parked lane keeps its park here -- this block is this
                // node's own and not committed, so it says nothing about
                // the hole -- but what it no longer holds must leave the
                // parked total.
                let parked = lane.parked.is_some();
                inner.len -= gone.len();
                if parked {
                    inner.parked_len = inner.parked_len.saturating_sub(gone.len());
                }
                removed.extend(gone.into_values());
            }
        }
        if let Some((_, taken)) = inner.last_build.as_mut()
            && !taken.is_empty() {
                let (mined, kept): (Vec<_>, Vec<_>) = std::mem::take(taken)
                    .into_iter()
                    .partition(|t| highest.get(&t.sender()).is_some_and(|m| t.nonce() <= *m));
                *taken = kept;
                removed.extend(mined);
            }
        removed
    }

    /// Keeps the transactions an own block took out of the queue until the
    /// chain settles that height; see `Inner::held`.
    pub fn hold_own_block(&self, number: u64, hash: B256, transactions: Vec<Arc<ValidPoolTransaction<T>>>)
    where
        T: 'static,
    {
        self.hold_own_block_timed(number, hash, transactions);
    }

    /// Names `hash` as the block the last whole hand-off forgot the take of
    /// -- what a plan prepared ahead of the next build is accepted against
    /// (`Inner::handed`). [`Self::hold_own_block`] does the same first
    /// thing; a hand-off that signals the next build before holding the
    /// block (`N42_HANDOFF_DONE_FIRST`) calls this before the signal, so the
    /// next build's selector sees the same `handed` it saw before.
    pub fn mark_handed_block(&self, hash: B256) {
        let mut inner = self.lock_inner_quiet();
        Self::mark_handed_in(&mut inner, hash);
    }

    const fn mark_handed_in(inner: &mut Inner<T>, hash: B256) {
        let build = inner.builds;
        if let Some(handed) = inner.handed.as_mut()
            && handed.build == build
            && handed.block.is_none()
        {
            handed.block = Some(hash);
        }
    }

    /// [`Self::hold_own_block`], saying where its time went
    /// ([`HoldTimes`]). With `N42_HANDOFF_DONE_FIRST` ([`handoff_done_first`])
    /// an evicted block's drop accounting is one folded add per block
    /// instead of a call per transaction under the lock, and its
    /// transactions are freed on the queue's freeing thread; the resulting
    /// state (counts, samples, held blocks) is the same.
    pub fn hold_own_block_timed(
        &self,
        number: u64,
        hash: B256,
        transactions: Vec<Arc<ValidPoolTransaction<T>>>,
    ) -> HoldTimes
    where
        T: 'static,
    {
        self.hold_own_block_with(number, hash, transactions, handoff_done_first())
    }

    fn hold_own_block_with(
        &self,
        number: u64,
        hash: B256,
        transactions: Vec<Arc<ValidPoolTransaction<T>>>,
        lean: bool,
    ) -> HoldTimes
    where
        T: 'static,
    {
        let mut times = HoldTimes::default();
        if transactions.is_empty() {
            return times;
        }
        let at = std::time::Instant::now();
        let held_blocks = own_hold_blocks();
        // Freed after the lock: an evicted block is 200,000 `Arc`s.
        let mut evicted_all: Vec<Vec<Arc<ValidPoolTransaction<T>>>> = Vec::new();
        let mut inner = self.lock_inner_quiet();
        // The block a whole hand-off just forgot the take of: what a plan
        // prepared ahead of the next build is accepted against.
        Self::mark_handed_in(&mut inner, hash);
        while inner.held.len() >= held_blocks {
            let Some((evicted, _, gone)) = inner.held.pop_front() else { break };
            // Nothing else holds these: the block they were taken for was
            // never settled, so this is a hole in every lane they came
            // from. Said out loud rather than counted alone.
            if lean {
                inner.dropped_many(Dropped::HeldEvicted, gone.iter().map(|valid| (valid.sender(), valid.nonce())));
            } else {
                for valid in &gone {
                    inner.dropped(Dropped::HeldEvicted, valid.sender(), valid.nonce());
                }
            }
            tracing::warn!(
                target: "n42.tx_queue",
                number = evicted,
                txs = gone.len(),
                holding = number,
                bound = held_blocks,
                "an own block was still held when the bound was reached; its transactions are lost to the queue"
            );
            times.evicted += gone.len();
            evicted_all.push(gone);
        }
        inner.held.push_back((number, hash, transactions));
        drop(inner);
        // The road's clock: with `N42_ROAD_TAKEN_BOUND=1` the taken frames
        // the hold window has passed are forgotten here (`Road::note_hold`).
        let bounded = self.road.note_hold(held_blocks);
        let freed = std::time::Instant::now();
        if lean && !bounded.is_empty() {
            free_off_path_or_spill(Box::new(bounded));
        } else {
            drop(bounded);
        }
        if lean && !evicted_all.is_empty() {
            free_off_path_or_spill(Box::new(evicted_all));
        } else {
            drop(evicted_all);
        }
        times.evict_free_us = freed.elapsed().as_micros() as u64;
        times.hold_us = at.elapsed().as_micros() as u64;
        times
    }

    /// The chain committed `hash` at `number`: an own block held at that
    /// height is settled -- dropped if it is that block, otherwise its
    /// transactions that the committed block does not carry (`carried`
    /// says which (sender, nonce) it does) go back to the lanes. Returns how
    /// many went back. Heights the chain has passed are dropped too.
    pub fn settle_own_block(&self, number: u64, hash: B256, carried: impl Fn(&Address, u64) -> bool) -> usize {
        // The settled block, 300,000 `Arc`s, is freed here: after the lock.
        self.settle_own_block_taking(number, hash, carried).0
    }

    /// [`Self::settle_own_block`], handing back the settled block's
    /// transactions for the caller to free without the lock.
    fn settle_own_block_taking(
        &self,
        number: u64,
        hash: B256,
        carried: impl Fn(&Address, u64) -> bool,
    ) -> (usize, Vec<Arc<ValidPoolTransaction<T>>>) {
        let mut settled = Vec::new();
        // Quiet: only a give-back below moves the lanes, and raises the
        // generation itself.
        let mut inner = self.lock_inner_quiet();
        if inner.held.is_empty() {
            return (0, settled);
        }
        let mut back = Vec::new();
        let mut kept = VecDeque::with_capacity(inner.held.len());
        let mut behind: Vec<(u64, Vec<Arc<ValidPoolTransaction<T>>>)> = Vec::new();
        for (held_number, held_hash, transactions) in std::mem::take(&mut inner.held) {
            if held_number == number && held_hash != hash {
                back.extend(transactions.into_iter().filter(|t| !carried(&t.sender(), t.nonce())));
            } else if held_number > number {
                kept.push_back((held_number, held_hash, transactions));
            } else if held_number < number {
                // A height the chain has passed with this block still held:
                // the pruner should have settled it at its own height, so
                // this is a hole and not housekeeping.
                behind.push((held_number, transactions));
            } else {
                // The same hash at this height: settled, and mined.
                settled = transactions;
            }
        }
        inner.held = kept;
        for (held_number, gone) in behind {
            for valid in &gone {
                inner.dropped(Dropped::HeldBehind, valid.sender(), valid.nonce());
            }
            tracing::warn!(
                target: "n42.tx_queue",
                number = held_number,
                txs = gone.len(),
                settling = number,
                "an own block was still held at a height the chain had passed; its transactions are lost to the queue"
            );
        }
        if back.is_empty() {
            return (0, settled);
        }
        inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
        // Through the reverted door, which lowers the senders' watermarks
        // first.
        //
        // This block of ours was never committed, so nothing it carried was
        // ever mined -- but a build of ours may already have said otherwise:
        // a build standing on it refuses a re-offered (sender, nonce) it
        // carries as "the chain is past this", and `mark_invalid` raises the
        // lane's watermark on that verdict (round 44, and it has to: without
        // it a mined transaction is re-offered to every build for the rest
        // of the leg). When the height then goes to another block, the
        // give-back meets that watermark and the nonce is filtered out for
        // good -- in neither the queue nor a block, and every later nonce of
        // that sender unusable behind the hole. The canonical prune for the
        // committed block runs immediately after this and re-raises each
        // watermark from what the chain actually mined, so lowering it here
        // cannot re-admit anything the chain holds.
        (inner.give_back_unmined(back).offered, settled)
    }

    /// A build is starting at height `number`: every own block held at that
    /// height or above stands on a branch this build replaces, so its
    /// transactions go back to the lanes now instead of when the chain
    /// settles the height ([`release_replaced_own_blocks`]). Returns how many
    /// were offered again; a released block is gone from the holds, so the
    /// settle of its height later gives nothing back a second time.
    ///
    /// Only the build-side watermark is lowered for them: a nonce a canonical
    /// block mined stays filtered, so a release can never re-admit what the
    /// chain holds. If the released block is committed after all, the
    /// canonical prune removes its transactions from the lanes as for any
    /// foreign block.
    pub fn release_own_blocks_from(&self, number: u64) -> usize {
        self.release_held_where(|held_number, _| held_number >= number)
    }

    /// A build is starting at height `number` on `parent`: what
    /// [`Self::release_own_blocks_from`] releases, and also an own block held
    /// at `number - 1` under another hash than `parent` -- a sibling of the
    /// parent this build stands on, so a block this build's branch replaces.
    ///
    /// That second rule is the first tenure handover's case (loop351 leg Ttb,
    /// block 1024): the old leader's two-ahead build of 1025 on its sealed
    /// 1024 holds 1024's transactions in its hand-off, and with small warm-up
    /// blocks that hold can land after the new leader's replacement 1024 has
    /// already started (and checked the holds at 1024, finding none). The
    /// replacement's successor at 1025, on the replacement, then finds the
    /// orphan held at 1024 under another hash and gives it back, before the
    /// chain settles the height. The parent itself held at `number - 1` (the
    /// ordinary two-ahead hold) is kept for the settle.
    pub fn release_own_blocks_for_build(&self, number: u64, parent: B256) -> usize {
        self.release_held_where(|held_number, held_hash| {
            held_number >= number || (held_number + 1 == number && held_hash != parent)
        })
    }

    fn release_held_where(&self, replaced: impl Fn(u64, B256) -> bool) -> usize {
        let mut inner = self.lock_inner_quiet();
        if !inner.held.iter().any(|(held_number, held_hash, _)| replaced(*held_number, *held_hash)) {
            return 0;
        }
        let mut back = Vec::new();
        let mut kept = VecDeque::with_capacity(inner.held.len());
        for (held_number, held_hash, transactions) in std::mem::take(&mut inner.held) {
            if replaced(held_number, held_hash) {
                back.extend(transactions);
            } else {
                kept.push_back((held_number, held_hash, transactions));
            }
        }
        inner.held = kept;
        if back.is_empty() {
            return 0;
        }
        inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
        for valid in &back {
            if let Some(lane) = inner.lanes.get_mut(&valid.sender()) {
                lane.unmine_unconfirmed(valid.nonce());
            }
        }
        inner.give_back(back).offered
    }

    /// Forgets the transactions the build on `parent` took that a block has
    /// now mined -- those at or below each sender's mined nonce -- and hands
    /// them back to the caller to drop off the calling path (freeing 163,000
    /// of them is 20-40 ms; this is the leader's own-import path, right
    /// before its next build starts). What the build took but did not
    /// mine -- the puller's batches in flight when the block filled -- stays
    /// taken, for the next build's give-back. The lanes are not touched:
    /// the canonical pruner cleans them later, off this path.
    pub fn forget_mined(
        &self,
        parent: B256,
        mined: impl IntoIterator<Item = (Address, u64)>,
    ) -> Vec<Arc<ValidPoolTransaction<T>>> {
        self.forget_mined_timed(parent, mined).0
    }

    /// [`Self::forget_mined`], saying where its time went: the fold of the
    /// block's nonces (outside the lock), the waits for the lock, and the
    /// partition of the taken list under it -- whether a slow hand-off is
    /// the walk or the lock.
    pub fn forget_mined_timed(
        &self,
        parent: B256,
        mined: impl IntoIterator<Item = (Address, u64)>,
    ) -> (Vec<Arc<ValidPoolTransaction<T>>>, ForgetTimes) {
        let mut times = ForgetTimes::default();
        // The hand-off calls this after build-on-seal already has: the build
        // then stands on another parent and there is nothing to forget. Look
        // before folding a block's nonces (a 163,000-entry map), and fold
        // outside the lock the puller needs.
        {
            let at = std::time::Instant::now();
            let inner = self.lock_inner();
            times.lock_us += at.elapsed().as_micros() as u64;
            match inner.last_build.as_ref() {
                Some((built_on, taken)) if *built_on == parent && !taken.is_empty() => {}
                _ => return (Vec::new(), times),
            }
        }
        let at = std::time::Instant::now();
        let mut highest: AddressHashMap<u64> = AddressHashMap::default();
        for (sender, nonce) in mined {
            let entry = highest.entry(sender).or_insert(nonce);
            *entry = (*entry).max(nonce);
        }
        times.fold_us = at.elapsed().as_micros() as u64;
        if self.offlock() {
            let Some((all, build)) = self.take_out_taken(parent, &mut times) else { return (Vec::new(), times) };
            let at = std::time::Instant::now();
            let (mined, kept): (Vec<_>, Vec<_>) =
                all.into_iter().partition(|t| highest.get(&t.sender()).is_some_and(|nonce| t.nonce() <= *nonce));
            times.partition_us = at.elapsed().as_micros() as u64;
            self.put_back_kept(parent, build, kept, !mined.is_empty(), &mut times);
            return (mined, times);
        }
        let at = std::time::Instant::now();
        let mut inner = self.lock_inner();
        times.lock_us += at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        let Some((built_on, taken)) = inner.last_build.as_mut() else { return (Vec::new(), times) };
        if *built_on != parent || taken.is_empty() {
            return (Vec::new(), times);
        }
        let (mined, kept): (Vec<_>, Vec<_>) = std::mem::take(taken)
            .into_iter()
            .partition(|t| highest.get(&t.sender()).is_some_and(|nonce| t.nonce() <= *nonce));
        let whole = kept.is_empty() && !mined.is_empty();
        *taken = kept;
        if whole {
            let build = inner.builds;
            inner.handed = Some(Handed { build, block: None });
        }
        times.partition_us = at.elapsed().as_micros() as u64;
        (mined, times)
    }

    /// [`Self::forget_mined_timed`] with the fold of the block's nonces and
    /// the partition of the taken list run on a small pool of the queue's
    /// own (plan v6, the seal gap's first term; `N42_BUILD_START_ASYNC=1` in
    /// the node). A chained build's first pull waits for this hand-off: at a
    /// full block its fold (7 ms) and partition (12 ms, under the lock) were
    /// all of the 19-21 ms before the build's parallel step (loop239,
    /// `queue_ms` against `par_start_ms`), a serial walk over 163,000 cold
    /// transactions. The block's `(sender, nonce)` pairs are read by index
    /// (`mined_at(i)` for `i < len`), so those reads spread over the pool too.
    ///
    /// The pool is the queue's alone -- nothing on it ever takes the queue's
    /// lock -- so the partition can run under the lock without a worker
    /// waiting on it. The result is the serial one's: the same mined and
    /// kept transactions in the same order (rayon's partition keeps it). A
    /// pool that could not be built falls back to the serial walk.
    pub fn forget_mined_parallel<F>(
        &self,
        parent: B256,
        len: usize,
        mined_at: F,
    ) -> (Vec<Arc<ValidPoolTransaction<T>>>, ForgetTimes)
    where
        T: Send + Sync,
        F: Fn(usize) -> (Address, u64) + Sync + Send,
    {
        use rayon::prelude::*;
        let Some(pool) = forget_pool() else {
            return self.forget_mined_timed(parent, (0..len).map(&mined_at));
        };
        let mut times = ForgetTimes::default();
        if self.offlock() {
            return self.forget_mined_parallel_offlock(pool, parent, len, mined_at, times);
        }
        {
            let at = std::time::Instant::now();
            let mut inner = self.lock_inner();
            times.lock_us += at.elapsed().as_micros() as u64;
            let Some((built_on, taken)) = inner.last_build.as_mut() else { return (Vec::new(), times) };
            if *built_on != parent || taken.is_empty() {
                return (Vec::new(), times);
            }
            // The common case on a leader: the build took exactly the block
            // it sealed, in body order (a frame build of a full block). Then
            // every taken transaction's own (sender, nonce) is in the block,
            // so the partition below would call every one of them mined, in
            // order, and keep nothing: one parallel pass comparing the two
            // lists position by position decides that, instead of folding
            // 163,000 pairs into a map and then partitioning the list
            // (docs/BREAKTHROUGH_DESIGN.md 10.32, `start_handoff_ms`).
            times.taken_len = taken.len();
            times.first_miss = usize::MAX;
            if taken.len() == len {
                let at = std::time::Instant::now();
                let list: &[Arc<ValidPoolTransaction<T>>] = taken;
                let miss = pool.install(|| {
                    list.par_iter()
                        .with_min_len(1024)
                        .enumerate()
                        .position_first(|(i, t)| mined_at(i) != (t.sender(), t.nonce()))
                });
                times.partition_us = at.elapsed().as_micros() as u64;
                times.first_miss = miss.unwrap_or(usize::MAX);
                if miss.is_none() {
                    times.whole = true;
                    let whole = std::mem::take(taken);
                    let build = inner.builds;
                    inner.handed = Some(Handed { build, block: None });
                    return (whole, times);
                }
            }
        }
        let at = std::time::Instant::now();
        let fold_one = |mut highest: AddressHashMap<u64>, (sender, nonce): (Address, u64)| {
            let entry = highest.entry(sender).or_insert(nonce);
            *entry = (*entry).max(nonce);
            highest
        };
        let highest: AddressHashMap<u64> = pool.install(|| {
            (0..len)
                .into_par_iter()
                .map(&mined_at)
                .fold(AddressHashMap::default, fold_one)
                .reduce(AddressHashMap::default, |a, b| {
                    let (big, small) = if a.len() >= b.len() { (a, b) } else { (b, a) };
                    small.into_iter().fold(big, fold_one)
                })
        });
        times.fold_us = at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        let mut inner = self.lock_inner();
        times.lock_us += at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        let Some((built_on, taken)) = inner.last_build.as_mut() else { return (Vec::new(), times) };
        if *built_on != parent || taken.is_empty() {
            return (Vec::new(), times);
        }
        let all = std::mem::take(taken);
        let (mined, kept): (Vec<_>, Vec<_>) = pool.install(|| {
            all.into_par_iter().partition(|t| highest.get(&t.sender()).is_some_and(|nonce| t.nonce() <= *nonce))
        });
        let whole = kept.is_empty() && !mined.is_empty();
        *taken = kept;
        if whole {
            let build = inner.builds;
            inner.handed = Some(Handed { build, block: None });
        }
        times.partition_us = at.elapsed().as_micros() as u64;
        (mined, times)
    }

    /// [`Self::forget_mined_parallel`] with the taken list out of the lanes'
    /// lock while it is compared and partitioned (`N42_QUEUE_OFFLOCK`): one
    /// short hold takes it out ([`Self::take_out_taken`]), the comparison
    /// with the body, the fold and the partition run on the queue's pool
    /// with no lock held, and a second short hold puts the kept part back
    /// ([`Self::put_back_kept`]). The result is the one-hold path's.
    fn forget_mined_parallel_offlock<F>(
        &self,
        pool: &rayon::ThreadPool,
        parent: B256,
        len: usize,
        mined_at: F,
        mut times: ForgetTimes,
    ) -> (Vec<Arc<ValidPoolTransaction<T>>>, ForgetTimes)
    where
        T: Send + Sync,
        F: Fn(usize) -> (Address, u64) + Sync + Send,
    {
        use rayon::prelude::*;
        let Some((all, build)) = self.take_out_taken(parent, &mut times) else { return (Vec::new(), times) };
        times.taken_len = all.len();
        times.first_miss = usize::MAX;
        if all.len() == len {
            let at = std::time::Instant::now();
            let list: &[Arc<ValidPoolTransaction<T>>] = &all;
            let miss = pool.install(|| {
                list.par_iter().with_min_len(1024).enumerate().position_first(|(i, t)| mined_at(i) != (t.sender(), t.nonce()))
            });
            times.partition_us = at.elapsed().as_micros() as u64;
            times.first_miss = miss.unwrap_or(usize::MAX);
            if miss.is_none() {
                times.whole = true;
                self.put_back_kept(parent, build, Vec::new(), true, &mut times);
                return (all, times);
            }
        }
        let at = std::time::Instant::now();
        let fold_one = |mut highest: AddressHashMap<u64>, (sender, nonce): (Address, u64)| {
            let entry = highest.entry(sender).or_insert(nonce);
            *entry = (*entry).max(nonce);
            highest
        };
        let highest: AddressHashMap<u64> = pool.install(|| {
            (0..len).into_par_iter().map(&mined_at).fold(AddressHashMap::default, fold_one).reduce(
                AddressHashMap::default,
                |a, b| {
                    let (big, small) = if a.len() >= b.len() { (a, b) } else { (b, a) };
                    small.into_iter().fold(big, fold_one)
                },
            )
        });
        times.fold_us = at.elapsed().as_micros() as u64;
        let at = std::time::Instant::now();
        let (mined, kept): (Vec<_>, Vec<_>) = pool.install(|| {
            all.into_par_iter().partition(|t| highest.get(&t.sender()).is_some_and(|nonce| t.nonce() <= *nonce))
        });
        times.partition_us = at.elapsed().as_micros() as u64;
        self.put_back_kept(parent, build, kept, !mined.is_empty(), &mut times);
        (mined, times)
    }

    /// The first hold of an off-lock hand-off: the build on `parent`'s
    /// taken list, taken out whole, with the build counter it belongs to;
    /// `None` when the last build is not on `parent` or took nothing.
    fn take_out_taken(&self, parent: B256, times: &mut ForgetTimes) -> Option<(Vec<Arc<ValidPoolTransaction<T>>>, u64)> {
        let at = std::time::Instant::now();
        let mut inner = self.lock_inner_quiet();
        times.lock_us += at.elapsed().as_micros() as u64;
        let build = inner.builds;
        let (built_on, taken) = inner.last_build.as_mut()?;
        if *built_on != parent || taken.is_empty() {
            return None;
        }
        Some((std::mem::take(taken), build))
    }

    /// The second hold of an off-lock hand-off: what the block did not
    /// mine goes back to the front of the build's taken list (ahead of
    /// anything a settle added meanwhile), and a whole take (`mined_any`
    /// with nothing kept) marks the hand-off for a prepared plan -- if that
    /// build is still the last one. If another build began in between, its
    /// opening found the list empty, so the kept part is given back to the
    /// lanes here, as that opening would have (minus what the chain has
    /// mined meanwhile).
    fn put_back_kept(
        &self,
        parent: B256,
        build: u64,
        kept: Vec<Arc<ValidPoolTransaction<T>>>,
        mined_any: bool,
        times: &mut ForgetTimes,
    ) {
        let at = std::time::Instant::now();
        let mut inner = self.lock_inner_quiet();
        times.lock_us += at.elapsed().as_micros() as u64;
        let whole = kept.is_empty() && mined_any;
        let current = inner.builds == build;
        match inner.last_build.as_mut() {
            Some((built_on, taken)) if current && *built_on == parent => {
                if !kept.is_empty() {
                    let added = std::mem::replace(taken, kept);
                    taken.extend(added);
                }
                if whole {
                    inner.handed = Some(Handed { build, block: None });
                }
            }
            _ => {
                if !kept.is_empty() {
                    inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
                    inner.give_back(kept);
                }
            }
        }
    }

    /// Moves what the inbox holds into the lanes now. The builder does this
    /// on its own pulls otherwise, and at the bench tier that is ~0.7 us a
    /// transaction of a full block's build (118 ms of 440, round 38) spent
    /// inserting arrivals rather than building; a task calling this every
    /// few milliseconds (`N42_TX_QUEUE_DRAINER=1`) takes it off the builder.
    ///
    /// With `N42_TX_QUEUE_DRAIN_CHUNK=<n>` the lanes' lock is held for at
    /// most `n` transactions at a time ([`Self::drain_chunked`]); the result
    /// is the one-hold drain's.
    ///
    /// Under `N42_QUEUE_OFFLOCK` the drain is always sliced
    /// ([`Self::drain_sliced`]: [`DRAINER_SLICE`] unless the chunk says
    /// otherwise), and with a dedicated drainer running it also finishes
    /// the remainder the block path's bounded holds left
    /// ([`Self::drain_inbox_block`]).
    pub fn drain_now(&self) {
        use std::sync::atomic::Ordering;
        if self.offlock() {
            if self.staged.load(Ordering::Acquire) == 0
                && self.frames_staged.load(Ordering::Acquire) == 0
                && !self.bounded_drains()
            {
                return;
            }
            let chunk = self.drain_chunk.load(Ordering::Relaxed);
            self.drain_sliced(if chunk > 0 { chunk } else { DRAINER_SLICE }, DRAINER_MAX_HOLDS);
            return;
        }
        if self.staged.load(Ordering::Acquire) == 0 {
            return;
        }
        let chunk = self.drain_chunk.load(Ordering::Relaxed);
        if chunk > 0 {
            self.drain_chunked(chunk, usize::MAX);
            return;
        }
        let mut inner = self.lock_inner_unsettled();
        self.drain_inbox(&mut inner);
    }

    /// [`Self::drain_now`] in bounded holds (`docs/SHARED_EXECUTION_SCOPE.md`
    /// 12): at 3M transactions a second the one-hold drain moved ~70,000 a
    /// call, 4-5 ms mean and 25-35 ms at worst, and was the lanes' longest
    /// holder on every leg of loop338.
    ///
    /// The inbox and the frame inbox are taken without the lanes' lock (the
    /// batch is counted in `in_hand` meanwhile, so the gate never misses
    /// it), handed to `Inner::pending_drain` under the lock, and inserted
    /// `chunk` at a time, the lock released between chunks. The insert is
    /// the one-hold drain's, transaction by transaction in inbox order
    /// (`Inner::insert_keyed`), and the frames are indexed in the hold that
    /// inserts the last transaction. Whoever else drains while a remainder
    /// is pending finishes it first ([`Self::drain_inbox`]), so the lanes
    /// see the inbox's order whoever moves it; a lock holder that does not
    /// drain (an untake, a give-back) sees a prefix of the batch queued,
    /// which is what it would have seen had the batch arrived in two drains.
    ///
    /// Stops after `max_holds` holds (a test's way to leave a remainder
    /// pending); returns how many transactions each hold moved.
    fn drain_chunked(&self, chunk: usize, max_holds: usize) -> Vec<u64> {
        use std::sync::atomic::Ordering;
        if self.drain_runs_on() {
            return self.drain_grouped(chunk, max_holds, false);
        }
        // Lowered when the batch is in `Inner::pending_frames` (after the
        // first hold) or on any other way out of this function.
        let mut frames_guard = None;
        let frames = if self.frames_staged.load(Ordering::Acquire) != 0 {
            let mut noted = self.frame_inbox.lock();
            let frames = std::mem::take(&mut *noted);
            // In hand before out of `frames_staged`, as for `in_hand`.
            frames_guard = Some(InHandGuard::raise(&self.frames_in_hand, frames.len()));
            self.frames_staged.fetch_sub(frames.len(), Ordering::AcqRel);
            frames
        } else {
            Vec::new()
        };
        let batch = {
            let mut inbox = self.inbox.lock();
            let batch = std::mem::take(&mut *inbox);
            // In hand before out of `staged`: a gate reading both in that
            // order never misses the batch (counted twice for a moment).
            self.in_hand.fetch_add(batch.len(), Ordering::AcqRel);
            self.staged.fetch_sub(batch.len(), Ordering::AcqRel);
            batch
        };
        let total = batch.len();
        let (mut batch, mut frames) = (Some(batch), Some(frames));
        let c = &LOCK_COUNTERS;
        let mut first = true;
        let mut holds = Vec::new();
        loop {
            let at;
            let moved;
            let done;
            {
                let mut inner = self.lock_inner_unsettled();
                at = std::time::Instant::now();
                if let (Some(batch), Some(frames)) = (batch.take(), frames.take()) {
                    inner.push_pending(batch, frames);
                }
                moved = inner.drain_pending(chunk) as u64;
                done = inner.pending_drain.is_empty() && inner.pending_frames.is_empty();
            }
            let took = at.elapsed().as_nanos() as u64;
            if first {
                // After the release that put the batch in the mirror.
                self.in_hand.fetch_sub(total, Ordering::AcqRel);
                // The frames are in `pending_frames` now.
                drop(frames_guard.take());
                first = false;
            }
            if moved > 0 {
                c.drains.fetch_add(1, Ordering::Relaxed);
                c.drain_chunks.fetch_add(1, Ordering::Relaxed);
                c.drain_txs.fetch_add(moved, Ordering::Relaxed);
                c.drain_ns.fetch_add(took, Ordering::Relaxed);
                raise_max(&c.drain_max_ns, took);
                raise_max(&c.drain_chunk_max_txs, moved);
            }
            holds.push(moved);
            if done || moved == 0 || holds.len() >= max_holds {
                break;
            }
        }
        holds
    }

    /// [`Self::drain_chunked`] and [`Self::drain_sliced`] under
    /// `N42_TX_QUEUE_DRAIN_RUNS`: the frame inbox and the inbox are taken
    /// off the lanes' lock (counted in `frames_in_hand` / `in_hand`, the
    /// drain gate held so no other drain takes newer arrivals meanwhile),
    /// cut into slices of `slice` transactions in inbox order and each slice
    /// grouped by sender there ([`group_runs`]). The first hold puts the
    /// grouped slices (and the frames, marked at the batch's end as in the
    /// one-hold drain) in the remainder; each hold inserts at most one slice,
    /// run by run ([`Inner::insert_run_slice`]), the lock released and the
    /// thread yielding between holds. Whoever else drains meanwhile finishes
    /// the remainder in order, a grouped slice only whole.
    ///
    /// With `again` (the sliced drainer) the inbox is taken again while it
    /// holds anything and fewer than `max_holds` holds were made. Returns
    /// how many transactions each hold moved.
    fn drain_grouped(&self, slice: usize, max_holds: usize, again: bool) -> Vec<u64> {
        use std::sync::atomic::Ordering;
        let slice = slice.max(1);
        let c = &LOCK_COUNTERS;
        let mut holds = Vec::new();
        loop {
            let gate = self.drain_gate.lock();
            let mut frames_guard = None;
            let frames = if self.frames_staged.load(Ordering::Acquire) != 0 {
                let mut noted = self.frame_inbox.lock();
                let frames = std::mem::take(&mut *noted);
                frames_guard = Some(InHandGuard::raise(&self.frames_in_hand, frames.len()));
                self.frames_staged.fetch_sub(frames.len(), Ordering::AcqRel);
                frames
            } else {
                Vec::new()
            };
            let batch = {
                let mut inbox = self.inbox.lock();
                let batch = std::mem::take(&mut *inbox);
                self.in_hand.fetch_add(batch.len(), Ordering::AcqRel);
                self.staged.fetch_sub(batch.len(), Ordering::AcqRel);
                batch
            };
            let total = batch.len();
            let grouped: Vec<RunSlice<T>> = if total == 0 {
                Vec::new()
            } else {
                let at = std::time::Instant::now();
                let mut grouped = Vec::with_capacity(total.div_ceil(slice));
                let mut rest = batch;
                while !rest.is_empty() {
                    let tail = if rest.len() > slice { rest.split_off(slice) } else { Vec::new() };
                    grouped.push(group_runs(rest));
                    rest = tail;
                }
                c.drain_group_ns.fetch_add(at.elapsed().as_nanos() as u64, Ordering::Relaxed);
                grouped
            };
            let (mut grouped, mut frames) = (Some(grouped), Some(frames));
            let mut gate = Some(gate);
            loop {
                let at;
                let moved;
                let done;
                {
                    let mut inner = self.lock_inner_unsettled();
                    at = std::time::Instant::now();
                    if let (Some(grouped), Some(frames)) = (grouped.take(), frames.take()) {
                        inner.push_runs(grouped, frames);
                    }
                    moved = inner.drain_pending(slice) as u64;
                    done = inner.pending_drain.is_empty() && inner.pending_frames.is_empty();
                }
                let took = at.elapsed().as_nanos() as u64;
                if gate.is_some() {
                    // After the release that put the batch in the mirror.
                    self.in_hand.fetch_sub(total, Ordering::AcqRel);
                    drop(frames_guard.take());
                    drop(gate.take());
                }
                if moved > 0 {
                    c.drains.fetch_add(1, Ordering::Relaxed);
                    c.drain_chunks.fetch_add(1, Ordering::Relaxed);
                    c.drain_txs.fetch_add(moved, Ordering::Relaxed);
                    c.drain_ns.fetch_add(took, Ordering::Relaxed);
                    raise_max(&c.drain_max_ns, took);
                    raise_max(&c.drain_chunk_max_txs, moved);
                }
                holds.push(moved);
                if done || moved == 0 || holds.len() >= max_holds {
                    break;
                }
                std::thread::yield_now();
            }
            let more = self.staged.load(Ordering::Acquire) != 0 || self.frames_staged.load(Ordering::Acquire) != 0;
            if !again || !more || holds.len() >= max_holds {
                return holds;
            }
            std::thread::yield_now();
        }
    }

    /// Test hook: frames held as a chunked drain holds them between the
    /// frame inbox and the lanes' lock, until the guard is dropped.
    #[cfg(test)]
    fn hold_frames_in_hand(&self, n: usize) -> InHandGuard<'_> {
        InHandGuard::raise(&self.frames_in_hand, n)
    }

    /// The drainer's drain under `N42_QUEUE_OFFLOCK`: holds of at most
    /// `slice` transactions each ([`Self::drain_inbox_upto`], the inbox
    /// taken into the remainder in every hold), the lock released and the
    /// thread yielding between them, until a hold leaves no remainder or
    /// `max_holds` were made. Without the frame build's noted takes applied
    /// ([`Self::lock_inner_unsettled`]). Returns how many holds it made.
    ///
    /// loop351 X8: the chunked drain took the inbox into the remainder and
    /// the block path's next hold -- the plan's, the snapshot's,
    /// `usable()`'s -- finished it in one go (668 drains per 5 s of 23,000
    /// transactions mean, 28.5 ms at worst): with those holds bounded the
    /// remainder is this drainer's alone.
    fn drain_sliced(&self, slice: usize, max_holds: usize) -> usize {
        use std::sync::atomic::Ordering;
        let slice = slice.max(1);
        if self.drain_runs_on() {
            return self.drain_grouped(slice, max_holds, true).len();
        }
        let mut holds = 0;
        loop {
            let (moved, left) = {
                let mut inner = self.lock_inner_unsettled();
                let moved = self.drain_inbox_upto(&mut inner, slice);
                (moved, !inner.pending_drain.is_empty() || !inner.pending_frames.is_empty())
            };
            holds += 1;
            if moved > 0 {
                let c = &LOCK_COUNTERS;
                c.drain_chunks.fetch_add(1, Ordering::Relaxed);
                raise_max(&c.drain_chunk_max_txs, moved as u64);
            }
            if !left || holds >= max_holds {
                return holds;
            }
            std::thread::yield_now();
        }
    }

    /// The dedicated drainer (`N42_TX_QUEUE_DRAINER` under
    /// `N42_QUEUE_OFFLOCK`): [`Self::drain_now`] every `tick`, or at once
    /// when a push takes the inbox past [`DRAINER_WAKE`]; never returns.
    /// Run it on a thread of its own. While it runs, the block path's holds
    /// drain only [`BLOCK_DRAIN_SLICE`] transactions each and leave the
    /// rest to it.
    pub fn run_drainer(&self, tick: std::time::Duration) {
        let never = std::sync::atomic::AtomicBool::new(false);
        self.run_drainer_until(tick, &never);
    }

    /// [`Self::run_drainer`] until `stop` is raised (checked every tick);
    /// the queue's holds drain everything again once it returns.
    pub fn run_drainer_until(&self, tick: std::time::Duration, stop: &std::sync::atomic::AtomicBool) {
        use std::sync::atomic::Ordering;
        self.drainer.running.store(true, Ordering::Relaxed);
        while !stop.load(Ordering::Relaxed) {
            {
                let mut woken = self.drainer.woken.lock();
                if !*woken {
                    let _ = self.drainer.wake.wait_for(&mut woken, tick);
                }
                *woken = false;
            }
            self.drain_now();
        }
        self.drainer.running.store(false, Ordering::Relaxed);
    }

    /// Whether this queue runs a dedicated drainer: what `bin/n42` asks
    /// before choosing [`Self::run_drainer`] over a ticking task. True
    /// under `N42_QUEUE_OFFLOCK`.
    pub fn wants_drainer_thread(&self) -> bool {
        self.offlock()
    }

    /// The transactions for a build on `parent`, as the pool's iterator would
    /// hand them. Taking returns what the previous build on the same parent
    /// took, first.
    pub fn best_for_build(&self, parent: B256) -> QueueBest<T> {
        self.best_walking(parent, true)
    }

    /// [`Self::best_for_build`] for a frame-mode build whose plan came back
    /// empty: the walk takes only what the lanes hold now. It never drains
    /// the inbox on a refill, and it ends as soon as frames are arriving, so
    /// a flood's first burst stays in the inbox for the next frame plan
    /// instead of being streamed into the walk and cut at the gas cap
    /// (`docs/STAGE_BR_ANALYSIS.md` Q1).
    pub fn best_for_walk(&self, parent: B256) -> QueueBest<T> {
        self.best_walking(parent, false)
    }

    fn best_walking(&self, parent: B256, drain: bool) -> QueueBest<T> {
        let mut garbage = PruneGarbage::default();
        {
            let mut inner = self.lock_inner();
            // A walk never takes the road's frames: they go to the lanes
            // first, so a node building without frames is not starved by a
            // road only a frame plan would take from.
            if inner.road_epoch != 0 && self.road.len_txs() != 0 {
                inner.road_flush(road::FlushReason::Walk);
            }
            // A build that walks the lanes cannot use a frame plan: it goes
            // back before the walk, so the walk sees its transactions.
            if inner.prepared.is_some() {
                self.drain_inbox_block(&mut inner);
                garbage.taken = inner.discard_prepared();
                note_ahead_discard(AheadDiscard::NotFrames);
            }
            self.begin_build(&mut inner, parent);
        }
        let _ = garbage.free();
        QueueBest {
            queue: self.clone(),
            skipped: AddressHashSet::default(),
            buffer: VecDeque::new(),
            batch: queue_batch(),
            frame_mode: false,
            frames_ended: false,
            segments: VecDeque::new(),
            prepared_body: None,
            drain,
            walk_cut_short: false,
            debt_sweep: false,
        }
    }

    /// The transactions for a frame build on `parent`
    /// (`docs/BREAKTHROUGH_DESIGN.md` step 1): whole frames in the order
    /// they arrived, each taken only if a build could take it whole right
    /// now and its every sender's run starts at that sender's lane head
    /// (after the frames before it in the plan were taken), until the
    /// transactions' gas limits reach `gas_limit`; the frame they run out
    /// in is cut to the prefix that fits, and the plan ends there.
    ///
    /// The frames are taken out of the lanes into the build's taken list at
    /// once, exactly as the walk takes a transaction, and handed out in
    /// plan order by the returned iterator, which offers nothing else: its
    /// first refusal ends it (a body with a hole in a frame is not
    /// frame-aligned), and what it has not handed out goes back when it is
    /// dropped, as the walk's buffer does. What it handed out and the build
    /// did not use goes back through the builder's refusals and the next
    /// build's give-back, as for the walk.
    pub fn frames_for_build(&self, parent: B256, gas_limit: u64) -> (QueueBest<T>, FramePlan) {
        let (best, plan, _) = self.frames_for_build_timed(parent, gas_limit);
        (best, plan)
    }

    /// [`Self::frames_for_build`], with where its time went
    /// ([`FrameSelectTimes`]).
    pub fn frames_for_build_timed(&self, parent: B256, gas_limit: u64) -> (QueueBest<T>, FramePlan, FrameSelectTimes) {
        let mode = if frame_select_parallel() { SelectMode::Parallel } else { SelectMode::Serial };
        self.frames_for_build_in(parent, gas_limit, mode)
    }

    fn frames_for_build_in(
        &self,
        parent: B256,
        gas_limit: u64,
        mode: SelectMode,
    ) -> (QueueBest<T>, FramePlan, FrameSelectTimes) {
        self.frames_for_build_ahead(parent, gas_limit, mode, plan_ahead())
    }

    /// [`Self::frames_for_build_in`], using the plan prepared for this build
    /// when [`Inner::prepared_verdict`] allows it (topped up when it holds
    /// less gas than this build has room for and its last frame is whole),
    /// and with `ahead` preparing the next build's plan right after this
    /// one, on the thread that applies this plan's takes
    /// (`N42_PLAN_AHEAD=1`, [`Prepared`]).
    fn frames_for_build_ahead(
        &self,
        parent: B256,
        gas_limit: u64,
        mode: SelectMode,
        ahead: bool,
    ) -> (QueueBest<T>, FramePlan, FrameSelectTimes) {
        // The block gas limit, for the road's refusal of frames above it.
        self.road.note_gas_limit(gas_limit);
        if mode == SelectMode::Parallel && self.plan_snapshot_on() {
            return self.frames_for_build_snapshot(parent, gas_limit, ahead);
        }
        let mut times = FrameSelectTimes::default();
        if ahead {
            (times.ahead_wait_us, times.ahead_wait_timeout) = self.wait_for_plan(gas_limit);
        }
        let mut garbage = PruneGarbage::default();
        let at = std::time::Instant::now();
        let mut prepared_body: Option<Arc<Mutex<BodySlot>>> = None;
        let mut stale_body: Option<Arc<Mutex<BodySlot>>> = None;
        let ((segments, plan, swept), mark) = {
            let mut inner = self.lock_inner();
            times.lock_us = at.elapsed().as_micros() as u64;
            inner.note_index(&mut times);
            let begin_at = std::time::Instant::now();
            // The inbox first: an arrival below a prepared plan's nonces must
            // be in its lane when the plan is judged.
            self.drain_inbox_block(&mut inner);
            let verdict = inner.prepared.as_ref().map(|prepared| inner.prepared_verdict(prepared, parent, gas_limit));
            let out = match (verdict, inner.prepared.take()) {
                (Some(Ok(())), Some(prepared)) => {
                    let Prepared { gas_used, cut, segments, plan, taken, made_at, prep_us, body, depth, .. } = prepared;
                    prepared_body = body;
                    times.ahead = 1;
                    times.ahead_depth = depth;
                    times.ahead_age_us = made_at.elapsed().as_micros() as u64;
                    times.ahead_prep_us = prep_us;
                    inner.open_build(parent, taken);
                    times.begin_us = begin_at.elapsed().as_micros() as u64;
                    let (mut segments, mut plan) = (segments, plan);
                    let room = gas_limit.saturating_sub(gas_used);
                    let topped_up = !cut && room >= MIN_FRAME_TX_GAS;
                    // `N42_PLAN_AHEAD_DEPTH=2`: the second plan was made on
                    // the lanes as this plan left them. Used whole, this
                    // build's take is that plan, so the second plan is the
                    // one the depth-1 path would prepare after this take:
                    // promoted. Topped up, this build takes frames from
                    // after this plan -- the second plan's -- so it goes
                    // back before the top-up plans.
                    if inner.prepared2.is_some() {
                        if topped_up {
                            garbage.taken = inner.discard_second(Ahead2Discard::FirstToppedUp);
                            times.ahead2 = 2;
                        } else if let Some(mut second) = inner.prepared2.take() {
                            second.after = inner.builds;
                            second.depth = 2;
                            inner.prepared = Some(second);
                            note_ahead2(Ahead2Discard::Promoted);
                            times.ahead2 = 1;
                        }
                    }
                    if topped_up {
                        // The plan ran out of frames, not of gas: what has
                        // arrived since tops it up, planned on the lanes as
                        // the plan left them.
                        let plan_at = std::time::Instant::now();
                        let mut more_times = FrameSelectTimes::default();
                        let (more, more_plan, _) = inner.plan_frames(room, &mut more_times, mode);
                        times.plan_us = plan_at.elapsed().as_micros() as u64;
                        times.ids_us = more_times.ids_us;
                        times.check_us = more_times.check_us;
                        times.settle_us = more_times.settle_us;
                        times.by_ref = more_times.by_ref;
                        times.slow = more_times.slow;
                        times.counted = more_times.counted;
                        if !more_plan.frames.is_empty() {
                            // A topped-up plan is not the one the body was
                            // made from. `N42_PLAN_AHEAD_ROAD_RETRY`: freed
                            // on a thread of its own, after the lock.
                            if self.plan_road_retry() {
                                stale_body = prepared_body.take();
                            } else {
                                let drop_at = std::time::Instant::now();
                                prepared_body = None;
                                times.ahead_body_drop_us = drop_at.elapsed().as_micros() as u64;
                            }
                            times.ahead = 2;
                            times.ahead_topup_txs = more_plan.tx_count();
                            segments.extend(more);
                            plan.frames.extend(more_plan.frames);
                            plan.parts.extend(more_plan.parts);
                        }
                        plan.skipped += more_plan.skipped;
                    }
                    (segments, plan, Vec::new())
                }
                (verdict, prepared) => {
                    if let Some(prepared) = prepared {
                        // Not usable: back to the lanes (minus what the
                        // chain mined) before this build plans afresh --
                        // the second plan standing on it first.
                        if inner.prepared2.is_some() {
                            times.ahead2 = 2;
                        }
                        inner.prepared = Some(prepared);
                        garbage.taken = inner.discard_prepared();
                        let reason = match verdict {
                            Some(Err(reason)) => reason,
                            _ => AheadDiscard::OtherBuild,
                        };
                        times.ahead_discard = Some(reason);
                        note_ahead_discard(reason);
                    }
                    // Never without the plan it stands on; if so, back too.
                    if inner.prepared2.is_some() {
                        times.ahead2 = 2;
                        garbage.taken.extend(inner.discard_second(Ahead2Discard::WithFirst));
                    }
                    self.begin_build(&mut inner, parent);
                    times.begin_us = begin_at.elapsed().as_micros() as u64;
                    let plan_at = std::time::Instant::now();
                    let (segments, plan, gas_left) = inner.plan_frames(gas_limit, &mut times, mode);
                    times.plan_us = plan_at.elapsed().as_micros() as u64;
                    // Nothing planned, nothing indexed or arriving into the
                    // index, and the road held up by lane debt only: the
                    // debt is taken as plain transactions
                    // ([`Inner::sweep_road_debt`]).
                    let swept = if plan.frames.is_empty()
                        && segments.is_empty()
                        && self.frames_in_hand.load(std::sync::atomic::Ordering::Acquire) == 0
                        && self.frames_staged.load(std::sync::atomic::Ordering::Acquire) == 0
                        && inner.road_debt_sweepable()
                    {
                        inner.sweep_road_debt(gas_left)
                    } else {
                        Vec::new()
                    };
                    (segments, plan, swept)
                }
            };
            // With `N42_QUEUE_OFFLOCK` the noted takes are grouped off the
            // lock by the thread below and applied in one short hold
            // ([`Self::settle_offlock`]), unless a lock settles them first.
            let mark = (self.offlock() && !inner.pending.is_empty()).then(|| SettleMark {
                build: inner.builds,
                count: inner.pending.len(),
                first: inner.pending[0].0,
                last: inner.pending[inner.pending.len() - 1].0,
            });
            (out, mark)
        };
        let _ = garbage.free();
        drop_body_off_thread(stale_body);
        self.finish_frame_build(segments, plan, swept, times, mark, prepared_body, gas_limit, mode, ahead)
    }

    /// The end of a frame build's selection, after its last hold: the noted
    /// takes handed to the settling thread (which, with `ahead`, then
    /// prepares the next build's plan), and the build's [`QueueBest`].
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)] // hot-path local; its type is kept inline
    fn finish_frame_build(
        &self,
        segments: Vec<(FrameTxs<T>, usize)>,
        plan: FramePlan,
        swept: Vec<Arc<ValidPoolTransaction<T>>>,
        times: FrameSelectTimes,
        mark: Option<SettleMark>,
        prepared_body: Option<Arc<Mutex<BodySlot>>>,
        gas_limit: u64,
        mode: SelectMode,
        ahead: bool,
    ) -> (QueueBest<T>, FramePlan, FrameSelectTimes) {
        // The takes the plan left noted leave the lanes on a thread of their
        // own, off the build's start; any lock before that applies them first.
        // With `ahead`, the same thread then prepares the next build's plan.
        if mode == SelectMode::Parallel || ahead {
            // Counted in flight before this build returns, so the next
            // build's start sees it whatever the thread's start delay.
            let continuous = ahead && self.plan_wait_ms() > 0;
            if continuous {
                self.ahead_wait.inflight.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            let queue = self.clone();
            // The noted takes are the plan's last segments, one each.
            let noted: Option<(SettleMark, Vec<(FrameTxs<T>, usize)>)> = mark.and_then(|mark| {
                let from = segments.len().checked_sub(mark.count)?;
                Some((mark, segments[from..].to_vec()))
            });
            // The take, for `N42_PLAN_AHEAD_BODY_DEFER_MS` (counted from
            // here, not from the settling thread's start).
            let taken_at = std::time::Instant::now();
            let spawned = std::thread::Builder::new().name("n42-frame-settle".to_owned()).spawn(move || {
                if let Some((mark, noted)) = noted {
                    queue.settle_offlock(mark, noted);
                }
                if continuous {
                    queue.prepare_continuously(gas_limit, mode, taken_at);
                    queue.ahead_wait.inflight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                    queue.ahead_wait.notify();
                } else if ahead {
                    queue.prepare_ahead_in(gas_limit, mode);
                } else {
                    drop(queue.lock_inner_quiet());
                }
            });
            if spawned.is_err() {
                if continuous {
                    self.ahead_wait.inflight.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
                if mode == SelectMode::Parallel {
                    drop(self.lock_inner_quiet());
                }
            }
        }
        if !swept.is_empty() {
            // A debt sweep: its transactions, already taken, handed out as
            // a walk's buffer is (a refusal skips the sender and gives its
            // rest back), and nothing after them -- the lanes are not
            // walked. The seal treats the body as a walked one.
            let best = QueueBest {
                queue: self.clone(),
                skipped: AddressHashSet::default(),
                buffer: swept.into(),
                batch: 1,
                frame_mode: false,
                frames_ended: false,
                segments: VecDeque::new(),
                prepared_body: None,
                drain: false,
                walk_cut_short: true,
                debt_sweep: true,
            };
            return (best, plan, times);
        }
        let best = QueueBest {
            queue: self.clone(),
            skipped: AddressHashSet::default(),
            buffer: VecDeque::new(),
            batch: 1,
            frame_mode: true,
            frames_ended: false,
            segments: segments.into_iter().map(|(txs, taken)| (txs, 0, taken)).collect(),
            prepared_body,
            drain: true,
            walk_cut_short: false,
            debt_sweep: false,
        };
        (best, plan, times)
    }

    /// [`Inner::settle`] of a frame build's noted takes with the grouping
    /// off the lanes' lock (`N42_QUEUE_OFFLOCK`): the taken list in plan
    /// order (the frames' own `Arc`s, which the planner checked are the
    /// lanes' entries) and each sender's run of nonces are made with no
    /// lock held, then applied as one split per sender in holds of at most
    /// [`OFFLOCK_SETTLE_SENDERS`] senders -- if the noted takes are still
    /// the ones `mark` names. Every hold of the lanes' lock but the
    /// drainer's settles them first, so if they are still noted, nothing but
    /// arrivals has touched the lanes since they were planned; if another
    /// hold settled them, there is nothing to do.
    ///
    /// The first hold checks the mark, moves the taken list to the build
    /// and leaves the runs in [`Inner::settling`]; each hold then splits a
    /// batch of them out. A run is one sender's whole take, so between
    /// holds a lane is either settled or untouched: the drainer inserts
    /// into either as it would before or after a one-hold settle (an
    /// arrival at a noted nonce of an untouched lane is the duplicate it is
    /// in the one-hold path, which has not settled it either), and any
    /// other hold finishes the rest first ([`Inner::settle`]). Every batch
    /// raises [`Inner::lanes_gen`], as the one hold did.
    fn settle_offlock(&self, mark: SettleMark, noted: Vec<(FrameTxs<T>, usize)>) {
        self.settle_offlock_in(mark, noted, OFFLOCK_SETTLE_SENDERS, usize::MAX);
    }

    /// [`Self::settle_offlock`] in holds of `batch` senders, stopping after
    /// `max_holds` holds (a test's way to leave runs in
    /// [`Inner::settling`]).
    fn settle_offlock_in(&self, mark: SettleMark, noted: Vec<(FrameTxs<T>, usize)>, batch: usize, max_holds: usize) {
        let count: usize = noted.iter().map(|(_, prefix)| *prefix).sum();
        let mut taken: Vec<Arc<ValidPoolTransaction<T>>> = Vec::with_capacity(count);
        for (txs, prefix) in &noted {
            taken.extend(txs.iter().take(*prefix).cloned());
        }
        drop(noted);
        let mut runs: AddressHashMap<(u64, u64)> = AddressHashMap::default();
        for t in &taken {
            let nonce = t.nonce();
            let run = runs.entry(t.sender()).or_insert((nonce, nonce));
            if run.1 != nonce {
                // Not one run a sender: the ordinary settle decides.
                return;
            }
            run.1 = nonce.saturating_add(1);
        }
        let mut runs: Vec<(Address, u64, u64)> = runs.into_iter().map(|(sender, (lo, hi))| (sender, lo, hi)).collect();
        let batch = batch.max(1);
        // The first batch is applied in the first hold, the rest go to
        // `settling` and are applied from its end.
        let first: Vec<(Address, u64, u64)> = runs.split_off(runs.len().saturating_sub(batch));
        let mut garbage = PruneGarbage::default();
        {
            let mut inner = self.lock_inner_unsettled();
            let current = inner.builds == mark.build
                && inner.settling.is_empty()
                && inner.pending.len() == mark.count
                && inner.pending.first().is_some_and(|(id, _)| *id == mark.first)
                && inner.pending.last().is_some_and(|(id, _)| *id == mark.last)
                && inner.pending.iter().map(|(_, prefix)| *prefix).sum::<usize>() == count;
            if !current {
                return;
            }
            let noted = std::mem::take(&mut inner.pending);
            for (id, prefix) in &noted {
                inner.frames.retire(id, *prefix);
            }
            inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
            inner.split_runs(&first, &mut garbage.lanes);
            inner.settling = runs;
            if let Some((_, list)) = inner.last_build.as_mut() {
                list.extend(taken);
            }
        }
        let _ = garbage.free();
        drop(first);
        self.settle_rest(batch, max_holds.saturating_sub(1));
    }

    /// The batches of a settle left in [`Inner::settling`], `batch` senders
    /// a hold, at most `max_holds` holds; stops when another hold has
    /// finished them.
    fn settle_rest(&self, batch: usize, max_holds: usize) {
        for _ in 0..max_holds {
            let mut garbage = PruneGarbage::default();
            {
                let mut inner = self.lock_inner_unsettled();
                if inner.settling.is_empty() {
                    return;
                }
                let from = inner.settling.len().saturating_sub(batch.max(1));
                let part = inner.settling.split_off(from);
                inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
                inner.split_runs(&part, &mut garbage.lanes);
            }
            let _ = garbage.free();
        }
    }

    /// The continuous preparation (`N42_PLAN_AHEAD_WAIT_MS`), run on the
    /// settling thread right after a frame build's take: prepares the next
    /// build's plan ([`Self::prepare_next_in`]); while there is none (the
    /// queue held no usable frame) plans again whenever a frame is indexed,
    /// and while it is short (its last frame not cut and room for a
    /// transaction left) tops it up in place with the frames indexed since
    /// ([`Self::top_up_prepared`]), until it is full, the next build begins
    /// (a plan made after that is stored as the one-shot preparation's
    /// would be), or [`AHEAD_LOOP_MAX`]. Every store or top-up wakes a build
    /// start waiting in [`Self::wait_for_plan`].
    fn prepare_continuously(&self, gas_limit: u64, mode: SelectMode, taken_at: std::time::Instant) {
        /// Restores this thread's [`DEFER_BODY`] when dropped, on an unwind
        /// too: the settling thread may outlive a panicking preparation (a
        /// test's thread, a caught panic), and a flag left set would store
        /// every later plan of that thread without a body.
        struct RestoreDeferBody(bool);
        impl Drop for RestoreDeferBody {
            fn drop(&mut self) {
                DEFER_BODY.with(|cell| cell.set(self.0));
            }
        }
        // `N42_PLAN_AHEAD_ROAD_RETRY`: the road's arrivals count as frames
        // arriving, and a short plan's body waits for the plan to fill.
        let road_retry = self.plan_road_retry();
        let defer = road_retry && self.ahead_hook.lock().is_some();
        let defer_for = std::time::Duration::from_millis(
            self.ahead_wait.body_defer_ms.load(std::sync::atomic::Ordering::Relaxed),
        );
        let _restore = RestoreDeferBody(DEFER_BODY.with(|cell| cell.replace(defer)));
        self.prepare_continuously_in(gas_limit, mode, road_retry, defer.then_some((taken_at, defer_for)));
    }

    /// [`Self::prepare_continuously`]; `defer_body` is the take's instant and
    /// how long after it a short plan's body waits for the plan to fill,
    /// `None` when the plans are stored with their bodies made at once.
    fn prepare_continuously_in(
        &self,
        gas_limit: u64,
        mode: SelectMode,
        road_retry: bool,
        defer_body: Option<(std::time::Instant, std::time::Duration)>,
    ) {
        enum Next {
            Prepare,
            TopUp,
            /// `N42_PLAN_AHEAD_DEPTH=2`: the plan is full, the second plan
            /// behind it not yet tried for this build.
            Second,
            Done,
        }
        let depth_two = self.plan_depth_two();
        let started = std::time::Instant::now();
        let (after, mut seen) = {
            let inner = self.lock_inner_quiet();
            (inner.builds, None::<(u64, u64)>)
        };
        // A plan stored with its body deferred: the waiting build start is
        // woken only after the next look has given a full plan its body's
        // slot, so a build that takes the plan gets the slot (and waits for
        // the body, `N42_PLAN_BODY_WAIT_US`) instead of a plan with none.
        let mut notify_due = false;
        loop {
            let (next, arrived, body_job) = {
                // The arrivals first: a frame is indexed by the drain that
                // moves its last transaction.
                let mut inner = self.lock_inner_quiet();
                self.drain_inbox_block(&mut inner);
                let next = if inner.builds == after {
                    match &inner.prepared {
                        None => Next::Prepare,
                        Some(p) if p.after == after && !p.full(gas_limit) => Next::TopUp,
                        Some(p)
                            if depth_two
                                && p.after == after
                                && inner.prepared2.is_none()
                                && inner.second_tried != after =>
                        {
                            Next::Second
                        }
                        Some(_) => Next::Done,
                    }
                } else {
                    Next::Done
                };
                // A deferred body is made once the plan is full, or for what
                // it holds once the deferral ran out.
                let body_job = match (defer_body, inner.builds == after, inner.prepared.as_mut()) {
                    (Some((taken_at, defer_for)), true, Some(p))
                        if p.after == after
                            && p.body.is_none()
                            && (p.full(gas_limit) || taken_at.elapsed() >= defer_for) =>
                    {
                        let slot = Arc::new(Mutex::new(BodySlot { deferred: true, ..BodySlot::default() }));
                        p.body = Some(Arc::clone(&slot));
                        Some((p.segments.clone(), p.plan.clone(), slot))
                    }
                    _ => None,
                };
                let arrived = (inner.frames.inserted, if road_retry { self.road_arrivals() } else { 0 });
                (next, arrived, body_job)
            };
            if std::mem::take(&mut notify_due) {
                self.ahead_wait.notify();
            }
            if body_job.is_some() {
                // The hook cloned out first: a guard temporary in the call's
                // arguments would hold the hook's lock while the body is
                // made, and a build start reading the hook would wait on it.
                let hook = self.ahead_hook.lock().clone();
                Self::run_body_hook(hook, body_job);
                // Looked at again at once: the plan may have been taken, or
                // still be short.
                continue;
            }
            match next {
                Next::Done => return,
                Next::Second => {
                    // Tried once for this build whatever it gives (a second
                    // plan is never topped up before its promotion).
                    self.prepare_second_in(gas_limit, mode);
                    continue;
                }
                // Planned again only when a frame arrived since the last try.
                _ if seen == Some(arrived) => {}
                Next::Prepare => {
                    seen = Some(arrived);
                    if self.prepare_next_in(gas_limit, mode) {
                        if defer_body.is_some() {
                            notify_due = true;
                            continue;
                        }
                        self.ahead_wait.notify();
                    }
                }
                Next::TopUp => {
                    seen = Some(arrived);
                    let (added, body_job) = self.top_up_prepared(gas_limit, mode, after, defer_body.is_some());
                    if added > 0 {
                        self.ahead_wait.notify();
                    }
                    if body_job.is_some() {
                        let hook = self.ahead_hook.lock().clone();
                        Self::run_body_hook(hook, body_job);
                        continue;
                    }
                }
            }
            if started.elapsed() >= AHEAD_LOOP_MAX {
                return;
            }
            std::thread::sleep(AHEAD_POLL);
        }
    }

    /// Tops up the stored prepared plan made after build `after`, in place,
    /// with the frames indexed since, planned on the lanes as the plan left
    /// them -- exactly the top-up a build makes of a short plan at its
    /// start ([`Self::frames_for_build_ahead`]), made ahead. The plan's
    /// body (`N42_PLAN_AHEAD_BODY`) is dropped: it was made from the plan
    /// before. With `defer_body` (the continuous preparation deferring the
    /// body of a short plan) a top-up that fills the plan gives it its
    /// body's slot under the same hold, so no build can take the full plan
    /// without it; the job comes back for the hook to run after the lock.
    /// Returns how many transactions it added, and that job.
    fn top_up_prepared(&self, gas_limit: u64, mode: SelectMode, after: u64, defer_body: bool) -> (usize, Option<BodyJob<T>>) {
        // A body made from the plan before (`N42_PLAN_AHEAD_ROAD_RETRY`:
        // freed after the lock, on a thread of its own).
        let mut stale_body: Option<Arc<Mutex<BodySlot>>> = None;
        let mut inner = self.lock_inner();
        self.drain_inbox_block(&mut inner);
        let room = match inner.prepared.as_ref() {
            // Never under a second plan (`N42_PLAN_AHEAD_DEPTH=2`): its
            // frames are the ones a top-up would take. It is made only on
            // a full plan, so this is a gas limit that moved.
            Some(p) if p.after == after && inner.builds == after && !p.full(gas_limit) && inner.prepared2.is_none() => {
                gas_limit.saturating_sub(p.gas_used)
            }
            _ => return (0, None),
        };
        // The top-up's takes go to a list of their own, as the preparation's.
        let current = inner.last_build.take();
        inner.last_build = Some((B256::ZERO, Vec::new()));
        let mut times = FrameSelectTimes::default();
        let (more, more_plan, gas_left) = inner.plan_frames(room, &mut times, mode);
        let road_more = inner.road_planned;
        inner.settle();
        let taken = inner.last_build.take().map(|(_, taken)| taken).unwrap_or_default();
        inner.last_build = current;
        if more_plan.frames.is_empty() {
            if !taken.is_empty() {
                inner.give_back(taken);
            }
            return (0, None);
        }
        let mut lowest: AddressHashMap<u64> = AddressHashMap::default();
        for frame in &more_plan.frames {
            let Some((runs, _)) = inner.frames.runs_and_hashes_any(&frame.id) else { continue };
            for run in runs.iter().filter(|run| (run.start as usize) < frame.taken) {
                let entry = lowest.entry(run.sender).or_insert(run.first_nonce);
                *entry = (*entry).min(run.first_nonce);
            }
        }
        let cut = more_plan.frames.last().is_some_and(|frame| frame.taken < frame.len);
        let added = more_plan.tx_count();
        let Some(prepared) = inner.prepared.as_mut() else {
            // Unreachable: the plan was checked under this hold.
            inner.give_back(taken);
            return (0, None);
        };
        prepared.gas_used = prepared.gas_used.saturating_add(room.saturating_sub(gas_left));
        prepared.cut = cut;
        prepared.segments.extend(more);
        prepared.plan.frames.extend(more_plan.frames);
        prepared.plan.parts.extend(more_plan.parts);
        prepared.plan.skipped += more_plan.skipped;
        prepared.taken.extend(taken);
        if road_more > 0 {
            let epoch = self.road.epoch();
            prepared.road_epoch = if prepared.road_epoch == 0 || prepared.road_epoch == epoch { epoch } else { u64::MAX };
        }
        for (sender, nonce) in lowest {
            let entry = prepared.lowest.entry(sender).or_insert(nonce);
            *entry = (*entry).min(nonce);
        }
        if self.plan_road_retry() {
            stale_body = prepared.body.take();
        } else {
            prepared.body = None;
        }
        let body_job = (defer_body && prepared.full(gas_limit)).then(|| {
            let slot = Arc::new(Mutex::new(BodySlot { deferred: true, ..BodySlot::default() }));
            prepared.body = Some(Arc::clone(&slot));
            (prepared.segments.clone(), prepared.plan.clone(), slot)
        });
        drop(inner);
        drop_body_off_thread(stale_body);
        (added, body_job)
    }

    /// A frame build's start under `N42_PLAN_AHEAD_WAIT_MS`: when a
    /// continuous preparation is in flight and the plan for this build is
    /// not yet full, waits for it up to the switch's milliseconds. Returns
    /// how long it waited (microseconds) and whether the wait ran out.
    fn wait_for_plan(&self, gas_limit: u64) -> (u64, bool) {
        use std::sync::atomic::Ordering;
        let ms = self.plan_wait_ms();
        if ms == 0 {
            return (0, false);
        }
        let at = std::time::Instant::now();
        let deadline = at + std::time::Duration::from_millis(ms);
        // A preparation deferring its bodies (`N42_PLAN_AHEAD_ROAD_RETRY`
        // with a hook) gives a full plan its body's slot after storing or
        // filling it: such a plan is ready once it has the slot, or the
        // build would take it without the body being made for it.
        let deferring = self.plan_road_retry() && self.ahead_hook.lock().is_some();
        loop {
            if self.ahead_wait.inflight.load(Ordering::Acquire) == 0 {
                return (at.elapsed().as_micros() as u64, false);
            }
            let ready = {
                let inner = self.lock_inner_quiet();
                inner.prepared.as_ref().is_some_and(|p| {
                    p.after == inner.builds && p.full(gas_limit) && (!deferring || p.body.is_some())
                })
            };
            if ready {
                return (at.elapsed().as_micros() as u64, false);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return (at.elapsed().as_micros() as u64, true);
            }
            // Bounded by the poll, so a wake raised between the check and
            // the wait costs at most one poll.
            let mut held = self.ahead_wait.lock.lock();
            let _ = self.ahead_wait.cv.wait_for(&mut held, (deadline - now).min(AHEAD_POLL));
        }
    }

    /// Prepares the next frame build's plan now ([`Prepared`],
    /// `N42_PLAN_AHEAD=1`): on the lanes as they stand once the current
    /// build's take has left them, against `gas_limit`, exactly as
    /// [`Self::frames_for_build`] would plan it, its frames taken out of the
    /// lanes and held for that build. Returns whether a plan was prepared (a
    /// queue with no usable frame prepares none).
    pub fn prepare_next_plan(&self, gas_limit: u64) -> bool {
        let mode = if frame_select_parallel() { SelectMode::Parallel } else { SelectMode::Serial };
        self.prepare_next_in(gas_limit, mode)
    }

    fn prepare_next_in(&self, gas_limit: u64, mode: SelectMode) -> bool {
        if mode == SelectMode::Parallel && self.plan_snapshot_on()
            && let Some(made) = self.prepare_next_snapshot(gas_limit) {
                return made;
            }
        if self.offlock() && mode == SelectMode::Parallel {
            for attempt in 0..2 {
                if let Some(made) = self.prepare_next_offlock(gas_limit) {
                    return made;
                }
                OFFLOCK_RACED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if attempt == 1 {
                    OFFLOCK_FALLBACK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        self.prepare_next_locked(gas_limit, mode)
    }

    /// The one-shot preparation after a frame build's take (`N42_PLAN_AHEAD=1`
    /// without `N42_PLAN_AHEAD_WAIT_MS`): the next build's plan
    /// ([`Self::prepare_next_in`]) -- unless the take promoted a second plan
    /// to it (`N42_PLAN_AHEAD_DEPTH=2`) -- then the second plan
    /// ([`Self::prepare_second_in`]).
    fn prepare_ahead_in(&self, gas_limit: u64, mode: SelectMode) {
        if !self.plan_depth_two() {
            self.prepare_next_in(gas_limit, mode);
            return;
        }
        let promoted = {
            let inner = self.lock_inner_quiet();
            inner.prepared.as_ref().is_some_and(|p| p.after == inner.builds)
        };
        if !promoted {
            self.prepare_next_in(gas_limit, mode);
        }
        self.prepare_second_in(gas_limit, mode);
    }

    /// Makes the plan of the build after next (`N42_PLAN_AHEAD_DEPTH=2`,
    /// [`Inner::prepared2`]) in one hold of the lanes' lock: only when the
    /// prepared plan is the next build's (made after the current build) and
    /// full -- the next build then takes exactly it, no top-up -- and no
    /// second plan stands yet; at most once a build. Planned with
    /// [`Inner::plan_frames`] on the lanes as the prepared plan left them,
    /// against the same gas, and stored exactly as [`Self::prepare_next_locked`]
    /// stores a plan, then moved behind the prepared plan. Its body is made
    /// at once when it is full (a short one gets its body after its
    /// promotion, as a short depth-1 plan does). Returns whether one was
    /// stored.
    pub(crate) fn prepare_second_in(&self, gas_limit: u64, mode: SelectMode) -> bool {
        if !self.plan_depth_two() {
            return false;
        }
        let at = std::time::Instant::now();
        let hook = self.ahead_hook.lock().clone();
        let mut body_job: Option<BodyJob<T>> = None;
        let mut garbage = PruneGarbage::default();
        let made = {
            let mut inner = self.lock_inner();
            self.drain_inbox_block(&mut inner);
            let builds = inner.builds;
            let wanted = inner.second_tried != builds
                && inner.prepared2.is_none()
                && inner.prepared.as_ref().is_some_and(|p| p.after == builds && p.full(gas_limit));
            if !wanted {
                return false;
            }
            inner.second_tried = builds;
            let first = inner.prepared.take();
            let current = inner.last_build.take();
            inner.last_build = Some((B256::ZERO, Vec::new()));
            let mut times = FrameSelectTimes::default();
            let (segments, plan, gas_left) = inner.plan_frames(gas_limit, &mut times, mode);
            // [`Prepared::full`] of the plan about to be stored.
            let full = plan.frames.last().is_some_and(|frame| frame.taken < frame.len) || gas_left < MIN_FRAME_TX_GAS;
            let stored = inner.store_prepared(
                current,
                segments,
                plan,
                gas_left,
                gas_limit,
                at,
                hook.is_some() && full,
                &mut body_job,
            );
            let second = inner.prepared.take();
            inner.prepared = first;
            if stored && let Some(second) = second {
                inner.prepared2 = Some(second);
                note_ahead2(Ahead2Discard::Made);
            } else if let Some(second) = second {
                // Unreachable (stored is false only with nothing stored);
                // never left aside: back to the lanes.
                let first = inner.prepared.replace(second);
                garbage.taken = inner.discard_prepared_only();
                inner.prepared = first;
            }
            stored
        };
        let _ = garbage.free();
        Self::run_body_hook(hook, body_job);
        made
    }

    /// [`Self::prepare_next_in`] in one hold of the lanes' lock: planned,
    /// its takes applied and the plan stored under it.
    fn prepare_next_locked(&self, gas_limit: u64, mode: SelectMode) -> bool {
        let at = std::time::Instant::now();
        let mut garbage = PruneGarbage::default();
        let hook = self.prep_hook();
        // The plan's segments and its body's slot, for the hook after the lock.
        let mut body_job: Option<BodyJob<T>> = None;
        let prepared = {
            let mut inner = self.lock_inner();
            self.drain_inbox_block(&mut inner);
            if inner.prepared.is_some() {
                // A plan nobody used (two builds' plans in a row without a
                // build between them): it goes back first.
                garbage.taken = inner.discard_prepared();
                note_ahead_discard(AheadDiscard::OtherBuild);
            }
            // The plan's takes go to a list of their own, not the current
            // build's: that build's taken list is what its hand-off forgets.
            let current = inner.last_build.take();
            inner.last_build = Some((B256::ZERO, Vec::new()));
            let mut times = FrameSelectTimes::default();
            let (segments, plan, gas_left) = inner.plan_frames(gas_limit, &mut times, mode);
            inner.store_prepared(current, segments, plan, gas_left, gas_limit, at, hook.is_some(), &mut body_job)
        };
        let _ = garbage.free();
        Self::run_body_hook(hook, body_job);
        prepared
    }

    /// The off-lock preparation (`N42_QUEUE_OFFLOCK`): planned under one
    /// hold exactly as [`Self::prepare_next_locked`] plans, but the plan's
    /// takes -- noted by the parallel planner, not yet out of the lanes --
    /// are grouped per sender with the lock released (each sender's takes
    /// are one run of consecutive nonces from its lane's head: the planner
    /// takes a frame's run only at its lane's head after the plan's earlier
    /// takes) and applied under a second hold, one split per sender, only
    /// if [`Inner::lanes_gen`] has not moved since the first: then no hold in
    /// between took, removed, re-inserted or parked a lane entry, so the
    /// planned entries are still where the plan found them, and nothing
    /// was handed out from the plan before it is stored. `None` when the
    /// lanes moved (nothing applied; the caller retries or plans in one
    /// hold). A plan the parallel planner did not make whole (its serial
    /// part ran, which takes as it goes) is stored in the first hold, as
    /// the one-hold path does.
    fn prepare_next_offlock(&self, gas_limit: u64) -> Option<bool> {
        match self.offlock_plan(gas_limit) {
            OffPlanned::Done(made) => Some(made),
            OffPlanned::Planned(planned) => self.offlock_commit(planned),
        }
    }

    /// The first hold of [`Self::prepare_next_offlock`]: the plan made,
    /// its noted takes left in the lanes.
    fn offlock_plan(&self, gas_limit: u64) -> OffPlanned<T> {
        let at = std::time::Instant::now();
        let mut garbage = PruneGarbage::default();
        let hook = self.prep_hook();
        let mut body_job: Option<BodyJob<T>> = None;
        let mut inner = self.lock_inner();
        self.drain_inbox_block(&mut inner);
        if inner.prepared.is_some() {
            garbage.taken = inner.discard_prepared();
            note_ahead_discard(AheadDiscard::OtherBuild);
        }
        let current = inner.last_build.take();
        inner.last_build = Some((B256::ZERO, Vec::new()));
        let mut times = FrameSelectTimes::default();
        let (segments, plan, gas_left) = inner.plan_frames(gas_limit, &mut times, SelectMode::Parallel);
        let serial_took = inner.last_build.as_ref().is_some_and(|(_, taken)| !taken.is_empty());
        // `N42_FRAME_SWEEP_AT_TAKE`: stored in this hold, its takes settled
        // here, as the plan whose serial part took always was before the
        // sweep (the dead frames in the parallel window sent every plan to
        // the serial part). Its takes left noted for a second hold raced the
        // build start, the hand-off and the prune that follow a take: loop351
        // stage am (`X9FS2`) refused 1,678 commits and planned 760 a third
        // time, late for half the builds, where the control raced none.
        if serial_took
            || plan.frames.is_empty()
            || inner.pending.len() != segments.len()
            || inner.frames.sweep_at_take
        {
            let made = inner.store_prepared(current, segments, plan, gas_left, gas_limit, at, hook.is_some(), &mut body_job);
            drop(inner);
            let _ = garbage.free();
            Self::run_body_hook(hook, body_job);
            return OffPlanned::Done(made);
        }
        // The takes stay in the lanes until the second hold, counted as
        // queued meanwhile: a prune between the holds subtracts what it
        // removes from `len`, and must find it there.
        let noted = std::mem::take(&mut inner.pending);
        let count: usize = noted.iter().map(|(_, prefix)| *prefix).sum();
        inner.len += count;
        inner.last_build = current;
        let planned = OffPlan {
            segments,
            plan,
            gas_left,
            gas_limit,
            count,
            lanes_gen: inner.lanes_gen,
            after: inner.builds,
            at,
            hook,
        };
        drop(inner);
        let _ = garbage.free();
        OffPlanned::Planned(planned)
    }

    /// The rest of [`Self::prepare_next_offlock`]: the takes grouped per
    /// sender off the lock, then applied and the plan stored under a second
    /// hold if the lanes have not moved; `None` (nothing applied) if they
    /// have.
    fn offlock_commit(&self, planned: OffPlan<T>) -> Option<bool> {
        let OffPlan { segments, plan, gas_left, gas_limit, count, lanes_gen, after, at, hook } = planned;
        let mut garbage = PruneGarbage::default();
        let mut body_job: Option<BodyJob<T>> = None;
        // Off the lock: the taken list in plan order (the frames' own
        // `Arc`s, the lanes' entries by the planner's pointer check), and
        // each sender's run of nonces.
        let mut taken: Vec<Arc<ValidPoolTransaction<T>>> = Vec::with_capacity(count);
        for (txs, prefix) in &segments {
            taken.extend(txs.iter().take(*prefix).cloned());
        }
        let mut runs: AddressHashMap<(u64, u64)> = AddressHashMap::default();
        let mut contiguous = true;
        for t in &taken {
            let nonce = t.nonce();
            let run = runs.entry(t.sender()).or_insert((nonce, nonce));
            if run.1 != nonce {
                contiguous = false;
            }
            run.1 = nonce.saturating_add(1);
        }
        let mut inner = self.lock_inner_quiet();
        if !contiguous || inner.lanes_gen != lanes_gen || inner.builds != after || inner.prepared.is_some() {
            // The noted takes were never applied: the lanes still hold them
            // and `len` already counts them (a prune that removed some of
            // them meanwhile subtracted those itself).
            drop(inner);
            drop(taken);
            return None;
        }
        let mut removed = 0usize;
        for (sender, (lo, hi)) in &runs {
            let Some(lane) = inner.lanes.get_mut(sender) else { continue };
            // An arrival below the run (a hole filled since) stays: the
            // verdict refuses the plan for it later, as the one-hold path's.
            let mut run = lane.by_nonce.split_off(lo);
            let mut tail = run.split_off(hi);
            lane.by_nonce.append(&mut tail);
            debug_assert_eq!(run.len() as u64, hi - lo);
            removed += run.len();
            if lane.by_nonce.is_empty() {
                lane.queued = false;
            }
            garbage.lanes.push(run);
        }
        inner.len -= removed;
        inner.lanes_gen = inner.lanes_gen.wrapping_add(1);
        for frame in &plan.frames {
            inner.frames.retire(&frame.id, frame.taken);
        }
        let lowest: AddressHashMap<u64> = runs.iter().map(|(sender, (lo, _))| (*sender, *lo)).collect();
        let cut = plan.frames.last().is_some_and(|frame| frame.taken < frame.len);
        let body = hook.is_some().then(|| {
            let slot = Arc::new(Mutex::new(BodySlot::default()));
            body_job = Some((segments.clone(), plan.clone(), Arc::clone(&slot)));
            slot
        });
        inner.prepared = Some(Prepared {
            after,
            gas_used: gas_limit.saturating_sub(gas_left),
            cut,
            segments,
            plan,
            taken,
            lowest,
            made_at: std::time::Instant::now(),
            prep_us: at.elapsed().as_micros() as u64,
            body,
            // A plan holding road frames is stored by the first hold
            // (its taken list is not empty), never here.
            road_epoch: 0,
            depth: 1,
        });
        drop(inner);
        let _ = garbage.free();
        Self::run_body_hook(hook, body_job);
        Some(true)
    }

    /// The body, made off the lanes' lock. A build that takes the plan
    /// before this ends finds the slot empty and makes its own.
    fn run_body_hook(hook: Option<PlanAheadHook<T>>, body_job: Option<BodyJob<T>>) {
        if let (Some(hook), Some((segments, plan, slot))) = (hook, body_job) {
            let at = std::time::Instant::now();
            let body = hook(&segments, &plan);
            let made_us = at.elapsed().as_micros() as u64;
            let mut slot = slot.lock();
            slot.body = body;
            slot.made_us = made_us;
            slot.done = true;
            slot.done_at = Some(std::time::Instant::now());
        }
    }

    /// Installs the builder's plan-ahead hook (`N42_PLAN_AHEAD_BODY=1`): every
    /// plan prepared from now on ([`Self::prepare_next_plan`]) has a body made
    /// from its segments by `hook`, kept with the plan and handed to the build
    /// that uses it whole ([`QueueBest::take_prepared_body`]). Replaces any
    /// earlier hook.
    pub fn set_plan_ahead_hook(&self, hook: PlanAheadHook<T>) {
        *self.ahead_hook.lock() = Some(hook);
    }

    /// Whether a plan-ahead hook is installed.
    pub fn has_plan_ahead_hook(&self) -> bool {
        self.ahead_hook.lock().is_some()
    }

    /// The hand-off of a build whose sealed block is, by the builder's
    /// construction, its whole take in take order (`N42_PLAN_AHEAD_BODY=1`:
    /// a frame build sealed on its batches' counters with every candidate
    /// executed): the taken list is forgotten as mined in O(1), with the
    /// length and the `(position, sender, nonce)` points in `checks` compared
    /// instead of every position ([`Self::forget_mined_parallel`]'s whole
    /// case). `None` -- nothing changed -- when the build on `parent` is not
    /// the one described; the caller then runs the full hand-off.
    pub fn forget_whole_take(
        &self,
        parent: B256,
        len: usize,
        checks: &[(usize, Address, u64)],
    ) -> Option<(Vec<Arc<ValidPoolTransaction<T>>>, ForgetTimes)> {
        let mut times = ForgetTimes::default();
        let at = std::time::Instant::now();
        let mut inner = self.lock_inner_quiet();
        times.lock_us = at.elapsed().as_micros() as u64;
        let build = inner.builds;
        let (built_on, taken) = inner.last_build.as_mut()?;
        if *built_on != parent || taken.len() != len || len == 0 {
            return None;
        }
        let matches = checks
            .iter()
            .all(|(i, sender, nonce)| taken.get(*i).is_some_and(|t| t.sender() == *sender && t.nonce() == *nonce));
        if !matches {
            return None;
        }
        times.taken_len = len;
        times.first_miss = usize::MAX;
        times.whole = true;
        let whole = std::mem::take(taken);
        inner.handed = Some(Handed { build, block: None });
        Some((whole, times))
    }

    /// The frame layout of a body, from this node's frame index: each
    /// frame's id and how much of it the body holds, in body order. `None`
    /// when the body is not a run of frames this node indexed.
    pub fn frame_layout_of(&self, hashes: &[B256]) -> Option<Vec<(B256, usize)>> {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        inner.frames.layout_of(hashes)
    }

    /// For each (frame id, length) of `layout` over the body `hashes`:
    /// the id when this node's index holds that frame whole with exactly
    /// those hashes at those positions (its id is then the root over them,
    /// computed at ingest), `None` otherwise. One map lookup and one
    /// comparison per frame; what a whole-body check reads instead of
    /// rehashing the frames.
    pub fn frames_held(&self, layout: &[(B256, usize)], hashes: &[B256]) -> Vec<Option<B256>> {
        let mut inner = self.lock_inner();
        self.drain_inbox(&mut inner);
        inner.frames.held_whole(layout, hashes)
    }

    /// What every build does first, under the lanes' lock: the previous
    /// build's take given back, this build's taken list opened, the parked
    /// lanes whose park ended offered again.
    fn begin_build(&self, inner: &mut Inner<T>, parent: B256) {
        self.drain_inbox_block(inner);
        inner.open_build(parent, Vec::new());
    }
}

impl<T: PoolTransaction> Inner<T> {
    /// A build's opening once the inbox is drained: the previous build's
    /// take given back, this build's taken list opened with `taken` (empty,
    /// or a prepared plan's), the parked lanes whose park ended offered
    /// again.
    fn open_build(&mut self, parent: B256, taken: Vec<Arc<ValidPoolTransaction<T>>>) {
        let inner = self;
        {
            inner.builds += 1;
            let build = inner.builds;
            match inner.last_build.take() {
                // "The same parent again" does not mean the block built from
                // that take was not committed: with two builds in flight on
                // one parent the first one's block can be committed and
                // pruned before this call, and everything re-offered here
                // would then be stale for the rest of the leg -- the
                // canonical pruner never revisits that block (round 44:
                // 169,293 re-offered against a block of 163,000, then
                // 814,431 stale refusals and builds of 3.4-4.1 s). The
                // lanes' mined watermark decides, per sender, inside
                // `give_back`.
                Some((previous, taken)) if previous == parent => {
                    let count = taken.len();
                    let gave = inner.give_back(taken);
                    tracing::info!(target: "n42.tx_queue", build, ?parent, count, offered = gave.offered, mined = gave.filtered, "previous build on the same parent was not committed; its transactions are offered again");
                }
                // A build on another parent -- a build ahead superseded by the
                // next block -- took transactions the queue must not lose: they
                // go back too, minus the ones the chain has meanwhile mined.
                // Dropping them all here starved the builder while the pool
                // sat at its gate (round 38).
                Some((previous, taken)) if !taken.is_empty() => {
                    let count = taken.len();
                    let gave = inner.give_back(taken);
                    if gave.filtered > 0 {
                        tracing::info!(target: "n42.tx_queue", build, ?previous, ?parent, count, offered = gave.offered, mined = gave.filtered, "a build on another parent was superseded; its transactions are offered again");
                    } else {
                        tracing::debug!(target: "n42.tx_queue", build, ?previous, ?parent, count, offered = gave.offered, "a build on another parent was superseded; its transactions are offered again");
                    }
                }
                _ => {}
            }
            inner.last_build = Some((parent, taken));
            inner.end_run();
            // Every lane whose park has ended is offered again before this
            // build walks: a park that outlived its reason must never cost
            // a build the lane behind it.
            inner.readmit_parked();
        }
    }
}

impl<T: PoolTransaction> Inner<T> {
    /// A build start's index fields ([`FrameSelectTimes::frames_index`]).
    pub(crate) fn note_index(&mut self, times: &mut FrameSelectTimes) {
        times.frames_index = self.frames.len();
        times.frames_swept_at_take = self.frames.swept_at_take - self.swept_reported;
        self.swept_reported = self.frames.swept_at_take;
        times.frames_refused_at_cap = self.frames.refused_at_cap;
    }

    /// The frame plan of [`TxQueue::frames_for_build`], taken out of the
    /// lanes: the transactions in plan order, as one segment per frame (the
    /// frame's shared transactions and how many of them from its start),
    /// and the plan.
    ///
    /// A frame noted with its transactions ([`TxQueue::push_frame`]) that
    /// fits the gas left whole is checked and taken by reference
    /// ([`frames::FrameIndex::check_by_ref`]): one lane look-up a sender
    /// run, the lanes' entries compared with the frame's `Arc`s by pointer,
    /// the frame's gas summed at admission, its segment one `Arc` clone and
    /// its hashes one copy. Everything else -- a frame noted without its
    /// transactions (the pool door, `N42_FRAME_ARCS=0`), the frame the gas
    /// runs out in, a lane holding another allocation of a transaction --
    /// goes through the per-transaction check ([`Self::plan_frame_slow`]),
    /// which decides exactly as before; the two agree on every frame, so
    /// the plan and the transactions are the same either way.
    fn plan_frames(
        &mut self,
        gas_limit: u64,
        times: &mut FrameSelectTimes,
        mode: SelectMode,
    ) -> (Vec<(FrameTxs<T>, usize)>, FramePlan, u64) {
        let out = self.plan_frames_counted(gas_limit, times, mode);
        // The index's and the lanes' frames of this plan: a stuck gate's
        // progress ([`Self::road_note_stuck`]).
        self.frames_planned += out.1.frames.len().saturating_sub(self.road_planned) as u64;
        out
    }

    /// [`Self::plan_frames`] without the progress count.
    fn plan_frames_counted(
        &mut self,
        gas_limit: u64,
        times: &mut FrameSelectTimes,
        mode: SelectMode,
    ) -> (Vec<(FrameTxs<T>, usize)>, FramePlan, u64) {
        let mut segments: Vec<(FrameTxs<T>, usize)> = Vec::new();
        let mut plan = FramePlan::default();
        let mut gas_left = gas_limit;
        // The road's frames first (`N42_FRAME_ROAD=1`), then the index's.
        self.road_planned = 0;
        if self.road_epoch != 0 {
            self.plan_road(&mut gas_left, &mut segments, &mut plan);
        }
        // The ids only: the per-position check below is at least as strict
        // as the index's whole-usable test (each position at its sender's
        // lane head, unparked, holding the frame's hash), so the frames past
        // the block's gas are never examined. Computing whole-usable for
        // every indexed frame first cost ~50 ms a build at a 500k queue
        // (loop267, `start_best_ms`).
        let ids_at = std::time::Instant::now();
        let ids = self.frames.ids_in_arrival_order();
        times.ids_us = ids_at.elapsed().as_micros() as u64;
        let from = if mode == SelectMode::Parallel {
            let (next, ended) = self.plan_parallel(&ids, &mut gas_left, &mut segments, &mut plan, times);
            if ended {
                return (segments, plan, gas_left);
            }
            next
        } else {
            0
        };
        if from < ids.len() && gas_left > 0 {
            // The serial check reads the lanes' heads: the parallel part's
            // takes are applied first.
            let settle_at = std::time::Instant::now();
            self.settle();
            times.settle_us += settle_at.elapsed().as_micros() as u64;
            self.plan_serial(&ids[from..], &mut gas_left, &mut segments, &mut plan, times, mode == SelectMode::PerTx);
        }
        (segments, plan, gas_left)
    }

    /// The road's part of a frame plan (`docs/FRAME_ROAD_DESIGN.md` 2,
    /// "Build"): while the gate is open -- no road sender holds a lane
    /// entry, so every predecessor of a road frame is in this build's
    /// ancestors or earlier in its body (invariant R1) -- frames come off
    /// the road's FIFO whole, in admission order, while each fits the gas,
    /// with no check per transaction. Their transactions join the taken
    /// list in plan order (the hand-off compares the body with it), and the
    /// frames are remembered as taken by the road until the chain mines
    /// them or a give-back hands them back.
    fn plan_road(&mut self, gas_left: &mut u64, segments: &mut Vec<(FrameTxs<T>, usize)>, plan: &mut FramePlan) {
        if self.road.len_txs() == 0 {
            return;
        }
        if !self.road_gate_open() {
            self.road_note_stuck();
            return;
        }
        self.road_stuck = None;
        let frames = self.road.take_upto(gas_left);
        if frames.is_empty() {
            return;
        }
        if let Some((_, list)) = self.last_build.as_mut() {
            let total: usize = frames.iter().map(road::RoadFrame::len).sum();
            list.reserve(total);
            if total >= ROAD_PARALLEL_CLONE {
                // One reference count a transaction, on allocations a build
                // has not touched since the ingest: a cache miss each, so
                // spread over the planner's pool rather than paid in line
                // under the lock (a full block is ~200,000 of them).
                use rayon::prelude::*;
                let parts: Vec<Vec<Arc<ValidPoolTransaction<T>>>> =
                    in_plan_pool(|| frames.par_iter().map(|frame| frame.txs.to_vec()).collect());
                for part in parts {
                    list.extend(part);
                }
            } else {
                for frame in &frames {
                    list.extend(frame.txs.iter().cloned());
                }
            }
        }
        self.road_planned = frames.len();
        for frame in frames {
            let n = frame.len();
            plan.push_hashes(Arc::clone(&frame.hashes), n);
            plan.frames.push(PlannedFrame { id: frame.id, len: n, taken: n });
            segments.push((frame.txs, n));
        }
    }

    /// The road's gate (invariant R1): open when no road sender of this
    /// epoch holds a lane entry. The debt set is pruned of senders whose
    /// lanes are empty, and the transactions still owed are counted for the
    /// ingest's line. Costs a look-up per owing sender, none once the debt
    /// is paid.
    fn road_gate_open(&mut self) -> bool {
        let epoch = self.road_epoch;
        let Self { road_debt, lanes, road, .. } = self;
        if road_debt.is_empty() {
            return true;
        }
        let mut owed = 0usize;
        road_debt.retain(|sender| {
            lanes.get(sender).is_some_and(|lane| {
                let owes = lane.road == epoch && !lane.by_nonce.is_empty();
                if owes {
                    owed += lane.by_nonce.len();
                }
                owes
            })
        });
        road.counters.lane_debt.store(owed as u64, std::sync::atomic::Ordering::Relaxed);
        road_debt.is_empty()
    }

    /// The gate found shut with road frames waiting: if the debt has not
    /// shrunk over [`ROAD_STUCK_BUILDS`] builds and no frame plan took a
    /// frame from the index or the lanes over as many, the road is
    /// invalidated. A road sender's lane entry the frame planner can never
    /// take -- one that reached the lane without a frame, or a frame's tail
    /// -- would otherwise keep the gate shut for good, and with frames on
    /// the road no build walks the lanes ([`TxQueue::frames_arriving`]).
    ///
    /// The progress test and the cool-down after a flush keep a flush's own
    /// debt (thousands of frames, taken a few hundred a build, its level
    /// bounced by give-backs) from flushing again before it is taken: each
    /// such flush put every frame admitted meanwhile back in the lanes, and
    /// the gate never reopened (loop351 stage eu). Debt flat for
    /// [`ROAD_STUCK_BACKSTOP_BUILDS`] flushes even with progress.
    /// `N42_ROAD_STUCK_LEGACY=1` keeps the first rule (debt alone).
    fn road_note_stuck(&mut self) {
        let owed = self.road.counters.lane_debt.load(std::sync::atomic::Ordering::Relaxed);
        let builds = self.builds;
        let planned = self.frames_planned;
        let legacy = road::road_stuck_legacy();
        match self.road_stuck {
            Some(mut mark) if owed >= mark.owed => {
                if mark.planned != planned {
                    mark.planned = planned;
                    mark.planned_at = builds;
                }
                let waited = builds.saturating_sub(mark.since);
                let fire = if legacy {
                    waited >= ROAD_STUCK_BUILDS
                } else {
                    // Debt a sweep can take is not stuck: this build sweeps
                    // it ([`Self::sweep_road_debt`]); only the backstop
                    // still fires (debt that keeps coming back).
                    let stalled = builds.saturating_sub(mark.planned_at) >= ROAD_STUCK_BUILDS
                        && !self.road_debt_sweepable();
                    builds >= self.road_stuck_armed
                        && ((stalled && waited >= ROAD_STUCK_BUILDS) || waited >= ROAD_STUCK_BACKSTOP_BUILDS)
                };
                if fire {
                    self.road_stuck = None;
                    self.road_flush(road::FlushReason::Stuck);
                } else {
                    self.road_stuck = Some(mark);
                }
            }
            _ => self.road_stuck = Some(RoadStuck { since: builds, owed, planned, planned_at: builds }),
        }
    }

    /// [`Self::road_gate_open`] without pruning the debt set, for a reader
    /// of a shared borrow (a prepared plan's verdict).
    fn road_debt_paid(&self) -> bool {
        let epoch = self.road_epoch;
        self.road_debt
            .iter()
            .all(|sender| self.lanes.get(sender).is_none_or(|lane| lane.road != epoch || lane.by_nonce.is_empty()))
    }

    /// Whether a frame build whose plan came back empty takes the lane debt
    /// as plain transactions ([`Self::sweep_road_debt`]): the switch is on
    /// (`N42_ROAD_DEBT_SWEEP`), frames wait on the road, the frame index
    /// and its chunked-drain remainder are empty (no frame plan will take
    /// the debt), and a debt sender's lane is takeable (not parked). Read
    /// after [`Self::road_gate_open`] pruned the debt set.
    fn road_debt_sweepable(&self) -> bool {
        if self.road_epoch == 0
            || !self.road.debt_sweep()
            || self.road.len_txs() == 0
            || self.road_debt.is_empty()
            || self.frames.len() != 0
            || !self.pending_frames.is_empty()
        {
            return false;
        }
        let epoch = self.road_epoch;
        self.road_debt.iter().any(|sender| {
            self.lanes
                .get(sender)
                .is_some_and(|lane| lane.road == epoch && lane.parked.is_none() && !lane.by_nonce.is_empty())
        })
    }

    /// The lane debt taken as plain transactions (`N42_ROAD_DEBT_SWEEP`):
    /// each debt sender's lane (unparked, of this epoch) from its head in
    /// nonce order while the transactions' gas fits `gas_limit`, into the
    /// build's taken list as the walk takes them. No other lane is touched
    /// and the road is not invalidated: the debt is the transactions below
    /// the road senders' frames, so with it in this build the gate opens
    /// for the child. Returns the transactions in body order.
    fn sweep_road_debt(&mut self, gas_limit: u64) -> Vec<Arc<ValidPoolTransaction<T>>> {
        use std::sync::atomic::Ordering::Relaxed;
        let epoch = self.road_epoch;
        let debt_before = self.road.counters.lane_debt.load(Relaxed);
        let mut senders: Vec<Address> = self.road_debt.iter().copied().collect();
        senders.sort_unstable();
        let mut gas_left = gas_limit;
        let mut out: Vec<Arc<ValidPoolTransaction<T>>> = Vec::new();
        let mut swept_senders = 0usize;
        for sender in senders {
            if gas_left < MIN_FRAME_TX_GAS {
                break;
            }
            let Some(lane) = self.lanes.get_mut(&sender) else { continue };
            if lane.road != epoch || lane.parked.is_some() {
                continue;
            }
            let from = out.len();
            while let Some(entry) = lane.by_nonce.first_entry() {
                let gas = entry.get().gas_limit();
                if gas > gas_left {
                    break;
                }
                gas_left -= gas;
                out.push(entry.remove());
            }
            let took = out.len() - from;
            if took > 0 {
                swept_senders += 1;
                self.len -= took;
                if lane.by_nonce.is_empty() {
                    lane.queued = false;
                }
            }
        }
        if out.is_empty() {
            return out;
        }
        self.lanes_gen = self.lanes_gen.wrapping_add(1);
        if let Some((_, taken)) = self.last_build.as_mut() {
            taken.extend(out.iter().cloned());
        }
        self.road_swept = out.iter().map(|t| (t.sender(), t.nonce())).collect();
        // The debt set pruned of the lanes the sweep emptied, and the gauge
        // recounted.
        let _ = self.road_gate_open();
        let sweeps = self.road.counters.debt_sweeps.fetch_add(1, Relaxed) + 1;
        tracing::info!(
            target: "n42.tx_queue",
            txs = out.len(),
            senders = swept_senders,
            lane_debt_before = debt_before,
            lane_debt_after = self.road.counters.lane_debt.load(Relaxed),
            sweeps,
            "frame road lane debt swept as plain transactions"
        );
        out
    }

    /// Invalidates the road (`docs/FRAME_ROAD_DESIGN.md` 2, "Failure"): its
    /// map is cleared and its epoch raised (every sender seeds again), and
    /// its queued frames go into the lanes in admission order, each indexed
    /// once its transactions are in. What a build took off the road before
    /// this is handed back to the lanes, not the road, when it comes back
    /// ([`Self::give_back`]).
    ///
    /// Needed whenever a road sender's transaction would reach the lanes
    /// beside its queued road frames: the frame planner takes a lane's head
    /// as the account's next nonce, so a later nonce in the lanes would be
    /// planned ahead of the road frames below it, and the gate -- shut by
    /// that very lane entry -- would never take them.
    fn road_flush(&mut self, reason: road::FlushReason) {
        let road = Arc::clone(&self.road);
        let debt_before = road.counters.lane_debt.load(std::sync::atomic::Ordering::Relaxed);
        let (frames, known) = road.invalidate_keeping(road.reseed());
        if self.road_epoch != 0 {
            self.road_epoch = road.epoch();
        }
        let flushed_frames = frames.len() as u64;
        let flushed_txs: usize = frames.iter().map(road::RoadFrame::len).sum();
        if reason == road::FlushReason::Stuck {
            road.counters.flushes_stuck.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        tracing::info!(
            target: "n42.tx_queue",
            ?reason,
            frames = flushed_frames,
            txs = flushed_txs,
            lane_debt_before = debt_before,
            epoch = road.epoch(),
            builds_since_last = self.builds.saturating_sub(self.road_last_flush),
            "frame road flushed"
        );
        self.road_last_flush = self.builds;
        if !road::road_stuck_legacy() {
            // The flushed frames are the new epoch's debt: no stuck flush
            // before the builds that take them have had their turn.
            self.road_stuck = None;
            self.road_stuck_armed =
                self.builds + flushed_frames / ROAD_FLUSH_FRAMES_PER_BUILD + ROAD_STUCK_BUILDS;
        }
        self.road_debt.clear();
        self.road_swept.clear();
        if !frames.is_empty() {
            self.lanes_gen = self.lanes_gen.wrapping_add(1);
        }
        for frame in frames {
            for (valid, (sender, nonce)) in frame.txs.iter().zip(frame.members.iter()) {
                self.insert_keyed(*sender, *nonce, Arc::clone(valid));
            }
            self.road_unaccounted += frame.len();
            self.frames.insert(frame.new_frame(), Some(Arc::clone(&frame.txs)));
        }
        if !known.is_empty() {
            self.road_reseed(&road, &known);
        }
    }

    /// `N42_ROAD_RESEED_AT_FLUSH=1`: the senders the road knew before a
    /// flush, each with the `next` it had, seeded again at once. A sender
    /// whose lane holds anything (the flushed frames among it) seeds as
    /// [`TxQueue::road_seed`] seeds it: `next` past the lane's highest nonce,
    /// and the lane is road debt in this epoch. A sender with an empty lane
    /// keeps its `next`: everything below it is in a build's take or mined.
    /// The lanes' lock is held, so no build takes from these lanes in
    /// between.
    fn road_reseed(&mut self, road: &road::Road<T>, known: &[(Address, u64)]) {
        use std::sync::atomic::Ordering;
        let epoch = self.road_epoch;
        let mut shards = road.lock_senders(known.iter().map(|(sender, _)| sender));
        for (sender, had) in known {
            if shards.get(sender).is_some() {
                continue;
            }
            let tail = self.lanes.get_mut(sender).and_then(|lane| {
                let last = *lane.by_nonce.last_key_value()?.0;
                if epoch != 0 {
                    lane.road = epoch;
                }
                Some(last)
            });
            let next = match tail {
                Some(last) => {
                    if epoch != 0 {
                        self.road_debt.insert(*sender);
                    }
                    last.saturating_add(1).max(*had)
                }
                None => *had,
            };
            shards.insert(*sender, road::RoadSender { next, ..road::RoadSender::default() });
            road.counters.seeded.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The first part of [`Self::plan_frames`]: the frames the block's gas
    /// reaches (and a few past it, for the ones passed over) checked at
    /// once on the worker pool against the lanes as they stand
    /// ([`frames::FrameIndex::check_runs`]), then decided in arrival order
    /// with one counter per sender that more than one of them draws on.
    /// A taken frame is noted in `pending` and leaves the lanes at the next
    /// [`Self::settle`] -- the next lock of the queue, or the helper
    /// [`TxQueue::frames_for_build_timed`] starts -- so the build is handed
    /// its frames without a transaction touched. Returns where the serial
    /// part continues and whether the plan has ended.
    fn plan_parallel(
        &mut self,
        ids: &[B256],
        gas_left: &mut u64,
        segments: &mut Vec<(FrameTxs<T>, usize)>,
        plan: &mut FramePlan,
        times: &mut FrameSelectTimes,
    ) -> (usize, bool) {
        let mut noted = Vec::new();
        let out = plan_parallel_over(
            &LivePlanSource { frames: &self.frames, lanes: &self.lanes },
            ids,
            gas_left,
            segments,
            plan,
            times,
            &mut noted,
            PLAN_MARGIN,
        );
        for (id, prefix) in noted {
            self.len -= prefix;
            self.pending.push((id, prefix));
        }
        out
    }

    /// Applies the takes [`Self::plan_parallel`] noted: each planned
    /// frame's transactions (its taken prefix) leave their lanes, by
    /// (sender, nonce), into the build's taken list in plan order, exactly
    /// as the serial take pops them. Every lock of the queue calls this
    /// first ([`TxQueue::lock_inner`]), so nothing ever sees the lanes
    /// before it.
    fn settle(&mut self) {
        if !self.settling.is_empty() {
            self.lanes_gen = self.lanes_gen.wrapping_add(1);
            let runs = std::mem::take(&mut self.settling);
            let mut split = Vec::new();
            self.split_runs(&runs, &mut split);
        }
        if self.pending.is_empty() {
            return;
        }
        self.lanes_gen = self.lanes_gen.wrapping_add(1);
        let pending = std::mem::take(&mut self.pending);
        let mut list = self.last_build.as_mut().map(|(_, list)| list);
        for (id, prefix) in pending {
            // Read live or aside: a frame retired below by an earlier take
            // of the same id cannot be noted twice, but a reader must not
            // depend on the order.
            let Some((runs, _)) = self.frames.runs_and_hashes_any(&id) else { continue };
            if let Some(list) = list.as_mut() {
                list.reserve(prefix);
            }
            for run in runs {
                let start = run.start as usize;
                if start >= prefix {
                    break;
                }
                let count = (run.len as usize).min(prefix - start) as u64;
                let Some(lane) = self.lanes.get_mut(&run.sender) else { continue };
                for nonce in run.first_nonce..run.first_nonce + count {
                    // The lane's own `Arc` moves to the taken list; the
                    // build was handed the frame's, the same allocation.
                    if let Some(valid) = lane.by_nonce.remove(&nonce)
                        && let Some(list) = list.as_mut()
                    {
                        list.push(valid);
                    }
                }
                if lane.by_nonce.is_empty() {
                    lane.queued = false;
                }
            }
            // `N42_FRAME_SWEEP_AT_TAKE`: taken whole, it leaves the live index.
            self.frames.retire(&id, prefix);
        }
    }

    /// Takes each (sender, first nonce, end) run out of its lane, one split
    /// a sender, the runs pushed to `out` (to be freed off the lock).
    /// Returns how many transactions left the lanes.
    fn split_runs(
        &mut self,
        runs: &[(Address, u64, u64)],
        out: &mut Vec<BTreeMap<u64, Arc<ValidPoolTransaction<T>>>>,
    ) -> usize {
        let mut removed = 0;
        for (sender, lo, hi) in runs {
            let Some(lane) = self.lanes.get_mut(sender) else { continue };
            let mut run = lane.by_nonce.split_off(lo);
            let mut tail = run.split_off(hi);
            lane.by_nonce.append(&mut tail);
            removed += run.len();
            if lane.by_nonce.is_empty() {
                lane.queued = false;
            }
            out.push(run);
        }
        removed
    }

    /// Whether a frame build's takes are noted and not all out of their
    /// lanes ([`Self::pending`] or a batched settle's [`Self::settling`]).
    pub(crate) const fn takes_unsettled(&self) -> bool {
        !self.pending.is_empty() || !self.settling.is_empty()
    }

    /// The serial part of [`Self::plan_frames`] over `ids`, with the lanes
    /// settled: each frame by reference where [`frames::FrameIndex::check_by_ref`]
    /// can decide it, else by the per-transaction check.
    fn plan_serial(
        &mut self,
        ids: &[B256],
        gas_left: &mut u64,
        segments: &mut Vec<(FrameTxs<T>, usize)>,
        plan: &mut FramePlan,
        times: &mut FrameSelectTimes,
        per_tx: bool,
    ) {
        for &id in ids {
            if *gas_left == 0 {
                break;
            }
            let check =
                if per_tx { frames::ByRef::Slow } else { self.frames.check_by_ref(&id, &self.lanes, *gas_left) };
            match check {
                frames::ByRef::Unusable => plan.skipped += 1,
                frames::ByRef::Whole { txs, gas } => {
                    let taken_list = self.last_build.as_mut().map(|(_, list)| list);
                    let Some((runs, hashes)) = self.frames.runs_and_hashes(&id) else {
                        plan.skipped += 1;
                        continue;
                    };
                    let mut taken_list = taken_list;
                    if let Some(list) = taken_list.as_mut() {
                        list.reserve(txs.len());
                    }
                    let mut taken = 0usize;
                    for run in runs {
                        let Some(lane) = self.lanes.get_mut(&run.sender) else { break };
                        for _ in 0..run.len {
                            // The check under this same lock put each of
                            // the run's nonces at the lane's head in turn.
                            let Some((_, valid)) = lane.by_nonce.pop_first() else { break };
                            self.len -= 1;
                            taken += 1;
                            if let Some(list) = taken_list.as_mut() {
                                list.push(valid);
                            }
                        }
                        if lane.by_nonce.is_empty() {
                            lane.queued = false;
                        }
                    }
                    debug_assert_eq!(taken, txs.len());
                    plan.push_hashes(Arc::clone(hashes), txs.len());
                    plan.frames.push(PlannedFrame { id, len: txs.len(), taken: txs.len() });
                    self.frames.retire(&id, txs.len());
                    times.by_ref += 1;
                    segments.push((txs, taken));
                    *gas_left = gas_left.saturating_sub(gas);
                }
                frames::ByRef::Slow => {
                    times.slow += 1;
                    match self.plan_frame_slow(id, gas_left, plan) {
                        SlowFrame::Skipped => {}
                        SlowFrame::Taken(out, whole) => {
                            let taken = out.len();
                            segments.push((FrameTxs::from(out), taken));
                            if !whole {
                                break;
                            }
                        }
                        SlowFrame::End => break,
                    }
                }
            }
        }
    }

    /// One frame of [`Self::plan_frames`] by the per-transaction check: each
    /// position found in its lane by (sender, nonce) and its hash compared,
    /// the gas summed position by position and the frame cut where it runs
    /// out.
    fn plan_frame_slow(&mut self, id: B256, gas_left: &mut u64, plan: &mut FramePlan) -> SlowFrame<T> {
        let mut out = Vec::new();
        {
            let Some(members) = self.frames.members_of(&id) else {
                plan.skipped += 1;
                return SlowFrame::Skipped;
            };
            // Checked before anything is taken: each position at its
            // sender's lane head, counting this frame's earlier positions
            // of the same sender, and the prefix the gas left allows.
            let mut at_head: AddressHashMap<u64> = AddressHashMap::default();
            let mut usable = true;
            let mut prefix = members.len();
            let mut gas = 0u64;
            for (at, (sender, nonce, hash)) in members.iter().enumerate() {
                let before = at_head.entry(*sender).or_insert(0);
                let Some(lane) = self.lanes.get(sender) else {
                    usable = false;
                    break;
                };
                let head = lane.by_nonce.first_key_value().map(|(nonce, _)| *nonce);
                let held = lane.by_nonce.get(nonce);
                if lane.parked.is_some()
                    || head.and_then(|head| head.checked_add(*before)) != Some(*nonce)
                    || held.is_none_or(|held| held.hash() != hash)
                {
                    usable = false;
                    break;
                }
                let tx_gas = held.map_or(0, |held| held.gas_limit());
                if gas.saturating_add(tx_gas) > *gas_left {
                    prefix = at;
                    break;
                }
                gas += tx_gas;
                *before += 1;
            }
            if !usable {
                plan.skipped += 1;
                return SlowFrame::Skipped;
            }
            if prefix == 0 {
                return SlowFrame::End;
            }
            let mut taken = 0usize;
            let mut taken_hashes: Vec<B256> = Vec::with_capacity(prefix);
            for (sender, nonce, hash) in &members[..prefix] {
                let Some(lane) = self.lanes.get_mut(sender) else { break };
                if lane.by_nonce.first_key_value().map(|(n, _)| *n) != Some(*nonce) {
                    break;
                }
                let Some((_, valid)) = lane.by_nonce.pop_first() else { break };
                self.len -= 1;
                if lane.by_nonce.is_empty() {
                    lane.queued = false;
                }
                if let Some((_, list)) = self.last_build.as_mut() {
                    list.push(Arc::clone(&valid));
                }
                out.push(valid);
                taken_hashes.push(*hash);
                taken += 1;
            }
            if taken == 0 {
                return SlowFrame::End;
            }
            plan.push_hashes(taken_hashes.into(), taken);
            plan.frames.push(PlannedFrame { id, len: members.len(), taken });
            self.frames.retire(&id, taken);
            *gas_left = gas_left.saturating_sub(gas);
            SlowFrame::Taken(out, taken == members.len())
        }
    }

    /// Whether the plan prepared ahead may be the plan of a frame build on
    /// `parent` with `gas_limit`, the lanes drained (`docs/SHARED_EXECUTION_SCOPE.md`
    /// 12). It may when the queue is exactly where the plan left it, less
    /// the build it followed and plus later arrivals:
    /// - no build began since it was made (`after`);
    /// - that build's whole take was forgotten as mined by an own block (the
    ///   hand-off), and that block is `parent` -- so the parent carries every
    ///   nonce the plan's runs start after;
    /// - nothing of that take is still out (`last_build` empty, on another
    ///   parent);
    /// - its gas fits;
    /// - for every sender it draws on, the chain has mined none of its
    ///   nonces (a prune) and the lane holds nothing below them (a
    ///   give-back, an untake, a refusal, a late arrival into a hole): its
    ///   runs are still at their lanes' heads once the parent is applied.
    ///
    /// Frames that arrived since are behind it in arrival order, so the plan
    /// is the one a fresh plan would have made on the queue as it stood
    /// when it was prepared.
    fn prepared_verdict(&self, prepared: &Prepared<T>, parent: B256, gas_limit: u64) -> Result<(), AheadDiscard> {
        self.prepared_verdict_in(prepared, parent, gas_limit, false)
    }

    /// [`Self::prepared_verdict`], with the per-sender part on the worker
    /// pool when `parallel` (`N42_QUEUE_PLAN_SNAPSHOT`: ~150,000 lane
    /// look-ups at the bench tier, under the build's first hold). The same
    /// verdict either way: the first failing sender in the map's order
    /// decides the reason.
    fn prepared_verdict_in(
        &self,
        prepared: &Prepared<T>,
        parent: B256,
        gas_limit: u64,
        parallel: bool,
    ) -> Result<(), AheadDiscard> {
        if prepared.after != self.builds {
            return Err(AheadDiscard::OtherBuild);
        }
        // Road frames planned ahead stand on the gate as it was then: since,
        // a road sender may have had an entry given back to its lane (below
        // the road frames' nonces), or the road was invalidated.
        if prepared.road_epoch != 0 && (prepared.road_epoch != self.road_epoch || !self.road_debt_paid()) {
            return Err(AheadDiscard::Below);
        }
        if self.handed != Some(Handed { build: self.builds, block: Some(parent) }) {
            return Err(AheadDiscard::NotOnItsParent);
        }
        match &self.last_build {
            Some((built_on, taken)) if *built_on != parent && taken.is_empty() => {}
            _ => return Err(AheadDiscard::TakeLeft),
        }
        if prepared.gas_used > gas_limit {
            return Err(AheadDiscard::Gas);
        }
        if let Some(pruning) = self.pruning.as_ref()
            && prepared.lowest.iter().any(|(sender, lowest)| pruning.get(sender).is_some_and(|mined| mined >= lowest))
        {
            return Err(AheadDiscard::Mined);
        }
        if parallel {
            use rayon::prelude::*;
            let lowest: Vec<(&Address, &u64)> = prepared.lowest.iter().collect();
            let lanes = &self.lanes;
            let failed = lowest.par_iter().with_min_len(1024).find_map_first(|(sender, lowest)| {
                let lane = lanes.get(*sender)?;
                if lane.is_stale(**lowest) {
                    return Some(AheadDiscard::Mined);
                }
                lane.by_nonce.first_key_value().is_some_and(|(nonce, _)| nonce < *lowest).then_some(AheadDiscard::Below)
            });
            return failed.map_or(Ok(()), Err);
        }
        for (sender, lowest) in &prepared.lowest {
            let Some(lane) = self.lanes.get(sender) else { continue };
            if lane.is_stale(*lowest) {
                return Err(AheadDiscard::Mined);
            }
            if lane.by_nonce.first_key_value().is_some_and(|(nonce, _)| nonce < lowest) {
                return Err(AheadDiscard::Below);
            }
        }
        Ok(())
    }

    /// The end of a preparation under the lanes' lock, with the plan made
    /// on a taken list of its own (the current build's, `current`, put
    /// back): its takes applied, and the plan stored as [`Prepared`] -- or,
    /// when it holds no frame, what it took given back. Returns whether a
    /// plan was stored; `body_job` gets the hook's work when `with_hook`.
    #[allow(clippy::too_many_arguments)]
    fn store_prepared(
        &mut self,
        current: Option<(B256, Vec<Arc<ValidPoolTransaction<T>>>)>,
        segments: Vec<(FrameTxs<T>, usize)>,
        plan: FramePlan,
        gas_left: u64,
        gas_limit: u64,
        at: std::time::Instant,
        with_hook: bool,
        body_job: &mut Option<BodyJob<T>>,
    ) -> bool {
        let inner = self;
        inner.settle();
        let taken = inner.last_build.take().map(|(_, taken)| taken).unwrap_or_default();
        inner.last_build = current;
        if plan.frames.is_empty() {
            if !taken.is_empty() {
                inner.give_back(taken);
            }
            return false;
        }
        let mut lowest: AddressHashMap<u64> = AddressHashMap::default();
        for frame in &plan.frames {
            let Some((runs, _)) = inner.frames.runs_and_hashes_any(&frame.id) else { continue };
            for run in runs.iter().filter(|run| (run.start as usize) < frame.taken) {
                let entry = lowest.entry(run.sender).or_insert(run.first_nonce);
                *entry = (*entry).min(run.first_nonce);
            }
        }
        let cut = plan.frames.last().is_some_and(|frame| frame.taken < frame.len);
        let after = inner.builds;
        // A clone of each frame's `Arc` (a few hundred), not of its
        // transactions: the hook reads them outside the lock.
        let body = with_hook.then(|| {
            let slot = Arc::new(Mutex::new(BodySlot::default()));
            *body_job = Some((segments.clone(), plan.clone(), Arc::clone(&slot)));
            slot
        });
        let road_epoch = if inner.road_planned > 0 { inner.road_epoch } else { 0 };
        inner.prepared = Some(Prepared {
            after,
            gas_used: gas_limit.saturating_sub(gas_left),
            cut,
            segments,
            plan,
            taken,
            lowest,
            made_at: std::time::Instant::now(),
            prep_us: at.elapsed().as_micros() as u64,
            body,
            road_epoch,
            depth: 1,
        });
        true
    }

    /// Gives a prepared plan's transactions back to the lanes, as a build's
    /// give-back does, and returns the ones the chain has mined (at or below
    /// their lane's watermark) for the caller to free after the lock.
    ///
    /// A second plan (`N42_PLAN_AHEAD_DEPTH=2`) stands on the prepared plan
    /// and goes back with it, first: its frames came after the prepared
    /// plan's, so the lanes (and the road's FIFO) are left as if neither had
    /// been taken.
    fn discard_prepared(&mut self) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let mut mined = self.discard_second(Ahead2Discard::WithFirst);
        mined.extend(self.discard_prepared_only());
        mined
    }

    /// Gives the second plan back (`N42_PLAN_AHEAD_DEPTH=2`), counted under
    /// `reason`, and returns the mined ones as [`Self::discard_prepared`]
    /// does.
    fn discard_second(&mut self, reason: Ahead2Discard) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let Some(second) = self.prepared2.take() else { return Vec::new() };
        note_ahead2(reason);
        let first = self.prepared.replace(second);
        let mined = self.discard_prepared_only();
        self.prepared = first;
        mined
    }

    /// [`Self::discard_prepared`] of the prepared plan alone.
    fn discard_prepared_only(&mut self) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let Some(prepared) = self.prepared.take() else { return Vec::new() };
        let lanes = &self.lanes;
        let (mined, back): (Vec<_>, Vec<_>) = prepared
            .taken
            .into_iter()
            .partition(|t| lanes.get(&t.sender()).is_some_and(|lane| lane.is_stale(t.nonce())));
        for t in &mined {
            self.dropped(Dropped::Mined, t.sender(), t.nonce());
        }
        if !back.is_empty() {
            self.give_back(back);
        }
        mined
    }

    /// Appends a batch taken from the inbox, and the frames noted with it,
    /// to the remainder. Each frame's mark is the remainder count with the
    /// batch in: every transaction of the frame is at or before it.
    fn push_pending(&mut self, batch: Vec<Keyed<T>>, frames: Vec<(NewFrame, Option<FrameTxs<T>>)>) {
        self.pending_in += batch.len() as u64;
        if !batch.is_empty() && !self.pending_segs.is_empty() {
            // Behind a grouped slice: a plain stretch of its own.
            if let Some(PendingSeg::Plain(n)) = self.pending_segs.back_mut() {
                *n += batch.len();
            } else {
                self.pending_segs.push_back(PendingSeg::Plain(batch.len()));
            }
        }
        if !batch.is_empty() {
            // Moved, not copied: a `Vec` becomes the deque in O(1).
            if self.pending_drain.is_empty() {
                self.pending_drain = VecDeque::from(batch);
            } else {
                self.pending_drain.extend(batch);
            }
        }
        let mark = self.pending_in;
        self.pending_frames.extend(frames.into_iter().map(|(frame, txs)| (mark, frame, txs)));
    }

    /// [`Self::push_pending`] for a grouped batch (`N42_TX_QUEUE_DRAIN_RUNS`):
    /// its slices go behind whatever the remainder holds, each a
    /// [`PendingSeg::Runs`], and the frames are marked at the batch's end.
    fn push_runs(&mut self, slices: Vec<RunSlice<T>>, frames: Vec<(NewFrame, Option<FrameTxs<T>>)>) {
        let total: usize = slices.iter().map(|slice| slice.items.len()).sum();
        if total > 0 && self.pending_segs.is_empty() && !self.pending_drain.is_empty() {
            self.pending_segs.push_back(PendingSeg::Plain(self.pending_drain.len()));
        }
        for slice in slices {
            if slice.items.is_empty() {
                continue;
            }
            if self.pending_drain.is_empty() {
                self.pending_drain = VecDeque::from(slice.items);
            } else {
                self.pending_drain.extend(slice.items);
            }
            self.pending_segs.push_back(PendingSeg::Runs(slice.meta));
        }
        self.pending_in += total as u64;
        let mark = self.pending_in;
        self.pending_frames.extend(frames.into_iter().map(|(frame, txs)| (mark, frame, txs)));
    }

    /// Moves up to `budget` transactions of the remainder into their lanes,
    /// in inbox order, and indexes each remainder frame whose last
    /// transaction is now in. Returns how many it moved.
    ///
    /// A grouped slice (`N42_TX_QUEUE_DRAIN_RUNS`) goes in whole or not at
    /// all: a hold that has moved nothing yet takes one past its budget,
    /// one that has moved something stops before a slice that would.
    fn drain_pending(&mut self, budget: usize) -> usize {
        let mut moved = 0usize;
        let at = std::time::Instant::now();
        if self.pending_segs.is_empty() {
            while moved < budget {
                let Some(Keyed { sender, nonce, valid }) = self.pending_drain.pop_front() else { break };
                self.insert_keyed(sender, nonce, valid);
                moved += 1;
            }
        } else {
            while moved < budget {
                let plain = match self.pending_segs.front_mut() {
                    None => break,
                    Some(PendingSeg::Plain(n)) => {
                        let k = (*n).min(budget - moved);
                        *n -= k;
                        Some((k, *n == 0))
                    }
                    Some(PendingSeg::Runs(meta)) => {
                        if moved > 0 && moved + meta.pos.len() > budget {
                            break;
                        }
                        None
                    }
                };
                match plain {
                    Some((k, emptied)) => {
                        if emptied {
                            self.pending_segs.pop_front();
                        }
                        for _ in 0..k {
                            let Some(Keyed { sender, nonce, valid }) = self.pending_drain.pop_front() else { break };
                            self.insert_keyed(sender, nonce, valid);
                        }
                        moved += k;
                    }
                    None => {
                        let Some(PendingSeg::Runs(meta)) = self.pending_segs.pop_front() else { break };
                        moved += self.insert_run_slice(meta);
                    }
                }
            }
        }
        if moved > 0 {
            let took = at.elapsed().as_nanos() as u64;
            LOCK_COUNTERS.drain_insert_ns.fetch_add(took, std::sync::atomic::Ordering::Relaxed);
        }
        self.pending_out += moved as u64;
        while self.pending_frames.front().is_some_and(|(mark, _, _)| *mark <= self.pending_out) {
            let Some((_, frame, txs)) = self.pending_frames.pop_front() else { break };
            self.frames.insert(frame, txs);
        }
        moved
    }

    /// Inserts the grouped slice at the front of `pending_drain`
    /// (`N42_TX_QUEUE_DRAIN_RUNS`) run by run: one lane look-up a run, one
    /// nonce-map search a transaction. The result is the per-transaction
    /// drain's ([`Self::insert_keyed`] in arrival order): the duplicate and
    /// watermark checks are a lane's own and the watermark does not move
    /// during a drain; the senders a slice puts in the arrival order go in
    /// at their first inserted arrival, and the drop samples in arrival
    /// order. With any lane parked a hole fill would unpark and requeue
    /// between arrivals, so the slice then goes in one transaction at a
    /// time in arrival order. Returns how many transactions it moved.
    fn insert_run_slice(&mut self, meta: RunMeta) -> usize {
        let n = meta.pos.len();
        if !self.parked_order.is_empty() {
            let mut items: Vec<(u32, Keyed<T>)> = Vec::with_capacity(n);
            for &pos in &meta.pos {
                let Some(keyed) = self.pending_drain.pop_front() else { break };
                items.push((pos, keyed));
            }
            items.sort_unstable_by_key(|(pos, _)| *pos);
            let moved = items.len();
            for (_, Keyed { sender, nonce, valid }) in items {
                self.insert_keyed(sender, nonce, valid);
            }
            return moved;
        }
        let sampling = self.drops.samples.len() < DROP_SAMPLES;
        let (max_len, lane_max, len) = (self.max_len, self.lane_max, self.len);
        let mut samples: Vec<(u32, Dropped, Address, u64)> = Vec::new();
        let mut pushes: Vec<(u32, Address)> = Vec::new();
        let mut in_order = true;
        let mut inserted = 0usize;
        let mut moved = 0usize;
        let mut start = 0usize;
        for &end in &meta.ends {
            let end = end as usize;
            let Some(sender) = self.pending_drain.front().map(|keyed| keyed.sender) else { break };
            let lane = self.lanes.entry(sender).or_insert_with(|| Lane {
                by_nonce: BTreeMap::new(),
                queued: false,
                mined: None,
                chain_mined: None,
                parked: None,
                road: 0,
            });
            let mut first_in: Option<u32> = None;
            for &pos in &meta.pos[start..end] {
                let Some(Keyed { nonce, valid, .. }) = self.pending_drain.pop_front() else { break };
                moved += 1;
                let full = len + inserted >= max_len || lane.by_nonce.len() >= lane_max;
                match lane.by_nonce.entry(nonce) {
                    std::collections::btree_map::Entry::Occupied(mut held) => {
                        // Outbid by the pool's bump: the new one takes the
                        // slot (R3-P3); a frame holding the old one then
                        // fails its by-pointer check and is not taken whole.
                        if outbids(held.get(), &valid) {
                            held.insert(valid);
                            self.drops.counts[Dropped::Outbid.index()] += 1;
                        } else {
                            self.drops.counts[Dropped::Duplicate.index()] += 1;
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        if lane.mined.is_some_and(|mined| nonce <= mined) {
                            let reason = if lane.chain_mined.is_some_and(|mined| nonce <= mined) {
                                Dropped::Mined
                            } else {
                                Dropped::StaleArrival
                            };
                            self.drops.counts[reason.index()] += 1;
                            if sampling && reason != Dropped::Mined {
                                samples.push((pos, reason, sender, nonce));
                            }
                        } else if full {
                            self.drops.counts[Dropped::Full.index()] += 1;
                            if sampling {
                                samples.push((pos, Dropped::Full, sender, nonce));
                            }
                        } else {
                            slot.insert(valid);
                            inserted += 1;
                            first_in = Some(first_in.map_or(pos, |first| first.min(pos)));
                        }
                    }
                }
            }
            if first_in.is_some() && lane.road != 0 && lane.road == self.road_epoch {
                self.road_debt.insert(sender);
            }
            if let Some(first) = first_in.filter(|_| !lane.queued) {
                lane.queued = true;
                if pushes.last().is_some_and(|(last, _)| *last > first) {
                    in_order = false;
                }
                pushes.push((first, sender));
            }
            start = end;
        }
        self.len += inserted;
        if !in_order {
            pushes.sort_unstable_by_key(|(pos, _)| *pos);
        }
        self.arrivals.extend(pushes.into_iter().map(|(_, sender)| sender));
        if !samples.is_empty() {
            samples.sort_unstable_by_key(|(pos, ..)| *pos);
            let room = DROP_SAMPLES.saturating_sub(self.drops.samples.len());
            self.drops.samples.extend(samples.into_iter().take(room).map(|(_, reason, sender, nonce)| (reason, sender, nonce)));
        }
        let c = &LOCK_COUNTERS;
        c.drain_runs.fetch_add(meta.ends.len() as u64, std::sync::atomic::Ordering::Relaxed);
        c.drain_run_txs.fetch_add(moved as u64, std::sync::atomic::Ordering::Relaxed);
        moved
    }

    /// Queues one transaction the pusher has already wrapped, its sender
    /// and nonce read at the push ([`Keyed`]): this never reads the
    /// transaction itself.
    fn insert_keyed(&mut self, sender: Address, nonce: u64, valid: Arc<ValidPoolTransaction<T>>) {
        let lane = self
            .lanes
            .entry(sender)
            .or_insert_with(|| Lane { by_nonce: BTreeMap::new(), queued: false, mined: None, chain_mined: None, parked: None, road: 0 });
        if let Some(held) = lane.by_nonce.get_mut(&nonce) {
            // Outbid by the pool's bump: the new one takes the slot (R3-P3).
            if outbids(held, &valid) {
                *held = valid;
                self.dropped(Dropped::Outbid, sender, nonce);
            } else {
                self.dropped(Dropped::Duplicate, sender, nonce);
            }
            return;
        }
        if lane.is_stale(nonce) {
            let reason = lane.why_stale(nonce, false);
            self.dropped(reason, sender, nonce);
            return;
        }
        if self.len >= self.max_len || lane.by_nonce.len() >= self.lane_max {
            self.dropped(Dropped::Full, sender, nonce);
            return;
        }
        // The hole a build parked this lane behind, filled: the ingest saw
        // the missing nonce after all, so the lane is offered again at once
        // rather than at the park's expiry.
        let fills = lane.hole_filled_by(nonce);
        let parked = lane.parked.is_some();
        lane.by_nonce.insert(nonce, valid);
        self.len += 1;
        // A road sender's lane is lane debt (`N42_FRAME_ROAD`).
        if lane.road != 0 && lane.road == self.road_epoch {
            self.road_debt.insert(sender);
        }
        // A lane still parked stays out of the order whatever arrives: the
        // flood keeps feeding a gapped sender its *later* nonces, and
        // putting the lane back for each of them would undo the park a few
        // thousand times a second. `readmit_parked` is its other door back.
        if !parked && !lane.queued {
            lane.queued = true;
            self.arrivals.push_back(sender);
        }
        // Counted into the parked total first, then out of it with the
        // rest of the lane: `unpark` subtracts what the lane holds, and by
        // here that includes this transaction.
        if parked {
            self.parked_len += 1;
        }
        if fills {
            self.unpark(sender);
            self.requeue(sender);
        }
    }

    /// Puts transactions a build took back at their nonces; their senders go
    /// to the front so they are offered before anything newer.
    ///
    /// Everything that comes back passes the lane's mined watermark, the
    /// same filter the canonical prune applies: a transaction the chain has
    /// mined must not re-enter the lanes by any door. It can reach here
    /// after its block was pruned -- a build that took it before the block
    /// committed hands its leftovers back when it ends, a second build on
    /// one parent gives the first build's take back, an own block held at a
    /// height the chain settled elsewhere comes back -- and nothing would
    /// remove it a second time.
    fn give_back(&mut self, taken: Vec<Arc<ValidPoolTransaction<T>>>) -> GaveBack {
        if self.road_epoch == 0 {
            return self.give_back_lanes(taken);
        }
        self.give_back_road(taken)
    }

    /// [`Self::give_back`] with the road on (`docs/FRAME_ROAD_DESIGN.md` 2,
    /// "Hand-back"): a road frame given back whole and unmined goes back to
    /// the road's FIFO at its admission place (its senders' `next` already
    /// counts it); one taken before the road's last invalidation goes to the
    /// lanes and is indexed there. Everything else takes the lanes' door;
    /// if a sender on the road is among it -- a road frame given back in
    /// part, or a lanes entry of a road sender -- the road is invalidated
    /// after ([`Self::road_flush`]).
    fn give_back_road(&mut self, taken: Vec<Arc<ValidPoolTransaction<T>>>) -> GaveBack {
        let road = Arc::clone(&self.road);
        let epoch = self.road_epoch;
        let (whole, mut rest) = road.recognize(taken);
        let mut gave = GaveBack::default();
        let mut back = Vec::new();
        let mut revive = Vec::new();
        for frame in whole {
            let mined = frame.members.iter().any(|(sender, nonce)| self.lanes.get(sender).is_some_and(|lane| lane.is_stale(*nonce)));
            if mined {
                rest.extend(frame.txs.iter().cloned());
            } else if frame.epoch == epoch {
                gave.offered += frame.len();
                back.push(frame);
            } else {
                revive.push(frame);
            }
        }
        // A debt sweep's transaction given back is a lane entry below its
        // sender's road frames again: debt for the next sweep, not a reason
        // to invalidate the road ([`Self::sweep_road_debt`]).
        let swept = &self.road_swept;
        let senders: Vec<Address> = rest
            .iter()
            .filter(|t| swept.is_empty() || !swept.contains(&(t.sender(), t.nonce())))
            .map(|t| t.sender())
            .collect();
        let flush = road.any_on_road(&senders);
        for frame in &revive {
            rest.extend(frame.txs.iter().cloned());
        }
        if !rest.is_empty() {
            let lanes = self.give_back_lanes(rest);
            gave.offered += lanes.offered;
            gave.filtered += lanes.filtered;
        }
        for frame in revive {
            self.frames.insert(frame.new_frame(), Some(Arc::clone(&frame.txs)));
        }
        road.hand_back(back);
        if flush {
            self.road_flush(road::FlushReason::GiveBack);
        }
        gave
    }

    /// [`Self::give_back`] by the lanes' door.
    fn give_back_lanes(&mut self, taken: Vec<Arc<ValidPoolTransaction<T>>>) -> GaveBack {
        let revive = self.frames.retired_len() > 0;
        let mut senders: Vec<Address> = Vec::new();
        let mut unparked: Vec<Address> = Vec::new();
        let mut gave = GaveBack::default();
        for valid in taken {
            let sender = valid.sender();
            let nonce = valid.nonce();
            let Some(lane) = self.lanes.get_mut(&sender) else {
                gave.filtered += 1;
                self.dropped(Dropped::NoLane, sender, nonce);
                continue;
            };
            if lane.is_stale(nonce) {
                gave.filtered += 1;
                let reason = lane.why_stale(nonce, true);
                self.dropped(reason, sender, nonce);
                continue;
            }
            gave.offered += 1;
            // `N42_FRAME_SWEEP_AT_TAKE`: a take coming back whole brings its
            // frames back to the live index, each found by its first hash
            // (only for what is offered: a mined one stays aside). A frame
            // only partly returned stays aside: its transactions are
            // frameless at their lanes, and the slow puller and the
            // per-transaction check take them, as before.
            if revive {
                self.frames.revive_by_first(valid.hash());
            }
            // An own block the chain settled elsewhere comes back through
            // here, and it can carry the very nonce a lane is parked
            // behind.
            let fills = lane.hole_filled_by(nonce);
            let fresh = lane.by_nonce.insert(nonce, valid).is_none();
            if fresh {
                self.len += 1;
            }
            // A road sender's lane is lane debt again (`N42_FRAME_ROAD`).
            if lane.road != 0 && lane.road == self.road_epoch {
                self.road_debt.insert(sender);
            }
            let parked = lane.parked.is_some();
            // As in `insert_keyed`: a parked lane comes back through
            // `readmit_parked` and not through a give-back of the very
            // transactions the build could not use.
            if !lane.queued && !parked {
                lane.queued = true;
                senders.push(sender);
            }
            // As in `insert_keyed`: into the parked total first, then out
            // of it with the rest of the lane.
            if parked && fresh {
                self.parked_len += 1;
            }
            if fills {
                self.unpark(sender);
                unparked.push(sender);
            }
        }
        for sender in unparked {
            self.requeue(sender);
        }
        for sender in senders.into_iter().rev() {
            self.arrivals.push_front(sender);
        }
        gave
    }

    /// [`Self::dropped`] for many transactions of one reason, folded: the
    /// count is one add and only the samples still wanted are visited. The
    /// result is that of one [`Self::dropped`] call per item, in order.
    fn dropped_many(&mut self, reason: Dropped, items: impl ExactSizeIterator<Item = (Address, u64)>) {
        self.drops.counts[reason.index()] += items.len() as u64;
        if reason.harmless() {
            return;
        }
        let room = DROP_SAMPLES.saturating_sub(self.drops.samples.len());
        self.drops.samples.extend(items.take(room).map(|(sender, nonce)| (reason, sender, nonce)));
    }

    /// Counts a build's refusal of (sender, nonce); whether it has reached
    /// [`REFUSALS_BEFORE_DROP`].
    fn refused_enough(&mut self, sender: Address, nonce: u64) -> bool {
        let at = refusals_before_drop();
        if at == 0 {
            return false;
        }
        if self.refusals.len() >= REFUSAL_COUNTS_MAX && !self.refusals.contains_key(&(sender, nonce)) {
            self.refusals.clear();
        }
        let count = self.refusals.entry((sender, nonce)).or_insert(0);
        *count = count.saturating_add(1).min(at);
        *count >= at
    }

    /// Records that a transaction left the queue, or never entered it.
    fn dropped(&mut self, reason: Dropped, sender: Address, nonce: u64) {
        self.drops.counts[reason.index()] += 1;
        if self.drops.samples.len() < DROP_SAMPLES && !reason.harmless() {
            self.drops.samples.push((reason, sender, nonce));
        }
    }

    /// [`Self::give_back`] for transactions no block of the chain ever
    /// carried: each sender's watermark drops below the nonce coming back
    /// first, so a watermark raised from a verdict about a block that was
    /// never committed cannot swallow it.
    fn give_back_unmined(&mut self, back: Vec<Arc<ValidPoolTransaction<T>>>) -> GaveBack {
        for valid in &back {
            if let Some(lane) = self.lanes.get_mut(&valid.sender()) {
                lane.unmine(valid.nonce());
            }
        }
        self.give_back(back)
    }

    /// A build found a hole below this sender's head: the account is at
    /// `wanted` and the lane's lowest nonce is above it. The lane is
    /// stepped over until the hole is filled, the chain passes it, or the
    /// park expires ([`Parked`]).
    fn park(&mut self, sender: Address, wanted: u64) {
        let until_build = self.builds.saturating_add(PARK_BUILDS);
        let Some(lane) = self.lanes.get_mut(&sender) else { return };
        // The entry is made here and nowhere else, so a lane cannot be
        // parked without one: a lane that is in neither `arrivals` nor
        // `parked_order` is offered to nothing again, which is loop144's
        // stranded lane. A lane parked again while its entry is still
        // there keeps that entry -- the walk reads the lane's own expiry,
        // not the entry's.
        let fresh = lane.parked.is_none();
        let held = lane.by_nonce.len();
        if fresh {
            // Off, or past the cap: the lane is not parked. It stays in the
            // order and a build pays one refusal for its head, which is what
            // it did before parks existed.
            if self.park_lanes == 0 || self.parked_order.len() >= self.park_lanes {
                self.park_capped = self.park_capped.saturating_add(1);
                return;
            }
        }
        lane.parked = Some(Parked { wanted, until_build });
        if fresh {
            self.parked_len += held;
            self.parked_order.push_back(sender);
        }
    }

    /// Ends a lane's park, whatever ended it, and takes what it holds back
    /// out of [`Inner::parked_len`]. The one door out of a park.
    fn unpark(&mut self, sender: Address) {
        let Some(lane) = self.lanes.get_mut(&sender) else { return };
        if lane.parked.take().is_some() {
            let held = lane.by_nonce.len();
            self.parked_len = self.parked_len.saturating_sub(held);
        }
    }

    /// Puts a lane back in the arrival order if it holds anything and is
    /// not there already. The one door back for a parked lane.
    fn requeue(&mut self, sender: Address) {
        let Some(lane) = self.lanes.get_mut(&sender) else { return };
        if lane.queued || lane.by_nonce.is_empty() {
            return;
        }
        lane.queued = true;
        self.arrivals.push_back(sender);
    }

    /// Offers again every lane whose park has ended -- filled, passed by
    /// the chain, or expired. Run once per build, from
    /// [`TxQueue::best_for_build`]; a prefix walk rather than a scan,
    /// because `parked_order` is all but sorted by expiry.
    fn readmit_parked(&mut self) {
        while let Some(sender) = self.parked_order.front().copied() {
            let build = self.builds;
            // Parks end in the order they were made, so once one is still
            // held the rest are too.
            if self.lanes.get(&sender).is_some_and(|lane| lane.park_holds(build)) {
                break;
            }
            // Expired, or unparked by a door of its own (the hole filled,
            // the chain past it); in the second case the lane may be back
            // in the order already, which `requeue` sees.
            self.unpark(sender);
            self.parked_order.pop_front();
            self.requeue(sender);
        }
    }

    /// What a build could take from the lanes right now: a parked lane's
    /// transactions are queued and unusable, and so are those of a lane the
    /// arrival order does not offer.
    fn usable(&self) -> usize {
        self.lanes.values().filter(|lane| lane.queued).map(|lane| lane.by_nonce.len()).sum()
    }

    /// [`Inner::usable`], walked at most once per [`Inner::lanes_gen`]: the
    /// holds that do not raise it only insert arrivals ([`TxQueue::lock_inner_quiet`]),
    /// so what they changed is what `len` moved less what `parked_len`
    /// moved. (An arrival that puts back a lane holding entries outside
    /// the order -- a build's cursor lane -- adds those entries to the walk
    /// but not here, until the next walk.)
    fn usable_walked(&mut self) -> usize {
        if let Some(walk) = self.usable_cache
            && walk.lanes_gen == self.lanes_gen
        {
            let moved = (self.len as i64 - walk.len as i64) - (self.parked_len as i64 - walk.parked_len as i64);
            return (walk.usable as i64 + moved).max(0) as usize;
        }
        let usable = self.usable();
        self.usable_cache =
            Some(UsableWalk { lanes_gen: self.lanes_gen, usable, len: self.len, parked_len: self.parked_len });
        usable
    }

    /// The parked lanes and what they hold, walked. What
    /// [`Inner::parked_len`] tracks incrementally; the two must agree.
    #[cfg(test)]
    fn parked_walked(&self) -> (usize, usize) {
        self.lanes
            .values()
            .filter(|lane| lane.parked.is_some())
            .fold((0, 0), |(lanes, txs), lane| (lanes + 1, txs + lane.by_nonce.len()))
    }

    /// A canonical block's removal, given each sender's highest mined nonce:
    /// the lanes, then the frame index, then the build's taken list; what
    /// leaves goes to `garbage` for the caller to free after the lock.
    /// Returns how many frames the sweep dropped.
    /// An empty lane for every sender in `highest` that has none, so the
    /// removal records its watermark and a mined transaction still in the
    /// inbox is refused when it drains (`N42_PRUNE_LEAN`, which leaves the
    /// inbox to the builders' drains). Lanes are never removed, so this is
    /// the lane the per-block path's drain would have made.
    fn lane_every_mined(&mut self, highest: &AddressHashMap<u64>) {
        for sender in highest.keys() {
            self.lanes.entry(*sender).or_insert_with(|| Lane {
                by_nonce: BTreeMap::new(),
                queued: false,
                mined: None,
                chain_mined: None,
                parked: None,
                road: 0,
            });
        }
    }

    fn remove_mined_highest(&mut self, highest: &AddressHashMap<u64>, garbage: &mut PruneGarbage<T>) -> usize {
        for (sender, nonce) in highest {
            if let Some(gone) = self.remove_mined_taking(*sender, *nonce, true) {
                garbage.lanes.push(gone);
            }
        }
        // A plan prepared ahead that holds a nonce the chain has now mined
        // can never be used: back to the lanes now (the mined ones freed with
        // the rest of the prune's garbage), not when the next build finds it.
        if self.prepared_holds_mined(highest) {
            let mined = self.discard_prepared();
            garbage.taken.extend(mined);
            note_ahead_discard(AheadDiscard::Mined);
        }
        // A frame any of whose transactions the chain has mined can never
        // be referenced whole again.
        let swept = {
            let Self { frames, lanes, .. } = self;
            frames.sweep_into(lanes, &mut garbage.frames)
        };
        // What a build has taken is not in the lanes, so the removal above
        // misses it; when the build is superseded its transactions are
        // offered again, and a mined one offered again is a stale
        // transaction the builder pays to refuse (42,000 a build in round
        // 38). Forget the mined ones here: one pass, the map read once a
        // run of one sender, the kept ones in their order.
        self.forget_taken_mined(highest, garbage);
        swept
    }

    /// The build's taken list split by a canonical block's highest nonces
    /// per sender: the mined ones to `garbage`, the rest kept in order.
    fn forget_taken_mined(&mut self, highest: &AddressHashMap<u64>, garbage: &mut PruneGarbage<T>) {
        if let Some((_, taken)) = self.last_build.as_mut()
            && !taken.is_empty()
        {
            let all = std::mem::take(taken);
            let mut kept = Vec::with_capacity(all.len());
            let mut run: Option<(Address, Option<u64>)> = None;
            for t in all {
                let sender = t.sender();
                let mined = match run {
                    Some((current, mined)) if current == sender => mined,
                    _ => {
                        let mined = highest.get(&sender).copied();
                        run = Some((sender, mined));
                        mined
                    }
                };
                if mined.is_some_and(|mined| t.nonce() <= mined) {
                    garbage.taken.push(t);
                } else {
                    kept.push(t);
                }
            }
            *taken = kept;
        }
    }

    /// Whether the prepared plan holds a nonce at or below `highest`'s for
    /// its sender (a canonical block mined it).
    /// The second plan (`N42_PLAN_AHEAD_DEPTH=2`) counts too: it goes back
    /// with the prepared plan it stands on.
    fn prepared_holds_mined(&self, highest: &AddressHashMap<u64>) -> bool {
        [self.prepared.as_ref(), self.prepared2.as_ref()].into_iter().flatten().any(|prepared| {
            prepared.lowest.iter().any(|(sender, lowest)| highest.get(sender).is_some_and(|mined| mined >= lowest))
        })
    }

    /// [`Self::remove_mined_from`] for a canonical block.
    fn remove_mined(&mut self, sender: Address, nonce: u64) {
        self.remove_mined_from(sender, nonce, true);
    }

    /// Drops everything at or below `nonce` and raises the watermark;
    /// `from_chain` says whether a canonical block put it there or a build
    /// did ([`Lane::chain_mined`]).
    fn remove_mined_from(&mut self, sender: Address, nonce: u64, from_chain: bool) {
        drop(self.remove_mined_taking(sender, nonce, from_chain));
    }

    /// [`Self::remove_mined_from`], handing back what left the lane rather
    /// than freeing it here, so a caller under the lock can free it after
    /// the lock is released.
    fn remove_mined_taking(
        &mut self,
        sender: Address,
        nonce: u64,
        from_chain: bool,
    ) -> Option<BTreeMap<u64, Arc<ValidPoolTransaction<T>>>> {
        let lane = self.lanes.get_mut(&sender)?;
        lane.mine(nonce, from_chain);
        // The chain has reached or passed the hole: whatever is left in the
        // lane above it is the next thing this sender wants mined.
        let ends_park = lane.chain_passed(nonce);
        let parked = lane.parked.is_some();
        // Nothing at or below the nonce: no split (a split of a lane whose
        // head is above the mined nonce moves the whole tree for nothing,
        // which on a leader is every lane the block's frames came from:
        // the build took them out already).
        let gone = lane.by_nonce.first_key_value().is_some_and(|(first, _)| *first <= nonce).then(|| {
            let keep = lane.by_nonce.split_off(&nonce.saturating_add(1));
            std::mem::replace(&mut lane.by_nonce, keep)
        });
        let dropped = gone.as_ref().map_or(0, BTreeMap::len);
        self.len -= dropped;
        // What left the lane leaves the parked total first, whatever
        // happens to the park itself: `unpark` subtracts what the lane
        // *still* holds, so a park ended in the same breath as a prune
        // used to leave the pruned part counted for ever (loop212 NPb:
        // `parked=640 parked_lanes=0`).
        if parked {
            self.parked_len = self.parked_len.saturating_sub(dropped);
        }
        // A now-empty lane leaves the arrival order when its turn comes.
        if ends_park {
            self.unpark(sender);
            self.requeue(sender);
        }
        gone
    }

    /// Ends the run in progress: the sender it was taking from goes back to
    /// the front of the arrival order if its lane still holds anything, so
    /// the next build offers it first.
    ///
    /// A build stops mid-run whenever the block fills, which at the bench
    /// tier is every full block. Dropping the cursor instead (what the
    /// next build's start did through loop145) left that sender's lane
    /// queued but in neither the order nor the cursor: nothing offered it
    /// again, and its later arrivals joined the same stranded lane. A leader
    /// stranded one sender a block, and by the second half of a 64-view
    /// tenure the stranded lanes held most of what its queue counted -- the
    /// ingest gate closed on that count, the flood stalled, and the leader
    /// built partial and then empty blocks (loop144 A2: 163k, 126k, 32k, 0)
    /// until the next leader, whose lanes were whole, mined them.
    fn end_run(&mut self) {
        let Some((sender, _)) = self.current.take() else { return };
        let Some(lane) = self.lanes.get_mut(&sender) else { return };
        if lane.by_nonce.is_empty() {
            lane.queued = false;
        } else {
            self.arrivals.push_front(sender);
        }
    }

    /// The next transaction: the lowest nonce of the sender at the front of
    /// the arrival order, skipping senders the build marked.
    fn next_ready(&mut self, skipped: &AddressHashSet) -> Option<Arc<ValidPoolTransaction<T>>> {
        // Continue the current sender's run first.
        if let Some((sender, left)) = self.current.take() {
            if left > 0 && !skipped.contains(&sender)
                && let Some(lane) = self.lanes.get_mut(&sender)
                    && let Some((_, valid)) = lane.by_nonce.pop_first() {
                        self.len -= 1;
                        if lane.by_nonce.is_empty() {
                            lane.queued = false;
                        } else if left > 1 {
                            self.current = Some((sender, left - 1));
                        } else {
                            self.arrivals.push_back(sender);
                        }
                        if let Some((_, taken)) = self.last_build.as_mut() {
                            taken.push(Arc::clone(&valid));
                        }
                        return Some(valid);
                    }
            // The run ended, was refused, or the lane emptied: the sender
            // rejoins the rotation if it still has anything.
            if let Some(lane) = self.lanes.get_mut(&sender) {
                if lane.by_nonce.is_empty() {
                    lane.queued = false;
                } else {
                    self.arrivals.push_back(sender);
                }
            }
        }
        let run = self.run;
        let mut passes = self.arrivals.len();
        while passes > 0 {
            passes -= 1;
            let sender = self.arrivals.pop_front()?;
            let Some(lane) = self.lanes.get_mut(&sender) else { continue };
            if lane.by_nonce.is_empty() {
                lane.queued = false;
                continue;
            }
            if skipped.contains(&sender) {
                self.arrivals.push_back(sender);
                continue;
            }
            // Parked behind a hole a build found ([`Parked`]): out of the
            // arrival order, so the build's whole candidate budget goes to
            // lanes that can execute. `park` filed it in `parked_order`
            // already, and that is the door back.
            //
            // The expiry is not tested here: a park this walk meets was set
            // during this build (a park from an earlier build took the lane
            // out of the order the first time the walk reached it, which is
            // within one build), so it cannot have expired yet.
            if lane.parked.is_some() {
                lane.queued = false;
                continue;
            }
            let (_, valid) = lane.by_nonce.pop_first()?;
            self.len -= 1;
            if lane.by_nonce.is_empty() {
                lane.queued = false;
            } else if run > 1 {
                self.current = Some((sender, run - 1));
            } else {
                self.arrivals.push_back(sender);
            }
            if let Some((_, taken)) = self.last_build.as_mut() {
                taken.push(Arc::clone(&valid));
            }
            return Some(valid);
        }
        None
    }
}

/// Past the block's gas, how many frames the parallel planner checks for
/// the ones it passes over; the serial part continues if they run out.
const PLAN_MARGIN: usize = 16;

/// What the parallel planner ([`plan_parallel_over`]) reads: the frame index
/// and the lanes under the lanes' lock ([`LivePlanSource`]), or a plan
/// snapshot's copy of the parts it needs (`snapshot::PlanSnapshot`).
trait PlanSource<T: PoolTransaction>: Sync {
    fn txs_gas_of(&self, id: &B256) -> Option<u64>;
    fn check_runs(&self, id: &B256) -> frames::RunCheck<T>;
    fn runs_and_hashes(&self, id: &B256) -> Option<(&[frames::SenderRun], &Arc<[B256]>)>;
}

/// The frame index and the lanes as they stand, under the lanes' lock.
struct LivePlanSource<'a, T: PoolTransaction> {
    frames: &'a frames::FrameIndex<T>,
    lanes: &'a AddressHashMap<Lane<T>>,
}

impl<T: PoolTransaction> PlanSource<T> for LivePlanSource<'_, T> {
    fn txs_gas_of(&self, id: &B256) -> Option<u64> {
        self.frames.txs_gas_of(id)
    }
    fn check_runs(&self, id: &B256) -> frames::RunCheck<T> {
        self.frames.check_runs(id, self.lanes)
    }
    fn runs_and_hashes(&self, id: &B256) -> Option<(&[frames::SenderRun], &Arc<[B256]>)> {
        self.frames.runs_and_hashes(id)
    }
}

/// The first part of [`Inner::plan_frames`] over `src`: the frames the
/// block's gas reaches (and a few past it, for the ones passed over) checked
/// at once on the worker pool, then decided in arrival order with one
/// counter per sender that more than one of them draws on. Each taken frame
/// is pushed to `noted` as (id, taken prefix), in plan order; nothing of the
/// lanes is touched. Returns where the serial part continues and whether
/// the plan has ended.
#[allow(clippy::too_many_arguments)]
fn plan_parallel_over<T: PoolTransaction, S: PlanSource<T>>(
    src: &S,
    ids: &[B256],
    gas_left: &mut u64,
    segments: &mut Vec<(FrameTxs<T>, usize)>,
    plan: &mut FramePlan,
    times: &mut FrameSelectTimes,
    noted: &mut Vec<(B256, usize)>,
    margin: usize,
) -> (usize, bool) {
    use rayon::prelude::*;
    let check_at = std::time::Instant::now();
    let mut end = 0usize;
    let mut reach = 0u64;
    let mut past = 0usize;
    while end < ids.len() && past <= margin {
        let gas = src.txs_gas_of(&ids[end]).unwrap_or(u64::MAX);
        // A frame of no gas (a snapshot's frame that can take nothing) is
        // decided without a check and costs no margin.
        if reach > *gas_left && gas > 0 {
            past += 1;
        }
        reach = reach.saturating_add(gas);
        end += 1;
    }
    // On the queue's own pool ([`plan_pool`]), not the global one: a plan
    // made while a block executes waited for the global pool's workers --
    // loop351 stage am (`X9FS2`, the frame sweep on, so the checked window
    // is live frames): `start_walk_check_us` p90 8.4 ms, max 152 ms, for a
    // check of 400 frames.
    let checks: Vec<frames::RunCheck<T>> = in_plan_pool(|| {
        ids[..end].par_iter().with_min_len(4).map(|id| src.check_runs(id)).collect()
    });
    // Senders some run needs entries below it taken of, and each frame's
    // runs of those senders: what the decisions below count.
    let shared: AddressHashSet = checks
        .iter()
        .filter_map(|check| match check {
            frames::RunCheck::Ok { below, .. } => Some(below.iter().map(|(_, sender, _)| *sender)),
            _ => None,
        })
        .flatten()
        .collect();
    let draws: Vec<Vec<(u32, Address, u32)>> = if shared.is_empty() {
        Vec::new()
    } else {
        in_plan_pool(|| {
            ids[..end]
            .par_iter()
            .zip(checks.par_iter())
            .map(|(id, check)| match check {
                frames::RunCheck::Ok { .. } => src.runs_and_hashes(id).map_or_else(Vec::new, |(runs, _)| {
                    runs.iter()
                        .enumerate()
                        .filter(|(_, run)| shared.contains(&run.sender))
                        .map(|(idx, run)| (idx as u32, run.sender, run.len))
                        .collect()
                }),
                _ => Vec::new(),
            })
            .collect()
        })
    };
    times.check_us = check_at.elapsed().as_micros() as u64;
    let mut taken_of: AddressHashMap<u64> = AddressHashMap::default();
    for (k, check) in checks.into_iter().enumerate() {
        if *gas_left == 0 {
            return (k, true);
        }
        let (txs, gas) = match check {
            frames::RunCheck::Slow => return (k, false),
            frames::RunCheck::Unusable { gas } => {
                // A frame the gas cuts is checked only as far as the
                // cut: the serial check decides it.
                if gas > *gas_left {
                    return (k, false);
                }
                plan.skipped += 1;
                continue;
            }
            frames::RunCheck::Ok { txs, gas, below } => {
                let draws = draws.get(k).map_or(&[][..], Vec::as_slice);
                if !below.is_empty() {
                    times.counted += 1;
                }
                let at_heads = draws.iter().all(|(idx, sender, _)| {
                    let needs = below.iter().find(|(at, _, _)| at == idx).map_or(0, |(_, _, n)| *n);
                    taken_of.get(sender).copied().unwrap_or(0) == needs
                });
                if !at_heads {
                    if gas > *gas_left {
                        return (k, false);
                    }
                    plan.skipped += 1;
                    continue;
                }
                (txs, gas)
            }
        };
        let id = ids[k];
        let Some((_, hashes)) = src.runs_and_hashes(&id) else { return (k, false) };
        let (prefix, used) = if gas <= *gas_left {
            (txs.len(), gas)
        } else {
            // The frame the block's gas runs out in, cut: its own
            // transactions' gas, the one frame read here.
            let mut used = 0u64;
            let mut prefix = 0usize;
            for tx in txs.iter() {
                let tx_gas = tx.gas_limit();
                if used.saturating_add(tx_gas) > *gas_left {
                    break;
                }
                used += tx_gas;
                prefix += 1;
            }
            (prefix, used)
        };
        if prefix == 0 {
            return (k, true);
        }
        for (_, sender, len) in draws.get(k).map_or(&[][..], Vec::as_slice) {
            // Runs are in position order; a cut frame's runs past the cut
            // take nothing, and the plan ends with it anyway.
            *taken_of.entry(*sender).or_insert(0) += u64::from(*len);
        }
        plan.push_hashes(Arc::clone(hashes), prefix);
        plan.frames.push(PlannedFrame { id, len: txs.len(), taken: prefix });
        noted.push((id, prefix));
        times.by_ref += 1;
        segments.push((txs, prefix));
        *gas_left = gas_left.saturating_sub(used);
        if prefix < hashes.len() {
            return (k + 1, true);
        }
    }
    (end, false)
}

/// The builder's iterator over the queue. Implements reth's
/// [`BestTransactions`], so the payload builder takes it in place of the
/// pool's.
pub struct QueueBest<T: PoolTransaction> {
    /// A frame build's frames not yet handed out, in plan order: each
    /// frame's shared transactions, the next position to hand out and how
    /// many were taken from its start. A transaction is cloned out of its
    /// frame only when handed to the builder (on the builder's puller), so
    /// the selection itself touches no transaction.
    segments: VecDeque<(FrameTxs<T>, usize, usize)>,
    queue: TxQueue<T>,
    skipped: AddressHashSet,
    /// Transactions taken under one lock and not yet handed to the builder.
    /// `N42_TX_QUEUE_BATCH=<n>` sets how many are taken at a time; 1 (the
    /// default) locks once per transaction, which at the bench tier was
    /// ~100 ms of a full block's build, 0.6 us a transaction, in the lock
    /// and the inbox drain alone.
    buffer: VecDeque<Arc<ValidPoolTransaction<T>>>,
    batch: usize,
    /// A frame build ([`TxQueue::frames_for_build`]): only the planned
    /// frames, already in `buffer`, are offered; the lanes are not walked.
    frame_mode: bool,
    /// A frame build's first refusal: nothing more is offered, since a body
    /// with a hole in a frame is not frame-aligned.
    frames_ended: bool,
    /// The body made with the prepared plan this build stands on, when the
    /// plan was used whole (not topped up) and a hook made one.
    prepared_body: Option<Arc<Mutex<BodySlot>>>,
    /// A walk drains the inbox on every refill (`true`, [`TxQueue::best_for_build`])
    /// or takes only what the lanes held at its start (`false`,
    /// [`TxQueue::best_for_walk`]).
    drain: bool,
    /// A non-draining walk that ended because frames began arriving.
    walk_cut_short: bool,
    /// A frame build that swept the road's lane debt
    /// ([`TxQueue::frames_for_build`], `N42_ROAD_DEBT_SWEEP`): `buffer`
    /// holds the swept transactions and nothing else is offered.
    debt_sweep: bool,
}

/// Where a frame build's selection ([`TxQueue::frames_for_build_timed`])
/// spent its time, in microseconds, and how it decided its frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrameSelectTimes {
    /// Waiting for the lanes' lock.
    pub lock_us: u64,
    /// The build's opening under it: the inbox drained, the previous
    /// build's take given back, parked lanes readmitted.
    pub begin_us: u64,
    /// The plan: the frames checked and taken.
    pub plan_us: u64,
    /// Of `plan_us`, listing the live frame ids in arrival order.
    pub ids_us: u64,
    /// Of `plan_us`, the parallel check of the frames the gas reaches.
    pub check_us: u64,
    /// Of `plan_us`, applying the parallel part's takes before a serial
    /// part (0 when the plan ended in the parallel part: the takes are
    /// applied off the selection).
    pub settle_us: u64,
    /// Frames decided and taken by reference.
    pub by_ref: usize,
    /// Frames that went through the per-transaction check.
    pub slow: usize,
    /// Of `by_ref`, frames whose decision read the per-sender counters (a
    /// sender with entries below the frame's run in its lane).
    pub counted: usize,
    /// `N42_PLAN_AHEAD`: 0 the plan was made here, 1 it was prepared ahead
    /// and used as it was, 2 prepared ahead and topped up here (`plan_us`
    /// and the counters above are then the top-up's).
    pub ahead: u8,
    /// A used prepared plan's age at use, and its preparation's time.
    pub ahead_age_us: u64,
    /// Of a used prepared plan, how long its preparation took (lock wait
    /// included).
    pub ahead_prep_us: u64,
    /// Transactions the top-up added.
    pub ahead_topup_txs: usize,
    /// `N42_PLAN_AHEAD_DEPTH=2`: the depth of the used prepared plan (0 none
    /// used, 1 made for this build, 2 made as the second plan a build
    /// earlier and promoted by the previous build).
    pub ahead_depth: u8,
    /// `N42_PLAN_AHEAD_DEPTH=2`: a second plan stood behind the prepared
    /// plan at this start: 0 none, 1 promoted (for the next build), 2 given
    /// back (with a discarded plan, or before a top-up).
    pub ahead2: u8,
    /// Why a prepared plan was not used, when there was one.
    pub ahead_discard: Option<AheadDiscard>,
    /// `N42_PLAN_AHEAD_WAIT_MS`: how long this build's start waited for the
    /// continuous preparation's plan, and whether the wait ran out.
    pub ahead_wait_us: u64,
    /// Whether the wait above ran out before the plan was full.
    pub ahead_wait_timeout: bool,
    /// A topped-up plan's discarded body (`N42_PLAN_AHEAD_BODY`) freed on
    /// the build's thread under the lanes' lock, us (0 with
    /// `N42_PLAN_AHEAD_ROAD_RETRY=1`, which frees it on a thread of its own).
    pub ahead_body_drop_us: u64,
    /// The live frame index's size at this build's start, the frames that
    /// left it at a take since the previous build's start
    /// (`N42_FRAME_SWEEP_AT_TAKE`), and the frames it has refused at
    /// [`MAX_FRAMES`] since the process started.
    pub frames_index: usize,
    /// Frames that left the index at a take since the previous start.
    pub frames_swept_at_take: u64,
    /// Frames refused at the bound, since the process started.
    pub frames_refused_at_cap: u64,
}

/// How a frame build selects ([`Inner::plan_frames`]); the plan is the
/// same in every mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectMode {
    /// The frames the gas reaches checked at once, the lanes' update left
    /// to [`Inner::settle`] (`N42_FRAME_SELECT_PARALLEL`, the default).
    Parallel,
    /// Each frame checked and taken in turn, by reference where it can be.
    Serial,
    /// Each frame by the per-transaction check (the selection before
    /// frames were taken by reference); for the tests' comparison.
    #[cfg_attr(not(test), allow(dead_code))]
    PerTx,
}

/// What [`Inner::plan_frame_slow`] did with one frame.
enum SlowFrame<T: PoolTransaction> {
    /// Not whole-usable: passed over.
    Skipped,
    /// Taken, whole (`true`) or cut to the gas left (`false`, the plan's end).
    Taken(Vec<Arc<ValidPoolTransaction<T>>>, bool),
    /// Nothing of it fits or could be taken: the plan ends here.
    End,
}

/// `N42_FRAME_SELECT_PARALLEL`, on unless `0`: a frame build checks the
/// frames the gas reaches at once on the worker pool and leaves the lanes'
/// update to [`Inner::settle`] ([`Inner::plan_parallel`]). Off, every frame
/// is checked and taken in turn. The plan is the same either way.
fn frame_select_parallel() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_FRAME_SELECT_PARALLEL", true))
}

/// `N42_TX_QUEUE_BATCH`, read once.
fn queue_batch() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| std::env::var("N42_TX_QUEUE_BATCH").ok().and_then(|v| v.parse().ok()).filter(|n| *n >= 1).unwrap_or(1))
}

/// Transactions a build took and gives back, indexed by allocation so that
/// [`Inner::untake_all`] forgets them from the build's taken list in one
/// pass. Built outside the queue's lock.
struct Returned<T: PoolTransaction> {
    transactions: Vec<Arc<ValidPoolTransaction<T>>>,
    /// How many times each allocation is returned.
    by_ptr: std::collections::HashMap<usize, u32>,
}

impl<T: PoolTransaction> Returned<T> {
    fn new(transactions: Vec<Arc<ValidPoolTransaction<T>>>) -> Self {
        let mut by_ptr = std::collections::HashMap::with_capacity(transactions.len());
        for transaction in &transactions {
            *by_ptr.entry(Arc::as_ptr(transaction) as usize).or_insert(0u32) += 1;
        }
        Self { transactions, by_ptr }
    }
}

impl<T: PoolTransaction> Inner<T> {
    /// Gives a build's untaken transactions back and forgets that the build
    /// took them: one pass over the taken list, then [`Self::give_back`]
    /// (which keeps each sender's nonces in their lane's order).
    ///
    /// The per-transaction untake this replaces searched the taken list from
    /// the back and removed from the middle of it for every transaction:
    /// quadratic in the selection. A refused chained build gives back a
    /// whole block (163,000 transactions) and held the lock 4,866 ms doing
    /// it (loop323 Ab, the tenure handover).
    fn untake_all(&mut self, returned: Returned<T>) {
        let Returned { transactions, mut by_ptr } = returned;
        if let Some((_, taken)) = self.last_build.as_mut()
            && !taken.is_empty()
        {
            taken.retain(|t| match by_ptr.get_mut(&(Arc::as_ptr(t) as usize)) {
                Some(count) if *count > 0 => {
                    *count -= 1;
                    false
                }
                _ => true,
            });
        }
        self.give_back(transactions);
    }
}

impl<T: PoolTransaction> QueueBest<T> {
    /// Whether this is a frame build that swept the road's lane debt as
    /// plain transactions (`N42_ROAD_DEBT_SWEEP`): its frame plan is empty,
    /// and the build takes what it offers instead of walking the lanes.
    pub const fn is_debt_sweep(&self) -> bool {
        self.debt_sweep
    }

    /// Whether this non-draining walk ended early because frames began
    /// arriving ([`TxQueue::best_for_walk`]).
    pub const fn walk_cut_short(&self) -> bool {
        self.walk_cut_short
    }

    /// The body made with the prepared plan this build stands on
    /// (`N42_PLAN_AHEAD_BODY=1`, [`TxQueue::set_plan_ahead_hook`]): only when
    /// the plan was used whole, once. [`PreparedBodyTake::Late`] when the
    /// hook had not finished.
    pub fn take_prepared_body(&mut self) -> PreparedBodyTake {
        self.take_prepared_body_within(std::time::Duration::ZERO).0
    }

    /// [`Self::take_prepared_body`], waiting up to `bound` for a body the
    /// hook is still making (polled every 50 us; a hook that ends without a
    /// body ends the wait). Returns the take and the time waited, us. A zero
    /// `bound` is the plain take.
    pub fn take_prepared_body_within(&mut self, bound: std::time::Duration) -> (PreparedBodyTake, u64) {
        let (take, waited_us, _) = self.take_prepared_body_probed(bound);
        (take, waited_us)
    }

    /// [`Self::take_prepared_body_within`], with the slot of a body that was
    /// [`PreparedBodyTake::Late`] still being made, to read later when its
    /// hook ended ([`LateBody::finished`]).
    pub fn take_prepared_body_probed(
        &mut self,
        bound: std::time::Duration,
    ) -> (PreparedBodyTake, u64, Option<LateBody>) {
        let Some(slot) = self.prepared_body.take() else { return (PreparedBodyTake::None, 0, None) };
        let at = std::time::Instant::now();
        // A deferred body is being made by the preparer right now: waited
        // for (bounded), as cheaper than making its parts inline.
        let bound = if slot.lock().deferred { bound.max(DEFERRED_BODY_WAIT_CAP) } else { bound };
        loop {
            let mut held = slot.lock();
            if let Some(body) = held.body.take() {
                return (PreparedBodyTake::Ready(body, held.made_us), at.elapsed().as_micros() as u64, None);
            }
            if held.done || at.elapsed() >= bound {
                let late = (!held.done).then(|| LateBody(Arc::clone(&slot)));
                return (PreparedBodyTake::Late, at.elapsed().as_micros() as u64, late);
            }
            drop(held);
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
    }


    /// A frame build's planned frames not yet handed out, all at once, in
    /// plan order: each frame's shared transactions and the range of them
    /// still to hand out. The iterator then offers nothing of them, and they
    /// are not given back when it is dropped: the caller owns them, as it
    /// owns what `next` hands it. Empty for a build that is not a frame
    /// build.
    ///
    /// What lets a build take its block by frame rather than by 200,000
    /// `next` calls on a puller thread (`N42_PULL_BY_FRAMES`); the caller
    /// still makes its own `Arc` of each transaction, on as many threads as
    /// it likes.
    pub fn take_frame_segments(&mut self) -> Vec<(FrameTxs<T>, usize, usize)> {
        if !self.frame_mode || self.frames_ended {
            return Vec::new();
        }
        std::mem::take(&mut self.segments).into_iter().collect()
    }

    /// Returns a transaction taken but not built to the queue, and forgets
    /// that the build took it. The taken list ends with the buffered ones,
    /// so the search from the back is short.
    fn untake(inner: &mut Inner<T>, transaction: Arc<ValidPoolTransaction<T>>) {
        if let Some((_, taken)) = inner.last_build.as_mut()
            && let Some(at) = taken.iter().rposition(|t| Arc::ptr_eq(t, &transaction)) {
                taken.remove(at);
            }
        inner.give_back(vec![transaction]);
    }
}

impl<T: PoolTransaction> Drop for QueueBest<T> {
    fn drop(&mut self) {
        // A frame build's frames not handed out go back as its buffer does.
        for (txs, next, end) in std::mem::take(&mut self.segments) {
            self.buffer.extend(txs.get(next..end).into_iter().flatten().cloned());
        }
        if self.buffer.is_empty() {
            return;
        }
        // Indexed before the lock is taken: under it the give-back is one
        // pass over the build's taken list and one insert a transaction.
        let returned = Returned::new(self.buffer.drain(..).collect());
        let mut inner = self.queue.lock_inner();
        inner.untake_all(returned);
    }
}

impl<T: PoolTransaction> std::fmt::Debug for QueueBest<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueBest").field("skipped", &self.skipped.len()).finish()
    }
}

impl<T: PoolTransaction> Iterator for QueueBest<T> {
    type Item = Arc<ValidPoolTransaction<T>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.frame_mode {
            // What is left in the buffer after the end goes back on drop.
            if self.frames_ended {
                return None;
            }
            while let Some((txs, next, end)) = self.segments.front_mut() {
                if *next < *end
                    && let Some(transaction) = txs.get(*next)
                {
                    *next += 1;
                    return Some(Arc::clone(transaction));
                }
                self.segments.pop_front();
            }
            return self.buffer.pop_front();
        }
        loop {
            if let Some(transaction) = self.buffer.pop_front() {
                // A sender the build refused meanwhile: its buffered
                // transactions go back rather than to the builder.
                if self.skipped.contains(&transaction.sender()) {
                    let mut inner = self.queue.lock_inner();
                    Self::untake(&mut inner, transaction);
                    continue;
                }
                return Some(transaction);
            }
            if !self.drain {
                if self.walk_cut_short {
                    return None;
                }
                // Checked once a refill, before the lanes' lock (the check
                // takes it itself): frames arriving mid-walk end the walk, and
                // the build seals what it gathered.
                if self.queue.frames_arriving() {
                    self.walk_cut_short = true;
                    tracing::info!(
                        target: "n42.tx_queue",
                        walk_cut_short = true,
                        "frames began arriving during a frame-mode walk; the walk ends here"
                    );
                    return None;
                }
            }
            let mut inner = self.queue.lock_inner();
            if self.drain {
                self.queue.drain_inbox_block(&mut inner);
            }
            if self.batch <= 1 {
                return inner.next_ready(&self.skipped);
            }
            for _ in 0..self.batch {
                match inner.next_ready(&self.skipped) {
                    Some(transaction) => self.buffer.push_back(transaction),
                    None => break,
                }
            }
            if self.buffer.is_empty() {
                return None;
            }
        }
    }
}

impl<T: PoolTransaction> BestTransactions for QueueBest<T> {
    /// The build refused this transaction: it goes back where it was and the
    /// sender's later nonces are not offered again in this build. A stale
    /// one (nonce below the account's) is dropped instead.
    fn mark_invalid(&mut self, transaction: &Self::Item, kind: InvalidPoolTransactionError) {
        if self.frame_mode {
            self.frames_ended = true;
        }
        let sender = transaction.sender();
        let stale = matches!(&kind, InvalidPoolTransactionError::Consensus(err) if err.is_nonce_too_low());
        if stale {
            let nonce = transaction.nonce();
            let mut inner = self.queue.lock_inner();
            // Only the chain can say a nonce is behind it.
            //
            // A build's state is its parent's, and a parent is not always a
            // block consensus keeps. loop214 Pd node2 ran three builds at
            // once for heights 637-639 that were already committed
            // (`a build on another parent was superseded` twice in half a
            // second, `forgotten=0` on the hand-off of 639); each stood on a
            // block of its own that the chain replaced, and each was offered
            // a sender's run of 64 that its own state had already executed.
            // It refused them one at a time as behind the chain, and each
            // refusal took one more nonce out of the queue for good. The
            // chain had mined none of them: the sender's account stayed at 0
            // while its lane started at 64, 192, 320 -- whole multiples of
            // the run a build takes -- and every later nonce of that sender
            // queued behind the hole for the rest of the leg. Twenty-nine
            // senders on that node, `(sender, 0, 64)` and `(sender, 0, 256)`
            // on the holes line, and none of them gapped on any other node.
            //
            // So the verdict is acted on only as far as a canonical block
            // has confirmed it. Past that the transaction goes back the
            // ordinary way, to be offered again and removed by the prune if
            // the chain really does mine it.
            let confirmed = inner.lanes.get(&sender).is_some_and(|lane| lane.chain_mined(nonce));
            if !confirmed {
                inner.dropped(Dropped::StaleUnconfirmed, sender, nonce);
                drop(inner);
                self.skipped.insert(sender);
                let mut inner = self.queue.lock_inner();
                if let Some((_, taken)) = inner.last_build.as_mut()
                    && let Some(at) = taken.iter().rposition(|t| Arc::ptr_eq(t, transaction))
                {
                    taken.remove(at);
                }
                inner.give_back(vec![Arc::clone(transaction)]);
                return;
            }
            // The chain is past this nonce. It used to be left in the build's
            // taken list -- not given back, but not forgotten either -- so the
            // next give-back on that parent put it in the lanes again, and
            // every build of this leader took it, refused it and gave it back
            // (round 44). Drop it and everything below it for this sender,
            // and mark the lane so no give-back can bring it back.
            //
            // The sender is deliberately not skipped for the rest of this
            // build: its higher nonces are what the chain wants next, and
            // this one being stale says nothing against them.
            if let Some((_, taken)) = inner.last_build.as_mut()
                && let Some(at) = taken.iter().rposition(|t| Arc::ptr_eq(t, transaction))
            {
                taken.remove(at);
            }
            inner.dropped(Dropped::StaleRefusal, sender, nonce);
            inner.remove_mined_from(sender, nonce, true);
            return;
        }
        self.skipped.insert(sender);
        let mut inner = self.queue.lock_inner();
        if let Some((_, taken)) = inner.last_build.as_mut() {
            // The refused transaction is the one just yielded or one of the
            // few buffered after it: found from the back. A scan of
            // everything the build took (165,000 at the bench tier, once
            // per refused sender) was most of a full block's loop tail.
            if let Some(at) = taken.iter().rposition(|t| Arc::ptr_eq(t, transaction)) {
                taken.remove(at);
            }
        }
        // Refused for what it is rather than where it stands (R3-P2).
        if let InvalidPoolTransactionError::Consensus(err) = &kind
            && !matches!(err, InvalidTransactionError::NonceNotConsistent { .. })
            && inner.refused_enough(sender, transaction.nonce())
        {
            let nonce = transaction.nonce();
            inner.dropped(Dropped::Refused, sender, nonce);
            return;
        }
        if let InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent {
            tx,
            state,
        }) = &kind
            && tx > state {
                inner.gaps.push((sender, *state, *tx));
                // Nothing in this lane can execute until the hole is
                // filled, and its head is what every build is offered
                // first: stepped over until then ([`Parked`]).
                inner.park(sender, *state);
            }
        inner.give_back(vec![Arc::clone(transaction)]);
    }

    fn no_updates(&mut self) {}

    fn set_skip_blobs(&mut self, _skip_blobs: bool) {}
}

static GLOBAL: OnceLock<Option<Box<dyn Any + Send + Sync>>> = OnceLock::new();

/// Installs the fleet-wide queue for `T`, once. Returns whether this call
/// installed it.
pub fn install<T: PoolTransaction + 'static>(queue: TxQueue<T>) -> bool {
    GLOBAL.set(Some(Box::new(queue))).is_ok()
}

/// The installed queue for `T`, if one was installed with that type.
pub fn global<T: PoolTransaction + 'static>() -> Option<TxQueue<T>> {
    GLOBAL.get()?.as_ref()?.downcast_ref::<TxQueue<T>>().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Signature, TxKind, U256};
    use reth_transaction_pool::EthPooledTransaction;

    fn tx(sender_seed: u8, nonce: u64) -> EthPooledTransaction {
        use alloy_consensus::{Signed, TxEip1559};
        let inner = TxEip1559 { chain_id: 1, nonce, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(9)), value: U256::from(1), ..Default::default() };
        let signed = Signed::new_unchecked(inner, Signature::test_signature(), Default::default());
        let recovered = reth_primitives_traits::Recovered::new_unchecked(reth_ethereum_primitives::TransactionSigned::from(signed), Address::repeat_byte(sender_seed));
        EthPooledTransaction::new(recovered, 120)
    }

    /// A block's worth of transactions for `round`: one lane per sender,
    /// `per` nonces each, with addresses that do not collide across rounds.
    /// A free function rather than a closure, because the bench's ingest
    /// thread builds them too.
    fn block_of(senders: u64, per: u64, round: u64) -> Vec<EthPooledTransaction> {
        let mut all = Vec::with_capacity((senders * per) as usize);
        for n in 0..per {
            for sn in 0..senders {
                let mut a = [0u8; 20];
                a[..8].copy_from_slice(&(sn + 1).to_be_bytes());
                a[8..12].copy_from_slice(&(round as u32).to_be_bytes());
                all.push(tx_hashed(Address::from(a), n));
            }
        }
        all
    }

    /// [`tx_of`] with a hash of its own. The fixtures here leave the cached
    /// hash at zero, which is fine for a queue keyed by sender and nonce and
    /// not for one looked up by hash.
    fn tx_hashed(sender: Address, nonce: u64) -> EthPooledTransaction {
        use alloy_consensus::{Signed, TxEip1559};
        let inner = TxEip1559 { chain_id: 1, nonce, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(9)), value: U256::from(1), ..Default::default() };
        // Keccak, because a real transaction hash is one: the index shards
        // on the hash's first byte, and a fixture whose hashes all begin
        // with the same byte would measure one shard rather than the index.
        let mut seed = [0u8; 28];
        seed[..20].copy_from_slice(sender.as_slice());
        seed[20..].copy_from_slice(&nonce.to_be_bytes());
        let signed = Signed::new_unchecked(inner, Signature::test_signature(), alloy_primitives::keccak256(seed));
        let recovered = reth_primitives_traits::Recovered::new_unchecked(reth_ethereum_primitives::TransactionSigned::from(signed), sender);
        EthPooledTransaction::new(recovered, 120)
    }

    fn tx_of(sender: Address, nonce: u64) -> EthPooledTransaction {
        use alloy_consensus::{Signed, TxEip1559};
        let inner = TxEip1559 { chain_id: 1, nonce, gas_limit: 21_000, max_fee_per_gas: 10, max_priority_fee_per_gas: 1, to: TxKind::Call(Address::repeat_byte(9)), value: U256::from(1), ..Default::default() };
        let signed = Signed::new_unchecked(inner, Signature::test_signature(), Default::default());
        let recovered = reth_primitives_traits::Recovered::new_unchecked(reth_ethereum_primitives::TransactionSigned::from(signed), sender);
        EthPooledTransaction::new(recovered, 120)
    }

    /// What the by-hash index costs the two sides that matter, at the bench
    /// tier and with an ingest running at the same time.
    ///
    /// The builder's pull is the number that decides whether the compact
    /// body may be turned on at all: loop195 P2 read `par_pull_ms` 98-106
    /// against P1's 17-26, and an idle single-threaded drain measurement
    /// (+30-44 ns a transaction) had not predicted it. What it measures, in
    /// order: the pusher's own cost, the drain into the lanes, the builder's
    /// walk over a block's worth, and a block's assembly look-ups -- the
    /// last two with an ingest thread pushing into the same queue
    /// throughout, because that is the only way the contention this is
    /// about appears at all.
    ///
    /// `RAYON_NUM_THREADS=16 taskset -c 0-31 cargo test --release -p
    /// n42-tx-queue --lib bench_hash_index -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing"]
    fn bench_hash_index() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let senders = 6_000u64;
        let per = 27u64;
        let block = (senders * per) as usize;
        // Four blocks in the lanes before the build, as the bench's pool is
        // sized (loop194 X2), so the walk is over a deep queue.
        let depth = 4u64;
        let build = |round: u64| block_of(senders, per, round);
        // Both orders, because the second leg in a process runs on a warmer
        // and more fragmented heap than the first and that alone is worth a
        // few milliseconds of the builder's walk.
        let legs: Vec<(&str, TxQueue<EthPooledTransaction>)> = vec![
            ("without", TxQueue::<EthPooledTransaction>::with_run_length(64)),
            (
                "with   ",
                TxQueue::<EthPooledTransaction>::with_run_length(64).with_hash_index(block * 8),
            ),
            (
                "with   ",
                TxQueue::<EthPooledTransaction>::with_run_length(64).with_hash_index(block * 8),
            ),
            ("without", TxQueue::<EthPooledTransaction>::with_run_length(64)),
        ];
        for (what, queue) in legs {
            // The lanes, filled to the bench's depth.
            for round in 0..depth {
                queue.push(build(round));
            }
            queue.drain_now();
            let wanted = build(depth);
            let hashes: Vec<B256> = wanted.iter().map(|t| *t.hash()).collect();
            let at = std::time::Instant::now();
            queue.push(wanted);
            let push = at.elapsed();
            let at = std::time::Instant::now();
            queue.drain_now();
            let drain = at.elapsed();

            // An ingest pushing throughout the two measurements below, as
            // one runs on the fleet: batches of 500, the shape a flood frame
            // arrives in, and transactions built *before* the thread starts
            // -- a thread that built them itself spent the whole measurement
            // building and pushed nothing.
            let feed: Vec<EthPooledTransaction> =
                (depth + 1..depth + 3).flat_map(|round| block_of(senders, per, round)).collect();
            let started = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let pusher = {
                let queue = queue.clone();
                let stop = Arc::clone(&stop);
                let started = Arc::clone(&started);
                std::thread::spawn(move || {
                    let mut pushed = 0usize;
                    for chunk in feed.chunks(500) {
                        started.store(true, Ordering::Relaxed);
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        queue.push(chunk.to_vec());
                        pushed += chunk.len();
                    }
                    pushed
                })
            };
            // Let it get going, so the measurements below overlap it rather
            // than race its first push.
            while !started.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }

            // The builder's walk: a block's worth out of the queue, the way
            // the puller thread takes it.
            let at = std::time::Instant::now();
            let mut best = queue.best_for_build(B256::repeat_byte(1));
            let mut taken = 0usize;
            for t in best.by_ref() {
                std::hint::black_box(&t);
                taken += 1;
                if taken == block {
                    break;
                }
            }
            let pull = at.elapsed();
            drop(best);

            // A block's assembly, on the worker pool, against the same
            // queue the ingest is still writing to.
            let at = std::time::Instant::now();
            let found = queue.get_by_hashes(&hashes).iter().filter(|t| t.is_some()).count();
            let lookup = at.elapsed();
            stop.store(true, Ordering::Relaxed);
            let pushed = pusher.join().unwrap_or(0);

            eprintln!(
                "{what} index: push {:>7.1} ms ({:>4.0} ns/tx) | drain {:>7.1} ms ({:>4.0} ns/tx) | \
                 builder pull {taken} in {:>7.1} ms ({:>4.0} ns/tx) | look {block} up in {:>6.1} ms \
                 ({:>4.0} ns/tx), found {found} | ingest pushed {pushed} meanwhile",
                push.as_secs_f64() * 1e3,
                push.as_nanos() as f64 / block as f64,
                drain.as_secs_f64() * 1e3,
                drain.as_nanos() as f64 / block as f64,
                pull.as_secs_f64() * 1e3,
                pull.as_nanos() as f64 / taken.max(1) as f64,
                lookup.as_secs_f64() * 1e3,
                lookup.as_nanos() as f64 / block as f64,
            );
        }
    }

    /// A transaction a build has taken, and one an own block is holding, are
    /// still found by hash: a follower that was leader a moment ago has to
    /// assemble the block after its own out of the same queue, and both of
    /// those have left the lanes.
    #[test]
    fn the_index_still_holds_what_a_build_took_and_what_a_block_holds() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(1).with_hash_index(64);
        let first = tx_hashed(Address::repeat_byte(1), 0);
        let second = tx_hashed(Address::repeat_byte(2), 0);
        let (taken, held) = (*first.hash(), *second.hash());
        queue.push(vec![first, second]);
        queue.drain_now();

        // One goes out with a build and stays out until the build is given
        // back; the other is carried away by an own block the chain has not
        // settled yet.
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        let taken_tx = best.next().expect("a build takes one");
        let held_tx = best.next().expect("and the other");
        drop(best);
        let removed = queue.remove_mined_batch_collecting([(held_tx.sender(), held_tx.nonce())]);
        queue.hold_own_block(1, B256::repeat_byte(9), removed);
        assert_eq!(taken_tx.hash(), &taken);

        let found = queue.get_by_hashes(&[taken, held]);
        assert!(found[0].is_some(), "the build's transaction is still findable");
        assert!(found[1].is_some(), "and so is the held block's");
        assert_eq!(queue.hash_index_len(), 2);
    }

    /// The sender look-up the follower's import uses: the address this node
    /// recorded when the transaction arrived, for what the index holds, and
    /// a plain miss for everything else -- a transaction that never came
    /// this way, and a queue that keeps no index at all.
    #[test]
    fn the_index_hands_back_the_sender_it_recorded() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(1).with_hash_index(64);
        let sender = Address::repeat_byte(3);
        let one = tx_hashed(sender, 0);
        let hash = *one.hash();
        let elsewhere = *tx_hashed(Address::repeat_byte(4), 0).hash();
        queue.push(vec![one]);
        queue.drain_now();

        assert_eq!(queue.sender_of(&hash), Some(sender), "the sender the ingest recovered");
        assert_eq!(queue.sender_of(&elsewhere), None, "and a miss for one that never came this way");

        let without: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(1);
        without.push(vec![tx_hashed(sender, 0)]);
        without.drain_now();
        assert_eq!(without.sender_of(&hash), None, "a queue without an index misses everything");
    }

    /// The index is a cache: what it does not hold is a miss, never a wrong
    /// transaction, and a queue that keeps none misses everything.
    #[test]
    fn a_queue_without_an_index_finds_nothing_and_says_so() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(1);
        let one = tx_hashed(Address::repeat_byte(1), 0);
        let hash = *one.hash();
        queue.push(vec![one]);
        queue.drain_now();
        assert!(!queue.has_hash_index());
        assert_eq!(queue.hash_index_len(), 0);
        assert!(queue.get_by_hashes(&[hash])[0].is_none());
        assert_eq!(queue.len(), 1, "and the queue itself is untouched");
    }

    /// The bound drops the oldest and keeps the newest, so an index sized
    /// above the queue's depth always holds what the next block names.
    #[test]
    fn the_index_is_bounded_by_what_it_was_sized_for() {
        // One entry per shard, so the bound bites wherever the hashes fall.
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(1).with_hash_index(HASH_INDEX_SHARDS);
        let mut hashes = Vec::new();
        for n in 0..400u64 {
            let t = tx_hashed(Address::repeat_byte(7), n);
            hashes.push(*t.hash());
            queue.push(vec![t]);
            queue.drain_now();
        }
        assert!(queue.hash_index_len() <= HASH_INDEX_SHARDS, "the bound holds");
        assert!(queue.hash_index_len() > 0);
        assert_eq!(queue.len(), 400, "and the queue itself is not bounded by it");
        let found = queue.get_by_hashes(&hashes);
        assert!(found.last().expect("the newest").is_some(), "the newest is kept");
    }

    /// The queue's own cost per transaction at the bench tier's shape
    /// (6,000 senders, 30 transactions each), apart from everything the
    /// builder does around it. `cargo test -p n42-tx-queue --release -- --ignored bench_ --nocapture`.
    #[test]
    #[ignore]
    fn bench_next_at_the_bench_tier() {
        let senders = 6_000u64;
        let per = 30u64;
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let mut all = Vec::with_capacity((senders * per) as usize);
        for n in 0..per {
            for s in 0..senders {
                let mut a = [0u8; 20];
                a[..8].copy_from_slice(&(s + 1).to_be_bytes());
                all.push(tx_of(Address::from(a), n));
            }
        }
        let pushed_at = std::time::Instant::now();
        queue.push(all);
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        assert!(best.next().is_some());
        let pushed = pushed_at.elapsed();
        drop(best);
        for round in 0..3 {
            let mut best = queue.best_for_build(B256::repeat_byte(2 + round));
            let at = std::time::Instant::now();
            let mut n = 0u64;
            while let Some(t) = best.next() {
                n += 1;
                std::hint::black_box(&t);
                if n == 163_000 { break; }
            }
            let took = at.elapsed();
            eprintln!("round {round}: {n} next() in {:?} = {:.0} ns/tx (push+drain {:?})", took, took.as_nanos() as f64 / n as f64, pushed);
            drop(best);
        }
        // The canonical prune of a full block whose transactions a build took.
        let mut best = queue.best_for_build(B256::repeat_byte(9));
        let mined: Vec<(Address, u64)> = std::iter::from_fn(|| best.next()).take(163_000).map(|t| (t.sender(), t.nonce())).collect();
        drop(best);
        let at = std::time::Instant::now();
        queue.remove_mined_batch(mined);
        eprintln!("remove_mined_batch of 163,000 taken: {:?}", at.elapsed());
    }

    /// What the ingest's gate measures (`n42-tx-ingest`: the gate reads
    /// `TxQueue::len()`) is what the *next build* can still use, and nothing
    /// else: a transaction a build has taken, and one held for an own block
    /// the chain has not settled, are both outside it.
    ///
    /// Asked of this file because the build chain leaves three own blocks
    /// outstanding instead of two, and the question was whether that starves
    /// the gate. It does not -- held transactions were already out of `len`
    /// when the build took them.
    #[test]
    fn the_gates_depth_counts_neither_what_a_build_took_nor_what_is_held() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(2, 0), tx(2, 1)]);
        assert_eq!(queue.len(), 4);
        let parent = B256::repeat_byte(3);
        let mut best = queue.best_for_build(parent);
        let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        drop(best);
        assert_eq!(taken.len(), 4);
        assert_eq!(queue.len(), 0, "a build's take leaves the gate's depth as it is taken");
        let dropped = queue.forget_mined(parent, [(Address::repeat_byte(1), 1), (Address::repeat_byte(2), 1)]);
        assert_eq!(dropped.len(), 4);
        queue.hold_own_block(11, B256::repeat_byte(9), dropped);
        assert_eq!(queue.len(), 0, "holding an own block's transactions does not put them back in the gate's depth");
        // And the gate sees new arrivals at once, which is what makes it a
        // gate on the refill rather than on the blocks in flight.
        queue.push([tx(3, 0)]);
        assert_eq!(queue.len(), 1);
    }

    /// A gapped nonce as a build's refusal reports it: the account is at
    /// `state`, the lane's head is `tx`, and nothing between them exists.
    fn gap(tx: u64, state: u64) -> InvalidPoolTransactionError {
        InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx, state })
    }

    /// Takes a whole build's worth and refuses every head the way the
    /// builder's parallel step now does: the account's nonce against the
    /// lane's head. Returns what the build was handed, as (sender byte,
    /// nonce).
    fn build_refusing_gaps(
        queue: &TxQueue<EthPooledTransaction>,
        parent: B256,
        account_nonce: &dyn Fn(u8) -> u64,
    ) -> Vec<(u8, u64)> {
        // `account_nonce` is keyed by the address's first byte, which is
        // all the fixtures here need.
        let mut best = queue.best_for_build(parent);
        let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        let handed: Vec<(u8, u64)> = taken.iter().map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        // The head per sender, as the builder's parallel step reports it:
        // the first candidate it was handed for that sender, and only that
        // one.
        let mut seen: AddressHashSet = Default::default();
        for t in &taken {
            if !seen.insert(t.sender()) {
                continue;
            }
            let state = account_nonce(t.sender().as_slice()[0]);
            if t.nonce() != state {
                best.mark_invalid(t, gap(t.nonce(), state));
            }
        }
        drop(best);
        handed
    }

    /// The deep-and-unusable queue of loop207 Ob node1: most lanes hold a
    /// run whose head is above the account's nonce, a few are whole, and
    /// the build's whole budget was going to the gapped heads -- the same
    /// ones, build after build, because a refusal handed them straight back
    /// to their lanes and a lane's head is what every build is offered
    /// first.
    ///
    /// With the gap reported, those lanes are parked and the next build
    /// finds the nonces it can actually mine.
    #[test]
    fn a_build_steps_over_lanes_parked_behind_a_hole_and_finds_the_next_nonces() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(64);
        // Senders 1..=4 are gapped: the chain has them at nonce 0 and the
        // queue's lowest nonce for each is 5. Senders 5..=40 are whole --
        // a minority gapped, which is the shape a hole takes and the shape
        // the park's cap allows.
        let gapped: Vec<u8> = (1..=4).collect();
        let whole: Vec<u8> = (5..=40).collect();
        let mut all = Vec::new();
        for s in &gapped {
            for n in 5..15 {
                all.push(tx(*s, n));
            }
        }
        for s in &whole {
            for n in 0..10 {
                all.push(tx(*s, n));
            }
        }
        let queued = all.len();
        queue.push(all);
        assert_eq!(queue.len(), queued);
        assert_eq!(queue.usable(), queued, "nothing is parked before a build says so");

        let account_nonce = |_s: u8| 0;
        // The first build is offered the gapped heads and refuses them; the
        // whole lanes start at nonce 0 and are never refused.
        let first = build_refusing_gaps(&queue, B256::repeat_byte(1), &account_nonce);
        assert!(first.iter().any(|(s, _)| *s <= 4), "the first build was offered the gapped lanes");

        // The next build: its start gives the first build's take back, so
        // everything is in the lanes again -- and the depth and what a
        // build could take of it part company, which is what `usable=`
        // says.
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        assert_eq!(queue.len(), queued);
        assert_eq!(queue.usable(), whole.len() * 10);
        let second: Vec<(u8, u64)> =
            std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        drop(best);
        assert!(second.iter().all(|(s, _)| *s > 4), "a parked lane was offered again: {second:?}");
        assert_eq!(second.len(), whole.len() * 10, "the build did not find the nonces it could mine");
    }

    /// The hole, reproduced: a nonce the queue held, that no block of the
    /// chain ever carried, and that the queue would have lost for good.
    ///
    /// A build of ours seals block B at height 10 and the queue holds B's
    /// transactions until the chain settles that height. A later build --
    /// standing on B, whose state has the sender past that nonce -- is
    /// offered it again and refuses it as behind the chain, which raises the
    /// lane's watermark (round 44: without that, a mined transaction is
    /// re-offered to every build for the rest of the leg). Consensus then
    /// commits somebody else's block at height 10. The give-back meets the
    /// watermark, the nonce is filtered out, and the sender's lane starts
    /// above the chain's nonce with every later nonce stranded behind the
    /// hole -- which is exactly the state the leader's builds ran into.
    #[test]
    fn an_own_block_the_chain_replaced_gives_back_a_nonce_a_build_called_stale() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64);
        let sender = Address::repeat_byte(1);
        queue.push((0..4).map(|n| tx(1, n)).collect::<Vec<_>>());

        // The build that becomes our block at height 10 takes nonces 0-1.
        let parent = B256::repeat_byte(3);
        let mut best = queue.best_for_build(parent);
        let ours: Vec<_> = (0..2).map(|_| best.next().expect("the lane's head")).collect();
        drop(best);
        let mined = queue.forget_mined(parent, ours.iter().map(|t| (t.sender(), t.nonce())));
        assert_eq!(mined.len(), 2);
        let block = B256::repeat_byte(10);
        queue.hold_own_block(10, block, mined);

        // A later build on our block is offered nonce 0 again -- a second
        // build on the same parent gives the first build's take back -- and
        // refuses it, because the state it stands on is past it.
        queue.push(vec![tx(1, 0)]);
        let mut best = queue.best_for_build(B256::repeat_byte(4));
        let head = best.next().expect("offered again");
        assert_eq!(head.nonce(), 0);
        best.mark_invalid(
            &head,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx: 0, state: 2 }),
        );
        drop(best);

        // Consensus commits another block at height 10, carrying nothing of
        // ours.
        let back = queue.settle_own_block(10, B256::repeat_byte(11), |_, _| false);
        assert_eq!(back, 2, "the held block's nonces did not come back");

        // The chain is at nonce 0 for this sender, and so is the queue.
        let mut best = queue.best_for_build(B256::repeat_byte(5));
        let offered: Vec<u64> = std::iter::from_fn(|| best.next()).map(|t| t.nonce()).collect();
        drop(best);
        assert_eq!(offered.first().copied(), Some(0), "a hole was left at the head of the lane");
        assert_eq!(offered, vec![0, 1, 2, 3]);
        let _ = sender;
    }

    /// Audit 2026-10 round 3 (R3-P3): a second transaction at a queued
    /// (sender, nonce) was dropped as a duplicate whatever it paid, so a
    /// sender could not speed up or cancel one the queue held. One that
    /// outbids the held one by the pool's price bump (10% on both fees)
    /// takes its place, through either drain and over a frame's member; a
    /// lower or equal bid, or the same transaction again, is a duplicate.
    #[test]
    fn a_higher_fee_replaces_a_queued_transaction() {
        use crate::test_support::{frame, sender, tx_priced};
        for runs in [false, true] {
            let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64).with_drain_runs(runs);
            let who = sender(7);
            queue.push(vec![tx_priced(who, 0, 100, 10), tx_priced(who, 1, 100, 10)]);
            queue.drain_now();
            let bump = tx_priced(who, 1, 110, 11);
            let bumped = *bump.hash();
            queue.push(vec![tx_priced(who, 1, 109, 20), tx_priced(who, 1, 200, 10), tx_priced(who, 1, 100, 10), bump]);
            queue.drain_now();
            assert_eq!(queue.len(), 2, "runs {runs}");
            let mut best = queue.best_for_build(B256::repeat_byte(1));
            let offered: Vec<(u64, B256)> = std::iter::from_fn(|| best.next()).map(|t| (t.nonce(), *t.hash())).collect();
            drop(best);
            assert_eq!(offered.len(), 2, "runs {runs}");
            assert_eq!(offered[1], (1, bumped), "runs {runs}: the outbidding one is offered");
            let named: alloy_primitives::map::HashMap<&str, u64> = queue.take_drops().named().into_iter().collect();
            assert_eq!(named.get("duplicate"), Some(&3), "runs {runs}: {named:?}");
            assert_eq!(named.get("outbid"), Some(&1), "runs {runs}: {named:?}");
        }

        // A frame's member outbid: the build offers the replacement, never both.
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64);
        let who = sender(8);
        frame(&queue, who, 0, 3);
        queue.drain_now();
        let bump = tx_priced(who, 1, 1_000, 100);
        let bumped = *bump.hash();
        queue.push(vec![bump]);
        queue.drain_now();
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<(u64, B256)> = std::iter::from_fn(|| best.next()).map(|t| (t.nonce(), *t.hash())).collect();
        drop(best);
        assert_eq!(offered.iter().map(|(n, _)| *n).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(offered[1].1, bumped);
    }

    /// Audit 2026-10 round 3 (R3-P2): a build's refusal for anything but a
    /// nonce gave the transaction back every time, so one that can never
    /// execute (no funds, a fee cap under the base fee: the builder reports
    /// every such EVM refusal as an unsupported type) was taken and refused
    /// by every build for the rest of the leg. After `REFUSALS_BEFORE_DROP`
    /// refusals it is dropped, and a later copy of it goes at the first; a
    /// block that is full (`ExceedsGasLimit`) never counts.
    #[test]
    fn a_transaction_every_build_refuses_is_dropped() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64);
        let refuse = |seed: u8, kind: fn() -> InvalidPoolTransactionError| {
            let mut best = queue.best_for_build(B256::repeat_byte(seed));
            let head = std::iter::from_fn(|| best.next())
                .find(|t| t.sender() == Address::repeat_byte(4))
                .expect("offered");
            best.mark_invalid(&head, kind());
            drop(best);
            queue.drain_now();
        };
        let unsupported = || InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported);
        let full = || InvalidPoolTransactionError::ExceedsGasLimit(21_000, 0);
        queue.push(vec![tx(4, 0)]);
        queue.drain_now();
        for round in 0..10u8 {
            refuse(round, full);
        }
        assert_eq!(queue.len(), 1, "a full block says nothing against it");
        for round in 1..REFUSALS_BEFORE_DROP {
            refuse(20 + round, unsupported);
            assert_eq!(queue.len(), 1, "refusal {round} gives it back");
        }
        refuse(40, unsupported);
        assert_eq!(queue.len(), 0, "dropped at the last refusal");
        let named: alloy_primitives::map::HashMap<&str, u64> = queue.take_drops().named().into_iter().collect();
        assert_eq!(named.get("refused"), Some(&1), "{named:?}");
        // Brought back (the pool's gap fill): dropped at its next refusal.
        queue.push(vec![tx(4, 0)]);
        queue.drain_now();
        refuse(41, unsupported);
        assert_eq!(queue.len(), 0);
    }

    /// Audit 2026-10 round 3 (R3-P2, the bound): the queue had no limit, so
    /// with the ingest going straight to it a sender (or many) could fill
    /// the execution layer's memory. Arrivals past the queue's bound, or past
    /// a lane's, are refused; what a build gives back is not an arrival and
    /// always goes back. Through either drain.
    #[test]
    fn arrivals_past_the_queues_bounds_are_refused() {
        for runs in [false, true] {
            let queue: TxQueue<EthPooledTransaction> =
                TxQueue::with_run_length(64).with_drain_runs(runs).with_bounds(5, 3);
            queue.push((0..4).map(|n| tx_hashed(Address::repeat_byte(1), n)));
            queue.drain_now();
            assert_eq!(queue.len(), 3, "runs {runs}: a lane holds at most 3");
            queue.push((0..4).map(|n| tx_hashed(Address::repeat_byte(2), n)));
            queue.drain_now();
            assert_eq!(queue.len(), 5, "runs {runs}: the queue holds at most 5");
            let named: alloy_primitives::map::HashMap<&str, u64> = queue.take_drops().named().into_iter().collect();
            assert_eq!(named.get("full"), Some(&3), "runs {runs}: {named:?}");
            // A build's take comes back whole although the queue is full.
            let mut best = queue.best_for_build(B256::repeat_byte(1));
            let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
            assert_eq!(taken.len(), 5);
            drop(best);
            queue.push(vec![tx_hashed(Address::repeat_byte(3), 0)]);
            queue.drain_now();
            assert_eq!(queue.len(), 1, "runs {runs}: room again while the build holds them");
            queue.untake(taken);
            assert_eq!(queue.len(), 6, "runs {runs}: a give-back is not refused");
        }
    }

    /// Whatever the queue lets go of is counted and the first few are
    /// named, so a hole is never silent.
    #[test]
    fn what_the_queue_lets_go_of_is_counted_by_reason() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64);
        queue.push(vec![tx(1, 0), tx(1, 1)]);
        queue.drain_now();
        // A duplicate.
        queue.push(vec![tx(1, 0)]);
        queue.drain_now();
        // An arrival a canonical block is past: `mined`, not a suspect.
        queue.remove_mined_batch([(Address::repeat_byte(1), 1)]);
        queue.push(vec![tx(1, 1)]);
        queue.drain_now();
        // A build's verdict a canonical block confirms: `stale_refusal`.
        queue.push(vec![tx(2, 5), tx(2, 6)]);
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        let head = best.next().expect("the lane's head");
        queue.remove_mined_batch([(Address::repeat_byte(2), 5)]);
        best.mark_invalid(
            &head,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx: 5, state: 9 }),
        );
        drop(best);
        // A build's verdict no block confirms: `stale_unconfirmed`, and the
        // transaction goes back rather than out.
        queue.push(vec![tx(3, 0), tx(3, 1)]);
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let head = std::iter::from_fn(|| best.next())
            .find(|t| t.sender() == Address::repeat_byte(3))
            .expect("the third sender");
        best.mark_invalid(
            &head,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx: 0, state: 7 }),
        );
        drop(best);

        let report = queue.take_drops();
        assert!(report.interesting(), "{report:?}");
        let named: alloy_primitives::map::HashMap<&str, u64> = report.named().into_iter().collect();
        assert_eq!(named.get("duplicate"), Some(&1), "{named:?}");
        assert_eq!(named.get("mined"), Some(&1), "{named:?}");
        assert_eq!(named.get("stale_refusal"), Some(&1), "{named:?}");
        assert_eq!(named.get("stale_unconfirmed"), Some(&1), "{named:?}");
        assert!(
            !report.samples.iter().any(|(r, _, _)| *r == Dropped::Mined),
            "a transaction the chain holds is not a suspect"
        );
        // The unconfirmed one is still in the queue.
        let mut after = queue.best_for_build(B256::repeat_byte(3));
        let offered: Vec<(u8, u64)> =
            std::iter::from_fn(|| after.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        drop(after);
        assert!(offered.contains(&(3, 0)), "an unconfirmed verdict took it out of the queue: {offered:?}");
        // Taking it clears it.
        assert_eq!(queue.take_drops(), DropReport::default());
    }

    /// The two doors the builder's claim check uses: a transaction it pulled
    /// ahead and never offered goes back to its lane, and one whose claim
    /// the signature contradicted leaves for good -- without taking the rest
    /// of its sender's lane with it.
    #[test]
    fn untake_puts_it_back_and_forget_taken_does_not() {
        // Roomy, because the bound is per shard: a capacity of one shard's
        // worth would let one of these three evict another.
        let queue = TxQueue::<EthPooledTransaction>::with_run_length(64).with_hash_index(4_096);
        queue.push(vec![
            tx_hashed(Address::repeat_byte(1), 0),
            tx_hashed(Address::repeat_byte(1), 1),
            tx_hashed(Address::repeat_byte(1), 2),
        ]);
        queue.drain_now();

        let mut best = queue.best_for_build(B256::repeat_byte(1));
        let first = best.next().expect("the lane's head");
        let second = best.next().expect("the lane's second");
        drop(best);
        assert_eq!(queue.len(), 1, "the build took two of the three");

        queue.untake(vec![Arc::clone(&second)]);
        assert_eq!(queue.sender_of(second.hash()), Some(Address::repeat_byte(1)));
        queue.forget_taken(&first);
        assert_eq!(queue.sender_of(first.hash()), None, "a forgotten transaction leaves the index");

        let mut after = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<u64> = std::iter::from_fn(|| after.next()).map(|t| t.nonce()).collect();
        drop(after);
        assert_eq!(offered, vec![1, 2], "the untaken one is offered again, the forgotten one is not");
    }

    #[test]
    fn the_parked_total_matches_the_walk_through_every_door() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(64);
        let check = |queue: &TxQueue<EthPooledTransaction>, what: &str| {
            let inner = queue.inner.lock();
            let (_, walked) = inner.parked_walked();
            assert_eq!(inner.parked_len, walked, "{what}");
        };
        // Three gapped lanes and one whole one.
        let mut all = Vec::new();
        for s in 1..=3u8 {
            all.extend((5..15).map(|n| tx(s, n)));
        }
        all.extend((0..10).map(|n| tx(9, n)));
        queue.push(all);
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        check(&queue, "after the parks");
        assert!(queue.parked().1 > 0, "nothing was parked");
        assert_eq!(queue.gate_len() + queue.parked().1, queue.len());

        // A later nonce arriving at a parked lane.
        queue.push(vec![tx(1, 20)]);
        queue.drain_now();
        check(&queue, "after an arrival above the hole");
        // The hole filled.
        queue.push(vec![tx(2, 0)]);
        queue.drain_now();
        check(&queue, "after the hole was filled");
        // The chain passing another lane's hole, with part of that lane at
        // or below the nonce it passed: the prune and the unpark happen in
        // one call and both have to be accounted for.
        queue.push(vec![tx(3, 2), tx(3, 3)]);
        queue.drain_now();
        check(&queue, "after an arrival below a parked lane's hole");
        queue.remove_mined(Address::repeat_byte(3), 6);
        check(&queue, "after the chain passed a hole");
        assert_eq!(queue.parked().1, {
            let inner = queue.inner.lock();
            inner.parked_walked().1
        });
        // An own block taking part of a parked lane out.
        queue.push(vec![tx(1, 0), tx(1, 1)]);
        queue.drain_now();
        let removed = queue.remove_mined_batch_collecting([(Address::repeat_byte(1), 1)]);
        assert!(!removed.is_empty());
        check(&queue, "after an own block took part of a lane");
        // And the expiry.
        for i in 0..PARK_BUILDS + 1 {
            let _ = queue.best_for_build(B256::from([i as u8 + 40; 32]));
            check(&queue, "after a build");
        }
        assert_eq!((queue.parked().0, queue.parked().1), (0, 0), "a park outlived its expiry");
    }

    /// The gate's depth leaves out what a parked lane holds, so a hole
    /// cannot hold the ingest off a node that is starving for supply
    /// (loop209 Pa node3: depth 569,520 against a gate of 543,333, all of
    /// it parked, and fifteen seconds of empty blocks).
    #[test]
    fn the_gates_depth_leaves_out_the_parked_lanes() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(64);
        let mut all = Vec::new();
        for s in 1..=3u8 {
            all.extend((5..15).map(|n| tx(s, n)));
        }
        // Enough whole lanes that the gapped three are a minority the cap
        // allows to park.
        for s in 4..=40u8 {
            all.extend((0..10).map(|n| tx(s, n)));
        }
        let queued = all.len();
        queue.push(all);
        assert_eq!(queue.gate_len(), queued);
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.parked().0, 3);
        assert_eq!(
            queue.len() - queue.gate_len(),
            queue.parked().1,
            "the gate was held against transactions no build can take"
        );
        assert!(queue.parked().1 > 0);
        assert!(!queue.is_empty(), "the queue still holds them");
    }

    /// A build standing on a parent below what the prune has taken out of
    /// the lanes is standing behind its own queue.
    ///
    /// loop213 Pe was read against this and it did *not* hold: node3's 26
    /// empty builds were chained builds whose parent was its own previous
    /// block, canonical and committed 100-200 ms before the build ran. The
    /// reading is kept because it is O(1) and it is the one question the
    /// logs could not answer at the time.
    #[test]
    fn the_queue_says_what_it_has_been_pruned_through() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4);
        assert_eq!(queue.pruned_through(), 0);
        queue.push((0..4).map(|n| tx(1, n)).collect::<Vec<_>>());
        queue.drain_now();
        // Two blocks a parent at height 7 does not have.
        queue.remove_mined_batch([(Address::repeat_byte(1), 1)]);
        queue.note_pruned(8);
        queue.remove_mined_batch([(Address::repeat_byte(1), 2)]);
        queue.note_pruned(9);
        assert_eq!(queue.pruned_through(), 9);
        assert!(queue.pruned_through() > 7, "a build on block 7 is behind the queue");
        // And the lane now starts above what that parent's state would be
        // waiting for, which is what such a build sees.
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        let offered: Vec<u64> = std::iter::from_fn(|| best.next()).map(|t| t.nonce()).collect();
        drop(best);
        assert_eq!(offered, vec![3]);
    }

    /// Parking is off unless a caller asks for it: a build reporting a hole
    /// costs one refusal and the lane keeps its turn, which is what the
    /// queue did before parks existed.
    #[test]
    fn parking_is_off_by_default() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4);
        queue.push((5..15).map(|n| tx(1, n)).collect::<Vec<_>>());
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.parked(), (0, 0, 1), "a lane was parked with parking off");
        // And the lane is still walked, head and all.
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<u64> = std::iter::from_fn(|| best.next()).map(|t| t.nonce()).collect();
        drop(best);
        assert_eq!(offered.first().copied(), Some(5));
        assert_eq!(offered.len(), 10);
    }

    /// Why parking is off: a parked lane is a sink, and the cap bounds how
    /// many sinks there are rather than how large each one grows.
    ///
    /// This is loop211 Pd node1 in miniature. Its parked lanes sat at
    /// exactly the 64 the cap allows while what they held went from 1,434
    /// transactions each to 5,505 over fourteen blocks -- 91,764 to 355,700
    /// -- because the generator keeps feeding a gapped sender at full rate,
    /// nothing drains a parked lane, and `gate_len` leaves it out, so the
    /// ingest never pushes back either. `usable` fell 322,574 -> 10,132 in
    /// step and the node built 55 empty blocks over a queue of 370,000.
    #[test]
    fn a_parked_lane_grows_without_bound_while_the_cap_holds() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(2);
        // Two gapped senders and enough whole ones that a build has work.
        let mut all = Vec::new();
        for s in 1..=2u8 {
            all.extend((5..9).map(|n| tx(s, n)));
        }
        for s in 3..=20u8 {
            all.extend((0..4).map(|n| tx(s, n)));
        }
        queue.push(all);
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.parked().0, 2, "the two gapped lanes did not park");
        let after_park = queue.parked().1;

        // The generator goes on feeding those two senders; nothing drains
        // them, and the gate is not told about them.
        for round in 0..8u64 {
            queue.push((0..2u8).flat_map(|s| (20 + round * 10..30 + round * 10).map(move |n| tx(s + 1, n))).collect::<Vec<_>>());
            queue.drain_now();
        }
        let grown = queue.parked().1;
        assert!(grown > after_park + 100, "the sink did not grow: {after_park} -> {grown}");
        assert_eq!(queue.parked().0, 2, "the cap moved");
        assert_eq!(
            queue.len() - queue.gate_len(),
            grown,
            "the ingest gate was told nothing about what the sinks hold"
        );
    }

    /// No build can park more than the cap's worth of lanes, whatever it
    /// reports.
    ///
    /// On loop210 one build a leg parked the node's whole sender set -- 384
    /// lanes, 631,212 transactions in Pb node3 -- and the four blocks after
    /// it carried 8,500 to 65,828 instead of 163,000. The builder no longer
    /// asks for that; this is the bound that holds if anything ever does
    /// again.
    #[test]
    fn no_build_parks_more_lanes_than_the_cap() {
        const CAP: usize = 64;
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(CAP);
        let lanes = CAP + 40;
        let mut all = Vec::new();
        for s in 0..lanes {
            let mut a = [0u8; 20];
            a[..8].copy_from_slice(&(s as u64 + 1).to_be_bytes());
            all.extend((5..9).map(|n| tx_of(Address::from(a), n)));
        }
        queue.push(all);
        // Every lane gapped, which is what a build on a parent the chain has
        // moved past reports.
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.parked().0, CAP, "the cap did not hold");
        assert!(queue.parked().2 >= 40, "the refused parks were not counted");
        // The lanes the cap refused are still walked, so the node is not
        // left with nothing to build from.
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        drop(best);
        assert!(!offered.is_empty(), "every lane was taken out of the order");
    }

    /// A park is a guess about state the queue cannot see, so it expires:
    /// after [`PARK_BUILDS`] builds the lane is offered again whatever the
    /// hole. Nothing here may be unreachable for good -- that is loop144's
    /// stranded lane.
    #[test]
    fn a_park_expires_so_no_lane_is_stranded() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(64);
        queue.push((5..10).map(|n| tx(1, n)).collect::<Vec<_>>());
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.usable(), 0);
        for i in 0..PARK_BUILDS {
            let mut best = queue.best_for_build(B256::from([i as u8 + 2; 32]));
            let offered: Vec<_> = std::iter::from_fn(|| best.next()).collect();
            drop(best);
            if i + 1 < PARK_BUILDS {
                assert!(offered.is_empty(), "build {i} was offered a parked lane");
            } else {
                assert_eq!(offered.len(), 5, "the park did not expire");
            }
        }
    }

    /// The hole filled by the ingest: the lane is offered again at once,
    /// from the nonce that was missing.
    #[test]
    fn a_parked_lane_comes_back_when_the_hole_is_filled() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(64);
        queue.push((5..10).map(|n| tx(1, n)).collect::<Vec<_>>());
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.usable(), 0);
        queue.push((0..5).map(|n| tx(1, n)).collect::<Vec<_>>());
        if queue.offlock() {
            // `usable()` drains nothing under the switch: the filler counts
            // as it stands in the inbox, the parked head only once the
            // filler is in its lane and has ended the park.
            assert_eq!(queue.usable(), 5);
            queue.drain_now();
        }
        // The lane is walked again at once: nonces 0-4 and the head the
        // first build handed back. The rest (6-9) is still that build's
        // take and comes back at the next build's start.
        assert_eq!(queue.usable(), 6);
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<u64> = std::iter::from_fn(|| best.next()).map(|t| t.nonce()).collect();
        drop(best);
        assert_eq!(offered.len(), 10);
        assert_eq!(offered.first().copied(), Some(0));
    }

    /// The chain passing the hole ends the park too: another leader mined
    /// the missing nonces, and what is left in the lane is next.
    #[test]
    fn a_parked_lane_comes_back_when_the_chain_passes_the_hole() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4).with_park_lanes(64);
        queue.push((5..10).map(|n| tx(1, n)).collect::<Vec<_>>());
        build_refusing_gaps(&queue, B256::repeat_byte(1), &|_| 0);
        assert_eq!(queue.usable(), 0);
        queue.remove_mined(Address::repeat_byte(1), 4);
        // The head the first build handed back, offered again; the rest is
        // that build's take until the next build's start.
        assert_eq!(queue.usable(), 1);
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<u64> = std::iter::from_fn(|| best.next()).map(|t| t.nonce()).collect();
        drop(best);
        assert_eq!(offered, vec![5, 6, 7, 8, 9]);
    }

    /// A stale head -- the chain is past it -- is dropped rather than
    /// parked, so the lane is usable at the *next* build. This is the
    /// refusal the builder's parallel step now reports for the head it
    /// skipped; before it the head went back with `ExceedsGasLimit`, which
    /// says nothing, and was offered first to every build of the tenure.
    #[test]
    fn a_stale_head_is_dropped_so_the_next_build_finds_the_sender_usable() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64);
        queue.push((3..8).map(|n| tx(1, n)).collect::<Vec<_>>());
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        let head = best.next().expect("the lane's head");
        assert_eq!(head.nonce(), 3);
        // A canonical block carried this sender through nonce 3, so the
        // build's verdict about it is one the queue acts on.
        queue.remove_mined_batch([(Address::repeat_byte(1), 3)]);
        // The account is at nonce 5: the head and everything below it are
        // behind the chain.
        best.mark_invalid(&head, gap(3, 5));
        drop(best);
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let offered: Vec<u64> = std::iter::from_fn(|| best.next()).map(|t| t.nonce()).collect();
        drop(best);
        // Nonce 3 and everything below it are gone and the lane starts at
        // 4: the sender is usable again at this build, where before it was
        // offered the same refused head for the rest of the tenure.
        assert_eq!(offered, vec![4, 5, 6, 7], "the stale head was offered again");
    }

    #[test]
    fn forget_mined_keeps_what_the_build_took_but_did_not_mine() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(1, 2), tx(2, 0), tx(2, 1)]);
        let parent = B256::repeat_byte(3);
        let mut best = queue.best_for_build(parent);
        // The build takes all five; the block carries (1,0), (1,1) and (2,0).
        let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        assert_eq!(taken.len(), 5);
        drop(best);
        let dropped = queue.forget_mined(parent, [(Address::repeat_byte(1), 1), (Address::repeat_byte(2), 0)]);
        assert_eq!(dropped.len(), 3);
        // The next build, on the block, is offered (1,2) and (2,1) again -- the
        // taken-but-unmined ones -- and nothing else.
        let mut best = queue.best_for_build(B256::repeat_byte(4));
        let mut again: Vec<(u8, u64)> = std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        again.sort();
        assert_eq!(again, vec![(1, 2), (2, 1)]);
    }

    /// A taken list that is the block's body position by position goes
    /// whole (no fold, no partition) and leaves what the serial forget
    /// leaves; one that differs anywhere takes the fold and partition.
    #[test]
    fn forget_mined_parallel_whole_body_is_the_serial_forget() {
        let run = |parallel: bool, swap: bool| {
            let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
            let mut all = Vec::new();
            for sender in 1..=30u8 {
                for nonce in 0..5u64 {
                    all.push(tx(sender, nonce));
                }
            }
            queue.push(all);
            let parent = B256::repeat_byte(5);
            let mut best = queue.best_for_build(parent);
            let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
            drop(best);
            let mut mined: Vec<(Address, u64)> = taken.iter().map(|t| (t.sender(), t.nonce())).collect();
            if swap {
                // The same set, two positions exchanged: not whole.
                mined.swap(0, 7);
            }
            let (dropped, whole) = if parallel {
                let (dropped, times) = queue.forget_mined_parallel(parent, mined.len(), |i| mined[i]);
                (dropped, times.whole)
            } else {
                (queue.forget_mined(parent, mined.iter().copied()), false)
            };
            let dropped: Vec<(u8, u64)> = dropped.iter().map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
            let mut best = queue.best_for_build(B256::repeat_byte(6));
            let again: Vec<(u8, u64)> =
                std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
            (taken.len(), dropped, again, whole)
        };
        let serial = run(false, false);
        assert_eq!(serial.1.len(), 150);
        assert!(serial.2.is_empty());
        let whole = run(true, false);
        assert!(whole.3, "the body is the taken list: handed over whole");
        assert_eq!((whole.0, &whole.1, &whole.2), (serial.0, &serial.1, &serial.2));
        let swapped = run(true, true);
        assert!(!swapped.3, "a body out of the taken list's order is partitioned");
        assert_eq!((swapped.0, &swapped.1, &swapped.2), (serial.0, &serial.1, &serial.2));
    }

    /// The hand-off on the queue's pool (`N42_BUILD_START_ASYNC=1`) forgets
    /// what the serial one does, in the same order, and leaves the same
    /// taken-but-unmined transactions for the next build.
    #[test]
    fn forget_mined_parallel_is_the_serial_forget() {
        let run = |parallel: bool| {
            let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
            let mut all = Vec::new();
            for sender in 1..=40u8 {
                for nonce in 0..6u64 {
                    all.push(tx(sender, nonce));
                }
            }
            queue.push(all);
            let parent = B256::repeat_byte(3);
            let mut best = queue.best_for_build(parent);
            let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
            drop(best);
            // The block mines up to nonce 3 of the even senders and nonce 1
            // of the odd ones, listed out of order.
            let mut mined: Vec<(Address, u64)> = Vec::new();
            for sender in (1..=40u8).rev() {
                for nonce in 0..=(if sender % 2 == 0 { 3 } else { 1 }) {
                    mined.push((Address::repeat_byte(sender), nonce));
                }
            }
            let dropped = if parallel {
                queue.forget_mined_parallel(parent, mined.len(), |i| mined[i]).0
            } else {
                queue.forget_mined(parent, mined.iter().copied())
            };
            let dropped: Vec<(u8, u64)> = dropped.iter().map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
            let mut best = queue.best_for_build(B256::repeat_byte(4));
            let mut again: Vec<(u8, u64)> =
                std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
            again.sort();
            (taken.len(), dropped, again)
        };
        let serial = run(false);
        assert_eq!(serial.1.len(), 20 * 4 + 20 * 2);
        assert_eq!(run(true), serial);
    }

    #[test]
    fn an_own_block_that_never_commits_gives_its_transactions_back() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(1, 2), tx(1, 3), tx(2, 0)]);
        let parent = B256::repeat_byte(3);
        let mut best = queue.best_for_build(parent);
        let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        assert_eq!(taken.len(), 5);
        drop(best);
        // Our block at height 10 carries all five; imported here, they leave the queue.
        let dropped = queue.forget_mined(parent, [(Address::repeat_byte(1), 3), (Address::repeat_byte(2), 0)]);
        assert_eq!(dropped.len(), 5);
        queue.hold_own_block(10, B256::repeat_byte(0xA), dropped);
        assert!(queue.is_empty());
        // Consensus commits another block at 10 that carries only (1,0) and (1,1).
        let carried = |sender: &Address, nonce: u64| *sender == Address::repeat_byte(1) && nonce <= 1;
        let back = queue.settle_own_block(10, B256::repeat_byte(0xB), carried);
        assert_eq!(back, 3, "(1,2), (1,3) and (2,0) come back");
        let mut best = queue.best_for_build(B256::repeat_byte(0xB));
        let mut again: Vec<(u8, u64)> = std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        again.sort();
        assert_eq!(again, vec![(1, 2), (1, 3), (2, 0)]);
        drop(best);
        // The same block committed: nothing comes back and the hold is gone.
        queue.push([tx(3, 0)]);
        let mut best = queue.best_for_build(B256::repeat_byte(0xB));
        let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        drop(best);
        let dropped = queue.remove_mined_batch_collecting([(Address::repeat_byte(3), 0), (Address::repeat_byte(1), 3), (Address::repeat_byte(2), 0)]);
        assert_eq!(dropped.len(), taken.len());
        queue.hold_own_block(11, B256::repeat_byte(0xC), dropped);
        // Its transactions come out whole, and the lock is free before they are.
        let (back, settled) = queue.settle_own_block_taking(11, B256::repeat_byte(0xC), |_, _| false);
        assert_eq!((back, settled.len()), (0, taken.len()));
        assert!(queue.inner.try_lock().is_some(), "the lock is free while the settled block is still alive");
        drop(settled);
        assert_eq!(queue.settle_own_block(12, B256::repeat_byte(0xD), |_, _| false), 0);
        assert!(queue.is_empty());
    }

    #[test]
    fn senders_take_turns_in_nonce_order_and_a_failed_build_is_offered_again() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(2, 0), tx(1, 2), tx(3, 5)]);
        assert_eq!(queue.len(), 5);
        let parent = B256::repeat_byte(7);
        let mut best = queue.best_for_build(parent);
        let order: Vec<(u8, u64)> = std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        assert_eq!(order, vec![(1, 0), (2, 0), (3, 5), (1, 1), (1, 2)]);
        assert!(queue.is_empty());
        // Same parent again: everything comes back, same order.
        let mut best = queue.best_for_build(parent);
        let again: Vec<(u8, u64)> = std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        assert_eq!(again.len(), 5);
        assert_eq!(again[0], (1, 0));
        // A new parent before the chain pruned anything: the previous build
        // may have been superseded, so what it took is offered again.
        let mut best = queue.best_for_build(B256::repeat_byte(8));
        assert_eq!(best.next().map(|t| t.nonce()), Some(0));
        drop(best);
        // The chain mined the lot: pruned from the lanes and from the build's
        // taken list alike, so a build on yet another parent gets nothing.
        queue.remove_mined_batch([
            (Address::repeat_byte(1), 2),
            (Address::repeat_byte(2), 0),
            (Address::repeat_byte(3), 5),
        ]);
        let mut best = queue.best_for_build(B256::repeat_byte(9));
        assert!(best.next().is_none());
    }

    /// The fleet's sequence (round 44): two builds in flight on one parent.
    /// The second build's start gives the first's take back to the lanes, the
    /// first seals its block from that take anyway, and the chain commits and
    /// prunes it -- after which the second build's leftovers come back. A
    /// mined transaction that lands in the lanes here is never removed again:
    /// the canonical pruner does not revisit that block.
    #[test]
    fn a_take_the_chain_mined_is_not_offered_again_on_the_same_parent() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(2, 0)]);
        let parent = B256::repeat_byte(3);
        let mut first = queue.best_for_build(parent);
        let took: Vec<_> = std::iter::from_fn(|| first.next()).collect();
        assert_eq!(took.len(), 3);
        // The second build on the same parent: the first's take goes back.
        let mut second = queue.best_for_build(parent);
        let retook: Vec<_> = std::iter::from_fn(|| second.next()).collect();
        assert_eq!(retook.len(), 3, "the take was offered again: nothing was mined yet");
        // The first build's block is committed and pruned as mined.
        queue.remove_mined_batch([(Address::repeat_byte(1), 1), (Address::repeat_byte(2), 0)]);
        // The second build ends and hands back what it did not build, as the
        // builder's leftovers do -- after the prune.
        for transaction in &retook {
            second.mark_invalid(transaction, InvalidPoolTransactionError::ExceedsGasLimit(21_000, 30_000_000));
        }
        drop(second);
        assert!(queue.is_empty(), "mined transactions were offered again");
        // And a build on the same parent again offers none of them.
        let mut third = queue.best_for_build(parent);
        assert!(third.next().is_none());
    }

    /// The give-back the same-parent arm is there for: nothing was committed,
    /// so the whole take is offered again.
    #[test]
    fn a_take_the_chain_did_not_mine_is_offered_again_on_the_same_parent() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(2, 0)]);
        let parent = B256::repeat_byte(3);
        let mut first = queue.best_for_build(parent);
        let took: Vec<(u8, u64)> = std::iter::from_fn(|| first.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        assert_eq!(took.len(), 3);
        drop(first);
        let mut second = queue.best_for_build(parent);
        let again: Vec<(u8, u64)> = std::iter::from_fn(|| second.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        assert_eq!(again, took);
    }

    /// The superseded-parent arm with a take the chain mined part of: only
    /// the unmined part comes back.
    #[test]
    fn a_superseded_build_offers_back_only_what_the_chain_did_not_mine() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(1, 2), tx(2, 0)]);
        let parent = B256::repeat_byte(1);
        let mut build = queue.best_for_build(parent);
        let took: Vec<_> = std::iter::from_fn(|| build.next()).collect();
        assert_eq!(took.len(), 4);
        // A canonical block carried (1,1); the account is at nonce 2, and
        // the build refuses (1,1) as stale, which makes (1,0) -- still in
        // the take -- stale as well.
        queue.remove_mined_batch([(Address::repeat_byte(1), 1)]);
        let stale = took
            .iter()
            .find(|t| t.sender() == Address::repeat_byte(1) && t.nonce() == 1)
            .expect("taken");
        build.mark_invalid(
            stale,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx: 1, state: 2 }),
        );
        drop(build);
        // Superseded by a block on another parent: the take goes back, minus
        // what the chain has passed.
        let mut next = queue.best_for_build(B256::repeat_byte(2));
        let mut again: Vec<(u8, u64)> = std::iter::from_fn(|| next.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        again.sort_unstable();
        assert_eq!(again, vec![(1, 2), (2, 0)]);
    }

    /// A stale refusal takes the transaction out of the queue for good: no
    /// give-back and no later arrival brings it back, and the sender's higher
    /// nonces are still offered in the same build.
    #[test]
    fn a_stale_refusal_is_not_offered_again() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(1, 2)]);
        let parent = B256::repeat_byte(5);
        let mut build = queue.best_for_build(parent);
        let first = build.next().expect("one queued");
        assert_eq!(first.nonce(), 0);
        // The chain mines it while the build holds it, which is how a build
        // comes to be holding something the chain is past at all.
        queue.remove_mined_batch([(Address::repeat_byte(1), 0)]);
        build.mark_invalid(
            &first,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx: 0, state: 1 }),
        );
        assert_eq!(build.next().map(|t| t.nonce()), Some(1), "the sender's higher nonces are still offered");
        drop(build);
        // The ingest offers it again: the lane refuses it.
        queue.push([tx(1, 0)]);
        let mut next = queue.best_for_build(parent);
        let again: Vec<u64> = std::iter::from_fn(|| next.next()).map(|t| t.nonce()).collect();
        assert_eq!(again, vec![1, 2]);
    }

    /// loop214 Pd node2: a build standing on a block of its own that
    /// consensus replaced refuses a sender's whole run as behind the chain,
    /// and every refusal used to take one more nonce out of the queue for
    /// good -- the sender's account left at 0 with its lane starting at 64,
    /// and every later nonce of that sender stuck behind the hole for the
    /// rest of the leg.
    ///
    /// No canonical block ever carried any of it, so nothing the build says
    /// about it is something the queue may act on.
    #[test]
    fn a_verdict_no_block_confirms_does_not_take_the_lane_with_it() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(64);
        queue.push((0..64).map(|n| tx(1, n)).collect::<Vec<_>>());

        // A build takes the run and its block is superseded; the next build
        // is offered it again.
        let mut first = queue.best_for_build(B256::repeat_byte(1));
        let took: Vec<_> = std::iter::from_fn(|| first.next()).collect();
        assert_eq!(took.len(), 64);
        drop(first);

        // That next build stands on the superseded block, whose state has
        // the sender at 64, and refuses the head as behind the chain. The
        // sender is then skipped for the rest of this build -- one refusal,
        // not one per nonce, which is the walk-up the old path paid.
        let mut build = queue.best_for_build(B256::repeat_byte(2));
        let head = build.next().expect("the lane's head");
        assert_eq!(head.nonce(), 0);
        build.mark_invalid(
            &head,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent { tx: 0, state: 64 }),
        );
        assert!(build.next().is_none(), "the sender was offered again inside the same build");
        drop(build);

        // The chain mined none of it, so the queue still holds all of it and
        // the next build is offered the sender from nonce 0.
        let mut after = queue.best_for_build(B256::repeat_byte(3));
        let offered: Vec<u64> = std::iter::from_fn(|| after.next()).map(|t| t.nonce()).collect();
        drop(after);
        assert_eq!(offered.first().copied(), Some(0), "the lane's head was taken by an unconfirmed verdict");
        assert_eq!(offered.len(), 64, "the run was lost: {} left", offered.len());

        let report = queue.take_drops();
        let named: alloy_primitives::map::HashMap<&str, u64> = report.named().into_iter().collect();
        assert_eq!(named.get("stale_unconfirmed"), Some(&1), "{named:?}");
        assert_eq!(named.get("stale_refusal"), None, "no block confirmed any of it");
    }

    #[test]
    fn a_reorg_gives_back_what_the_watermark_would_have_filtered() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1)]);
        let parent = B256::repeat_byte(6);
        let mut build = queue.best_for_build(parent);
        assert_eq!(std::iter::from_fn(|| build.next()).count(), 2);
        drop(build);
        queue.remove_mined_batch([(Address::repeat_byte(1), 1)]);
        queue.push_reverted(vec![tx(1, 0), tx(1, 1)]);
        let mut next = queue.best_for_build(B256::repeat_byte(7));
        let again: Vec<u64> = std::iter::from_fn(|| next.next()).map(|t| t.nonce()).collect();
        assert_eq!(again, vec![0, 1]);
    }

    #[test]
    fn mined_nonces_and_refused_transactions_are_handled() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx(1, 0), tx(1, 1), tx(1, 2), tx(2, 4)]);
        queue.remove_mined(Address::repeat_byte(1), 1);
        assert_eq!(queue.len(), 2);
        let mut best = queue.best_for_build(B256::ZERO);
        let first = best.next().unwrap();
        assert_eq!((first.sender(), first.nonce()), (Address::repeat_byte(1), 2));
        let second = best.next().unwrap();
        assert_eq!(second.nonce(), 4);
        // Refused for a gap: back in the queue, sender skipped for this build.
        best.mark_invalid(&second, InvalidPoolTransactionError::Underpriced);
        assert!(best.next().is_none());
        assert_eq!(queue.len(), 1);
        drop(best);
        // The chain mined sender 1's nonce 2 (taken by the build above): a
        // build on the next block gets only the refused one back.
        queue.remove_mined_batch([(Address::repeat_byte(1), 2)]);
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        assert_eq!(best.next().unwrap().nonce(), 4);
        assert!(best.next().is_none());
    }

    /// A build that stops in the middle of a sender's run (the block filled)
    /// must not lose that sender: the next build offers its lane first, and
    /// what arrives for it meanwhile is offered too.
    #[test]
    fn a_sender_whose_run_a_full_block_cut_short_is_offered_by_the_next_build() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::with_run_length(4);
        queue.push((0..8).map(|n| tx(1, n)).chain((0..2).map(|n| tx(2, n))));
        let mut best = queue.best_for_build(B256::repeat_byte(1));
        // Two of sender 1's run of four, then the block is full.
        assert_eq!(best.next().map(|t| (t.sender().as_slice()[0], t.nonce())), Some((1, 0)));
        assert_eq!(best.next().map(|t| (t.sender().as_slice()[0], t.nonce())), Some((1, 1)));
        drop(best);
        // The chain mined them; a later arrival for the same sender.
        queue.remove_mined_batch([(Address::repeat_byte(1), 1)]);
        queue.push([tx(1, 8)]);
        assert_eq!(queue.len(), 9);
        // The next build: sender 1 first, and everything queued is offered.
        let mut best = queue.best_for_build(B256::repeat_byte(2));
        let order: Vec<(u8, u64)> = std::iter::from_fn(|| best.next()).map(|t| (t.sender().as_slice()[0], t.nonce())).collect();
        assert_eq!(order[0], (1, 2));
        assert_eq!(order.len(), 9, "{order:?}");
        assert!(queue.is_empty());
    }

    /// A frame of `members`, pushed and noted the way the ingest does it.
    fn push_frame(queue: &TxQueue<EthPooledTransaction>, id: u8, members: &[(Address, u64)]) -> Vec<B256> {
        let txs: Vec<EthPooledTransaction> = members.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
        let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
        queue.push(txs);
        queue.note_frame(NewFrame {
            id: B256::repeat_byte(id),
            hashes: hashes.clone(),
            members: members.to_vec(),
            gas: 21_000 * members.len() as u64,
        });
        hashes
    }

    /// A frame-mode walk (`best_for_walk`) leaves frames that arrive during
    /// it in the inbox and ends; the ordinary walk (`best_for_build`) drains
    /// them into the lanes and hands them out.
    #[test]
    fn a_frame_mode_walk_does_not_drain_the_frame_inbox() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));

        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx_hashed(a, 0), tx_hashed(a, 1)]);
        let mut walk = queue.best_for_walk(B256::repeat_byte(1));
        assert_eq!(walk.next().map(|t| t.sender()), Some(a));
        push_frame(&queue, 0xf1, &[(b, 0), (b, 1)]);
        assert!(walk.next().is_none(), "frames arriving end the walk");
        assert!(walk.walk_cut_short());
        assert!(walk.next().is_none());
        drop(walk);
        assert!(queue.frames_arriving(), "the frame is still in the inbox");
        assert_eq!(queue.frames_in_arrival_order().count(), 1);

        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        queue.push([tx_hashed(a, 0), tx_hashed(a, 1)]);
        let mut walk = queue.best_for_build(B256::repeat_byte(1));
        assert_eq!(walk.next().map(|t| t.sender()), Some(a));
        push_frame(&queue, 0xf1, &[(b, 0), (b, 1)]);
        let rest: Vec<_> = walk.by_ref().map(|t| (t.sender(), t.nonce())).collect();
        assert!(!walk.walk_cut_short());
        assert_eq!(rest.len(), 3, "the draining walk takes the frame: {rest:?}");
        assert!(rest.contains(&(b, 0)) && rest.contains(&(b, 1)));
        assert!(!queue.frames_arriving(), "the draining walk emptied the inbox");
    }

    #[test]
    fn the_own_hold_bound_parses_within_its_range() {
        assert_eq!(own_hold_blocks_from(None), OWN_HOLD_BLOCKS);
        assert_eq!(own_hold_blocks_from(Some("64")), 64);
        assert_eq!(own_hold_blocks_from(Some(" 4 ")), 4);
        assert_eq!(own_hold_blocks_from(Some("3")), OWN_HOLD_BLOCKS);
        assert_eq!(own_hold_blocks_from(Some("2000")), OWN_HOLD_BLOCKS);
        assert_eq!(own_hold_blocks_from(Some("lots")), OWN_HOLD_BLOCKS);
    }

    /// A noted frame is arriving until a hold drains it into the index; a
    /// queue that only ever saw plain pushes has nothing arriving.
    #[test]
    fn frames_arrive_until_the_inbox_is_drained() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let a = Address::repeat_byte(1);
        queue.push([tx_hashed(a, 0)]);
        assert!(!queue.frames_arriving(), "plain transactions are no frame");
        let _ = queue.frames_in_arrival_order().count();
        push_frame(&queue, 0xf1, &[(a, 1), (a, 2)]);
        assert!(queue.frames_arriving());
        assert_eq!(queue.frames_in_arrival_order().count(), 1);
        assert!(!queue.frames_arriving());
    }

    /// Frames a chunked drain has taken off the frame inbox but not yet
    /// handed to the lanes (waiting for their lock) are still arriving: the
    /// window in which a build used to walk the lanes
    /// (`docs/LANE_WALK_COLLAPSE.md` 2).
    #[test]
    fn frames_in_the_drainers_hands_are_arriving() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        assert!(!queue.frames_arriving());
        let held = queue.hold_frames_in_hand(3);
        assert!(queue.frames_arriving(), "frames in hand must count as arriving");
        assert_eq!(queue.frames_indexed(), 3);
        drop(held);
        assert!(!queue.frames_arriving());
        assert_eq!(queue.frames_indexed(), 0);
        // A real chunked drain leaves nothing in hand.
        let a = Address::repeat_byte(2);
        push_frame(&queue, 0xf2, &[(a, 0), (a, 1)]);
        let _ = queue.drain_chunked(1, usize::MAX);
        assert_eq!(queue.frames_in_hand.load(std::sync::atomic::Ordering::Acquire), 0);
        assert!(!queue.frames_arriving());
    }

    #[test]
    fn frames_are_indexed_in_arrival_order_and_leave_when_mined() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let (a, b, c) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        push_frame(&queue, 0xa1, &[(a, 0), (a, 1), (a, 2), (b, 0), (b, 1)]);
        push_frame(&queue, 0xa2, &[(c, 0), (c, 1), (a, 3)]);
        assert_eq!(queue.frames_indexed(), 2);
        let frames: Vec<FrameRef> = queue.frames_in_arrival_order().collect();
        assert_eq!(frames.iter().map(|f| f.id).collect::<Vec<_>>(), vec![B256::repeat_byte(0xa1), B256::repeat_byte(0xa2)]);
        assert_eq!((frames[0].count, frames[0].gas), (5, 5 * 21_000));
        assert!(frames.iter().all(|f| f.whole_usable));

        // An own block (not committed) carries sender a's first two nonces:
        // both frames are still indexed; the first is no longer whole-usable
        // (two of its transactions left the lanes), the second still is --
        // a's lane now runs 2, 3 from its head.
        let taken = queue.remove_mined_batch_collecting([(a, 1)]);
        assert_eq!(taken.len(), 2);
        let frames: Vec<FrameRef> = queue.frames_in_arrival_order().collect();
        assert_eq!(frames.len(), 2);
        assert!(!frames[0].whole_usable);
        assert!(frames[1].whole_usable);

        // The canonical prune mines them: the first frame leaves the index,
        // the second is whole again (a's lane runs 2, 3 from its head).
        queue.remove_mined_batch([(a, 1)]);
        let frames: Vec<FrameRef> = queue.frames_in_arrival_order().collect();
        assert_eq!(frames.iter().map(|f| f.id).collect::<Vec<_>>(), vec![B256::repeat_byte(0xa2)]);
        assert!(frames[0].whole_usable);
        assert_eq!(queue.frames_indexed(), 1);
    }

    /// A frame build takes whole frames in arrival order, skips one that is
    /// not whole-usable and one whose run is not at its lane head once the
    /// earlier frames are taken, cuts the last to the gas left, and gives
    /// back what it did not hand out when dropped.
    #[test]
    fn a_frame_build_takes_whole_frames_and_cuts_the_last_to_the_gas() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let (a, b, c, d) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3), Address::repeat_byte(4));
        let first = push_frame(&queue, 0xd1, &[(a, 0), (a, 1), (b, 0)]);
        // Behind a hole: c's lane holds 0 and 2..=3.
        queue.push([tx_hashed(c, 0)]);
        push_frame(&queue, 0xd2, &[(c, 2), (c, 3)]);
        let third = push_frame(&queue, 0xd3, &[(b, 1), (d, 0)]);
        let fourth = push_frame(&queue, 0xd4, &[(d, 1), (d, 2), (d, 3), (a, 2)]);
        // Room for 3 + 2 + 2 transactions of 21,000.
        let (best, plan) = queue.frames_for_build(B256::repeat_byte(9), 7 * 21_000);
        assert_eq!(plan.skipped, 1);
        assert_eq!(
            plan.frames.iter().map(|f| (f.id, f.len, f.taken)).collect::<Vec<_>>(),
            vec![(B256::repeat_byte(0xd1), 3, 3), (B256::repeat_byte(0xd3), 2, 2), (B256::repeat_byte(0xd4), 4, 2)]
        );
        let want: Vec<B256> = first.iter().chain(&third).chain(&fourth[..2]).copied().collect();
        assert_eq!(plan.hashes(), want);
        assert_eq!(plan.layout_for(&want[..4]), Some(vec![(B256::repeat_byte(0xd1), 3), (B256::repeat_byte(0xd3), 1)]));
        assert_eq!(plan.layout_for(&[want[1]]), None, "not a prefix: not frame-aligned");
        let mut best = best;
        let handed: Vec<B256> = best.by_ref().take(5).map(|t| *t.hash()).collect();
        assert_eq!(handed, want[..5]);
        // c's 3, 2 of d's and a's last one remain; the two the iterator
        // still buffers go back on drop.
        assert_eq!(queue.len(), 5);
        drop(best);
        assert_eq!(queue.len(), 7);
        // The index finds the layout of a body made of its frames.
        assert_eq!(queue.frame_layout_of(&want), Some(vec![(B256::repeat_byte(0xd1), 3), (B256::repeat_byte(0xd3), 2), (B256::repeat_byte(0xd4), 2)]));
        assert_eq!(queue.frame_layout_of(&want[1..]), None);
        // What a whole-body check reads instead of rehashing: the ids of the
        // frames held whole at exactly those positions; the cut last frame,
        // a frame with other hashes and a layout past the body are not.
        let layout = [(B256::repeat_byte(0xd1), 3), (B256::repeat_byte(0xd3), 2), (B256::repeat_byte(0xd4), 2)];
        assert_eq!(
            queue.frames_held(&layout, &want),
            vec![Some(B256::repeat_byte(0xd1)), Some(B256::repeat_byte(0xd3)), None]
        );
        let mut swapped = want.clone();
        swapped.swap(3, 4);
        assert_eq!(queue.frames_held(&layout, &swapped)[1], None);
        assert_eq!(queue.frames_held(&layout, &want[..4]), vec![Some(B256::repeat_byte(0xd1)), None, None]);
    }

    #[test]
    fn a_frame_behind_a_gap_or_a_park_is_not_whole_usable() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let a = Address::repeat_byte(1);
        // The lane holds 0 and 2..=3: the frame's 2..=3 are behind a hole.
        queue.push([tx_hashed(a, 0)]);
        push_frame(&queue, 0xb1, &[(a, 2), (a, 3)]);
        let frames: Vec<FrameRef> = queue.frames_in_arrival_order().collect();
        assert!(!frames[0].whole_usable);
        // The hole filled: whole again.
        queue.push([tx_hashed(a, 1)]);
        assert!(queue.frames_in_arrival_order().all(|f| f.whole_usable));
    }

    /// A frame of `members` through [`TxQueue::push_frame`], the ingest's
    /// direct door: the index keeps the transactions. `order` is the order
    /// they are pushed in (a recovery that reordered them), by position in
    /// `members`.
    fn push_frame_with_txs(
        queue: &TxQueue<EthPooledTransaction>,
        id: u8,
        members: &[(Address, u64)],
        order: Option<&[usize]>,
    ) -> Vec<B256> {
        let txs: Vec<EthPooledTransaction> = members.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
        let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
        let pushed: Vec<EthPooledTransaction> = match order {
            Some(order) => order.iter().map(|&k| txs[k].clone()).collect(),
            None => txs,
        };
        queue.push_frame(
            pushed,
            Some(NewFrame {
                id: B256::repeat_byte(id),
                hashes: hashes.clone(),
                members: members.to_vec(),
                gas: 21_000 * members.len() as u64,
            }),
        );
        hashes
    }

    #[test]
    fn take_frames_hands_out_the_frames_own_arcs_without_the_lanes() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let first = push_frame_with_txs(&queue, 0xe1, &[(b, 0), (a, 0), (b, 1), (a, 1)], None);
        // Recovered out of order: matched back to the frame's by hash.
        let second = push_frame_with_txs(&queue, 0xe2, &[(a, 2), (b, 2)], Some(&[1, 0]));
        assert_eq!(queue.frames_with_txs(), 2);
        let got = queue.take_frames(&[B256::repeat_byte(0xe1), B256::repeat_byte(0xe2), B256::repeat_byte(0xee)]);
        let hashes = |txs: &FrameTxs<EthPooledTransaction>| txs.iter().map(|t| *t.hash()).collect::<Vec<_>>();
        assert_eq!(got[0].as_ref().map(hashes), Some(first));
        assert_eq!(got[1].as_ref().map(hashes), Some(second));
        assert!(got[2].is_none());
        // The lane's own allocation, and the index's list itself: a second
        // take clones the frame's `Arc`, not its transactions.
        let again = queue.take_frames(&[B256::repeat_byte(0xe1)]);
        let (got0, again0) = (got[0].as_ref().unwrap(), again[0].as_ref().unwrap());
        assert!(Arc::ptr_eq(got0, again0));
        // A build takes every transaction out of the lanes (no by-hash
        // index): the lane look-up would find none of them, the frame still
        // hands out the same `Arc`s.
        let mut best = queue.best_for_build(B256::repeat_byte(7));
        let taken: Vec<_> = std::iter::from_fn(|| best.next()).collect();
        drop(best);
        assert_eq!(taken.len(), 6);
        assert!(queue.is_empty());
        let after = queue.take_frames(&[B256::repeat_byte(0xe1)]);
        let after0 = after[0].as_ref().expect("the frame's own transactions");
        for tx in after0.iter() {
            assert!(taken.iter().any(|t| Arc::ptr_eq(t, tx)), "the queue's own allocation");
        }
        // Without them (the lane look-up), the same frame is not found.
        let plain: TxQueue<EthPooledTransaction> = TxQueue::new();
        push_frame(&plain, 0xe1, &[(b, 0), (a, 0)]);
        let mut best = plain.best_for_build(B256::repeat_byte(7));
        while best.next().is_some() {}
        drop(best);
        assert!(plain.take_frames(&[B256::repeat_byte(0xe1)])[0].is_none());
    }

    #[test]
    fn a_pruned_frame_lets_go_of_its_transactions() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        push_frame_with_txs(&queue, 0xf1, &[(a, 0), (a, 1)], None);
        push_frame_with_txs(&queue, 0xf2, &[(b, 0)], None);
        let got = queue.take_frames(&[B256::repeat_byte(0xf1)]);
        let weak: Vec<std::sync::Weak<ValidPoolTransaction<EthPooledTransaction>>> =
            got[0].as_ref().unwrap().iter().map(Arc::downgrade).collect();
        drop(got);
        // The chain mines a's nonce 0: the frame leaves the index, and with
        // the lanes' copies gone too nothing holds its transactions.
        queue.remove_mined_batch([(a, 1)]);
        assert!(queue.take_frames(&[B256::repeat_byte(0xf1)])[0].is_none());
        assert_eq!(queue.frames_indexed(), 1);
        assert_eq!(queue.frames_with_txs(), 1);
        // Freed on the queue's freeing thread, after the prune returns.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while weak.iter().any(|w| w.upgrade().is_some()) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(weak.iter().all(|w| w.upgrade().is_none()), "the index still held a pruned frame's transactions");
        assert!(queue.take_frames(&[B256::repeat_byte(0xf2)])[0].is_some());
    }

    #[test]
    fn take_frames_hands_back_the_queues_own_transactions_in_frame_order() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        // Frame order is not lane order: b's before a's, interleaved.
        let first = push_frame(&queue, 0xc1, &[(b, 0), (a, 0), (b, 1), (a, 1)]);
        let second = push_frame(&queue, 0xc2, &[(a, 2), (b, 2)]);
        let got = queue.take_frames(&[B256::repeat_byte(0xc2), B256::repeat_byte(0xee), B256::repeat_byte(0xc1)]);
        assert_eq!(got.len(), 3);
        let hashes = |txs: &FrameTxs<EthPooledTransaction>| txs.iter().map(|t| *t.hash()).collect::<Vec<_>>();
        assert_eq!(got[0].as_ref().map(hashes), Some(second));
        assert!(got[1].is_none(), "an unknown frame");
        assert_eq!(got[2].as_ref().map(hashes), Some(first));
        // A read: nothing left the lanes.
        assert_eq!(queue.len(), 6);
        // By reference: the same allocation the lane holds.
        let again = queue.take_frames(&[B256::repeat_byte(0xc1)]);
        assert!(Arc::ptr_eq(&got[2].as_ref().unwrap()[0], &again[0].as_ref().unwrap()[0]));
    }

    /// A scenario of frames and loose transactions from `seed`: frames
    /// with their transactions (senders interleaved, so a sender has more
    /// than one run in a frame), frames noted without them (the pool door),
    /// loose transactions at lane heads, gaps, and a transaction that came
    /// in loose before its frame (the lane holds another allocation).
    fn frame_scenario(seed: u64) -> TxQueue<EthPooledTransaction> {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let senders: Vec<Address> = (1..=10u8).map(Address::repeat_byte).collect();
        let mut nonces = [0u64; 10];
        let mut frame_id = 0u32;
        for _ in 0..40 {
            match next(10) {
                0 => {
                    let s = next(10) as usize;
                    queue.push([tx_hashed(senders[s], nonces[s])]);
                    nonces[s] += 1;
                }
                1 => {
                    // A gap: this nonce never arrives.
                    nonces[next(10) as usize] += 1;
                }
                kind => {
                    let len = 1 + next(6) as usize;
                    let mut members = Vec::with_capacity(len);
                    for _ in 0..len {
                        let s = next(4 + (kind as u64 % 6)) as usize;
                        members.push((senders[s], nonces[s]));
                        nonces[s] += 1;
                    }
                    let txs: Vec<EthPooledTransaction> = members.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
                    if next(12) == 0 {
                        // One of them came in loose first.
                        queue.push([txs[0].clone()]);
                    }
                    let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
                    frame_id += 1;
                    let mut id = [0u8; 32];
                    id[..4].copy_from_slice(&frame_id.to_be_bytes());
                    let frame = NewFrame { id: B256::from(id), hashes, members, gas: 21_000 * len as u64 };
                    if kind == 2 {
                        queue.push(txs);
                        queue.note_frame(frame);
                    } else {
                        queue.push_frame(txs, Some(frame));
                    }
                }
            }
        }
        queue
    }

    /// Everything a frame build decides, for comparing the modes: the plan,
    /// what it hands out (hashes, and whether each is the frame index's own
    /// allocation), the queue's depth, the build's taken list, and the same
    /// again for a second build on another parent after the first gives
    /// half of its frames back unused.
    fn frame_outcome(
        queue: &TxQueue<EthPooledTransaction>,
        gas: u64,
        mode: SelectMode,
        seen: &mut FrameSelectTimes,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for (round, parent) in [B256::repeat_byte(0x71), B256::repeat_byte(0x72)].into_iter().enumerate() {
            let (mut best, plan, times) = queue.frames_for_build_in(parent, gas, mode);
            seen.by_ref += times.by_ref;
            seen.slow += times.slow;
            seen.counted += times.counted;
            seen.lock_us += plan.skipped as u64;
            seen.begin_us += u64::from(plan.frames.last().is_some_and(|f| f.taken < f.len));
            let ids: Vec<B256> = plan.frames.iter().map(|f| f.id).collect();
            let own = queue.take_frames(&ids);
            let mut handed = Vec::new();
            let mut by_ref = Vec::new();
            let keep = if round == 0 { plan.tx_count() / 2 } else { plan.tx_count() };
            for tx in best.by_ref().take(keep) {
                handed.push(*tx.hash());
                by_ref.push(own.iter().flatten().any(|txs| txs.iter().any(|t| Arc::ptr_eq(t, &tx))));
            }
            drop(best);
            let taken: Vec<B256> = queue
                .lock_inner()
                .last_build
                .as_ref()
                .map(|(_, list)| list.iter().map(|t| *t.hash()).collect())
                .unwrap_or_default();
            out.push(format!("{round} plan {:?} {:?} {}", plan.frames, plan.hashes(), plan.skipped));
            out.push(format!("{round} handed {handed:?}"));
            out.push(format!("{round} len {} taken {taken:?}", queue.len()));
            // Pointer identity: a transaction handed out is the frame
            // index's own allocation in every mode, when its frame holds one.
            out.push(format!("{round} own {by_ref:?}"));
        }
        out
    }

    /// The parallel selection, the serial one by reference and the
    /// per-transaction one decide the same plan, hand out the same
    /// transactions, and leave the queue the same, over many scenarios and
    /// gas limits (whole frames, cut frames, skipped frames, the pool door).
    #[test]
    fn frame_selection_modes_agree() {
        let mut seen = FrameSelectTimes::default();
        let mut unused = FrameSelectTimes::default();
        for seed in 1..=120u64 {
            for gas_txs in [1u64, 3, 7, 12, 25, 60, 400] {
                let gas = gas_txs * 21_000;
                let reference = frame_outcome(&frame_scenario(seed), gas, SelectMode::PerTx, &mut unused);
                let serial = frame_outcome(&frame_scenario(seed), gas, SelectMode::Serial, &mut unused);
                assert_eq!(serial, reference, "seed {seed}, gas {gas_txs} txs, serial");
                let parallel = frame_outcome(&frame_scenario(seed), gas, SelectMode::Parallel, &mut seen);
                assert_eq!(parallel, reference, "seed {seed}, gas {gas_txs} txs, parallel");
            }
        }
        // The scenarios reach every branch: frames by reference, by the
        // counters, by the per-transaction check, passed over, and cut.
        eprintln!("parallel: {seen:?} (lock_us = skipped, begin_us = cut)");
        assert!(seen.by_ref > 0 && seen.counted > 0 && seen.slow > 0 && seen.lock_us > 0 && seen.begin_us > 0);
    }

    /// A frame noted with its transactions is selected by reference: the
    /// build is handed the frame index's own allocations (pointer-equal
    /// `Arc`s), the plan decides it without the per-transaction check, and
    /// the frame's totals on the entry are its transactions'.
    #[test]
    fn frame_selection_hands_out_the_frames_own_arcs() {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let (a, b, c) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3));
        push_frame_with_txs(&queue, 0xf1, &[(a, 0), (b, 0), (a, 1), (c, 0)], None);
        push_frame_with_txs(&queue, 0xf2, &[(b, 1), (a, 2)], Some(&[1, 0]));
        push_frame_with_txs(&queue, 0xf3, &[(c, 1), (c, 2), (a, 3)], None);
        {
            let mut inner = queue.lock_inner();
            queue.drain_inbox(&mut inner);
            assert_eq!(inner.frames.txs_gas_of(&B256::repeat_byte(0xf1)), Some(4 * 21_000));
            assert_eq!(inner.frames.txs_gas_of(&B256::repeat_byte(0xf3)), Some(3 * 21_000));
        }
        for mode in [SelectMode::Parallel, SelectMode::Serial] {
            let parent = if mode == SelectMode::Parallel { B256::repeat_byte(0x81) } else { B256::repeat_byte(0x82) };
            let (best, plan, times) = queue.frames_for_build_in(parent, 9 * 21_000, mode);
            assert_eq!(times.slow, 0, "{mode:?}: no frame needed the per-transaction check");
            assert_eq!(times.by_ref, 3);
            assert_eq!(plan.frames.iter().map(|f| f.taken).collect::<Vec<_>>(), vec![4, 2, 3]);
            let ids: Vec<B256> = plan.frames.iter().map(|f| f.id).collect();
            let own: Vec<Arc<ValidPoolTransaction<EthPooledTransaction>>> =
                queue.take_frames(&ids).into_iter().flatten().flat_map(|txs| txs.iter().cloned().collect::<Vec<_>>()).collect();
            let handed: Vec<_> = best.collect();
            assert_eq!(handed.len(), 9);
            assert!(handed.iter().zip(&own).all(|(h, o)| Arc::ptr_eq(h, o)), "{mode:?}: the frames' own allocations");
            // The lanes gave them up: the taken list holds the same ones.
            let inner = queue.lock_inner();
            let taken = &inner.last_build.as_ref().expect("a build").1;
            assert_eq!(taken.len(), 9);
            assert!(taken.iter().zip(&own).all(|(t, o)| Arc::ptr_eq(t, o)));
            assert_eq!(inner.len, 0);
        }
    }

    /// The chained build's hand-off (`forget_mined_parallel`) for a full
    /// block the build took exactly (163,000 transactions, 2,547 senders of
    /// 64), caches cold: the taken list compared whole against the body
    /// (`ForgetTimes::whole`) against the fold and partition (the same body
    /// offered in another order). `cargo test -p n42-tx-queue --release --lib
    /// -- --ignored bench_forget_whole --nocapture`.
    #[test]
    #[ignore]
    fn bench_forget_whole() {
        for round in 0..4u8 {
            let whole = round % 2 == 1;
            let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
            let mut all = Vec::with_capacity(163_000);
            for s in 0..2_547u64 {
                let mut a = [0u8; 20];
                a[..8].copy_from_slice(&(s.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1).to_be_bytes());
                for n in 0..64u64 {
                    all.push(tx_hashed(Address::from(a), n));
                }
            }
            queue.push(all);
            let parent = B256::repeat_byte(0x50 + round);
            let mut best = queue.best_for_build(parent);
            let mut body: Vec<(Address, u64)> = std::iter::from_fn(|| best.next()).map(|t| (t.sender(), t.nonce())).collect();
            drop(best);
            if !whole {
                body.reverse();
            }
            let mut junk = vec![0u8; 1 << 30];
            for i in (0..junk.len()).step_by(4096) {
                junk[i] = round;
            }
            std::hint::black_box(&junk);
            drop(junk);
            let at = std::time::Instant::now();
            let (mined, times) = queue.forget_mined_parallel(parent, body.len(), |i| body[i]);
            let took = at.elapsed();
            assert_eq!(mined.len(), body.len());
            assert_eq!(times.whole, whole);
            eprintln!("round {round}: whole {whole}: forget of {} in {took:?} {times:?}", mined.len());
        }
    }

    /// The leader's frame selection at the bench's shape: 480k queued in
    /// frames of 500 (one transaction per sender per frame, as the flood's
    /// ingest makes them), a 163k-transaction block of 326 frames, caches
    /// A queue of `rounds` nonces for each of `senders` senders, pushed as
    /// frames of 500 the way the ingest does.
    fn framed_queue(senders: u64, rounds: u64) -> (TxQueue<EthPooledTransaction>, Vec<(Address, u64)>) {
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let mut all: Vec<(Address, u64)> = Vec::with_capacity((senders * rounds) as usize);
        for n in 0..rounds {
            for s in 0..senders {
                let mut a = [0u8; 20];
                a[..8].copy_from_slice(&(s.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1).to_be_bytes());
                all.push((Address::from(a), n));
            }
        }
        for (k, chunk) in all.chunks(500).enumerate() {
            let txs: Vec<EthPooledTransaction> = chunk.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
            let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(k as u64 + 1).to_be_bytes());
            queue.push_frame(
                txs,
                Some(NewFrame { id: B256::from(id), hashes, members: chunk.to_vec(), gas: 21_000 * chunk.len() as u64 }),
            );
        }
        (queue, all)
    }

    /// Everything the queue would offer a build on a fresh parent, in order.
    fn offered(queue: &TxQueue<EthPooledTransaction>, parent: u8) -> Vec<(Address, u64)> {
        queue.best_for_build(B256::repeat_byte(parent)).map(|t| (t.sender(), t.nonce())).collect()
    }

    /// Every sender's nonces offered from 0 upwards with no gap and no
    /// repeat, and exactly the queue's contents.
    fn assert_lanes_whole(got: &[(Address, u64)], expected: &[(Address, u64)]) {
        let mut next: std::collections::HashMap<Address, u64> = std::collections::HashMap::new();
        for (sender, nonce) in got {
            let at = next.entry(*sender).or_insert(0);
            assert_eq!(*nonce, *at, "sender {sender} offered out of order");
            *at += 1;
        }
        let mut a = got.to_vec();
        let mut b = expected.to_vec();
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a.len(), b.len(), "lost or duplicated");
        assert!(a == b, "different contents");
    }

    /// loop323 Ab: the chained build refused at the tenure handover gives a
    /// whole block's selection back, and the per-transaction untake held the
    /// queue's lock 4,866 ms doing it.
    #[test]
    fn a_refused_block_selection_goes_back_whole_and_fast() {
        let (queue, all) = framed_queue(136_000, 3);
        let before = queue.len();
        assert_eq!(before, all.len());
        let (best, plan) = queue.frames_for_build(B256::repeat_byte(0x51), 163_000 * 21_000);
        assert_eq!(plan.frames.len(), 326);
        // The take applied to the lanes, as the next lock does.
        drop(queue.lock_inner());
        assert_eq!(queue.len(), before - 163_000);
        let at = std::time::Instant::now();
        drop(best);
        let untake = at.elapsed();
        eprintln!("untake of 163,000 from a queue of {before}: {untake:?}");
        assert!(untake < std::time::Duration::from_millis(1_500), "untake took {untake:?}");
        assert_eq!(queue.len(), before);
        assert_lanes_whole(&offered(&queue, 0x52), &all);
    }

    /// The give-back's index is built before the lock is taken: a prune of
    /// other senders and a push of new frames, racing it, leave the queue
    /// exactly as running them one after the other would.
    #[test]
    fn an_untake_racing_a_prune_and_a_push_loses_nothing() {
        let (queue, all) = framed_queue(20_000, 3);
        let (best, _) = queue.frames_for_build(B256::repeat_byte(0x61), 30_000 * 21_000);
        drop(queue.lock_inner());
        // Mined elsewhere: the first 1,000 senders' nonce 0.
        let mined: Vec<(Address, u64)> = all.iter().take(1_000).copied().collect();
        // New arrivals: nonce 3 of the last 1,000 senders.
        let fresh: Vec<(Address, u64)> = all.iter().take(20_000).skip(19_000).map(|(s, _)| (*s, 3)).collect();
        let racer = {
            let queue = queue.clone();
            let mined = mined.clone();
            let fresh = fresh.clone();
            std::thread::spawn(move || {
                queue.remove_mined_batch(mined);
                queue.push(fresh.iter().map(|(s, n)| tx_hashed(*s, *n)).collect::<Vec<_>>());
            })
        };
        drop(best);
        racer.join().expect("racer");
        let mut expected: Vec<(Address, u64)> = all.iter().skip(1_000).copied().collect();
        expected.extend(fresh);
        let got = offered(&queue, 0x62);
        // The mined senders start at nonce 1 now.
        let mut next: std::collections::HashMap<Address, u64> = mined.iter().map(|(s, _)| (*s, 1)).collect();
        for (sender, nonce) in &got {
            let at = next.entry(*sender).or_insert(0);
            assert_eq!(*nonce, *at, "sender {sender} offered out of order");
            *at += 1;
        }
        let (mut a, mut b) = (got, expected);
        a.sort_unstable();
        b.sort_unstable();
        assert_eq!(a.len(), b.len(), "lost or duplicated");
        assert!(a == b, "different contents");
    }

    /// cold. `cargo test -p n42-tx-queue --release --lib -- --ignored bench_frame_selection --nocapture`.
    #[test]
    #[ignore]
    fn bench_frame_selection() {
        let senders = 160_000u64;
        let rounds = 3u64;
        let queue: TxQueue<EthPooledTransaction> = TxQueue::new();
        let mut all: Vec<(Address, u64)> = Vec::with_capacity((senders * rounds) as usize);
        for n in 0..rounds {
            for s in 0..senders {
                let mut a = [0u8; 20];
                a[..8].copy_from_slice(&(s.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1).to_be_bytes());
                all.push((Address::from(a), n));
            }
        }
        for (k, chunk) in all.chunks(500).enumerate() {
            let txs: Vec<EthPooledTransaction> = chunk.iter().map(|(s, n)| tx_hashed(*s, *n)).collect();
            let hashes: Vec<B256> = txs.iter().map(|t| *t.hash()).collect();
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(k as u64 + 1).to_be_bytes());
            queue.push_frame(
                txs,
                Some(NewFrame { id: B256::from(id), hashes, members: chunk.to_vec(), gas: 21_000 * chunk.len() as u64 }),
            );
        }
        assert_eq!(queue.frames_indexed(), all.len() / 500);
        for round in 0..3u8 {
            // The previous round's take given back, outside the timing.
            drop(queue.best_for_build(B256::repeat_byte(0x30 + round)));
            // Evict the caches: 1 GB written.
            let mut junk = vec![0u8; 1 << 30];
            for i in (0..junk.len()).step_by(4096) {
                junk[i] = round;
            }
            std::hint::black_box(&junk);
            drop(junk);
            let at = std::time::Instant::now();
            let (mut best, plan, times) = queue.frames_for_build_timed(B256::repeat_byte(0x40 + round), 163_000 * 21_000);
            let selected = at.elapsed();
            let at = std::time::Instant::now();
            drop(queue.lock_inner());
            let settled = at.elapsed();
            let at = std::time::Instant::now();
            let mut n = 0usize;
            for t in best.by_ref() {
                std::hint::black_box(&t);
                n += 1;
            }
            let pulled = at.elapsed();
            assert_eq!(plan.frames.len(), 326);
            assert_eq!(n, 163_000);
            eprintln!("round {round}: select {selected:?} {times:?}, lock after (the settle) {settled:?}, pull {n} {pulled:?}");
            drop(best);
            // The next build on another parent gives this one back.
        }
    }

    /// Records the thread it is dropped on.
    struct DropProbe(std::sync::mpsc::Sender<std::thread::ThreadId>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            let _ = self.0.send(std::thread::current().id());
        }
    }

    fn wait_for_zero(in_flight: &std::sync::atomic::AtomicUsize) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while in_flight.load(std::sync::atomic::Ordering::Acquire) != 0 {
            assert!(std::time::Instant::now() < until, "a spill slot was never released");
            std::thread::yield_now();
        }
    }

    #[test]
    fn hold_spill_frees_on_a_thread_of_its_own_and_releases_its_slot() {
        static IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(spill_free(Box::new(DropProbe(tx)), 1, &IN_FLIGHT).is_none(), "a free slot takes the garbage");
        let freed_on = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("the spill thread frees it");
        assert_ne!(freed_on, std::thread::current().id(), "freed off the caller's thread");
        wait_for_zero(&IN_FLIGHT);
    }

    #[test]
    fn hold_spill_gives_the_garbage_back_when_every_slot_is_taken() {
        static IN_FLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        // Off: nothing is spilled.
        let (tx, rx) = std::sync::mpsc::channel();
        let back = spill_free(Box::new(DropProbe(tx)), 0, &IN_FLIGHT);
        assert!(back.is_some(), "a zero allowance spills nothing");
        drop(back);
        assert_eq!(rx.recv().ok(), Some(std::thread::current().id()));
        // One slot, held by a spill that cannot finish yet.
        let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
        struct Blocker(std::sync::mpsc::Receiver<()>);
        impl Drop for Blocker {
            fn drop(&mut self) {
                let _ = self.0.recv_timeout(std::time::Duration::from_secs(5));
            }
        }
        assert!(spill_free(Box::new(Blocker(gate_rx)), 1, &IN_FLIGHT).is_none());
        assert_eq!(IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire), 1);
        let (tx, rx) = std::sync::mpsc::channel();
        let back = spill_free(Box::new(DropProbe(tx)), 1, &IN_FLIGHT);
        assert!(back.is_some(), "past the allowance the caller frees it");
        drop(back);
        assert_eq!(rx.recv().ok(), Some(std::thread::current().id()));
        assert_eq!(IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire), 1, "a refused spill takes no slot");
        drop(gate_tx);
        wait_for_zero(&IN_FLIGHT);
    }
}

#[cfg(test)]
mod snapshot_tests;

#[cfg(test)]
mod prune_tests;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod drain_tests;

#[cfg(test)]
mod ahead_tests;

#[cfg(test)]
mod depth_tests;

#[cfg(test)]
mod offlock_tests;

#[cfg(test)]
mod lean_tests;

#[cfg(test)]
mod drain_runs_tests;

#[cfg(test)]
mod road_tests;

#[cfg(test)]
mod road_bounds_tests;
