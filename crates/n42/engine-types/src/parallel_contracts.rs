// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Contract calls in the leader's parallel step (`N42_PARALLEL_CONTRACTS`,
//! stage 1: `/data/n42-build/perf/rs/PARALLEL-CONTRACTS-DESIGN.md` sections
//! 1, 3 and 4).
//!
//! - **Keys.** A call of `transfer(address,uint256)` on code on the
//!   allowlist (stage 1: the W2 token runtime, [`W2_CODE_HASH`]) is keyed by
//!   the two balance slots it is predicted to touch, `keccak(pad(sender)‖0)`
//!   and `keccak(pad(to)‖0)` ([`contract_slots`]). A union-find over the
//!   sender and slot keys in candidate order makes the groups, each rooted
//!   at its lowest index ([`partition_keyed`]); a group larger than the cap
//!   goes to the serial tail whole.
//!   The keys are only a schedule: correctness rests on the validation.
//! - **Capture.** A group holding a contract call runs on an EVM and a batch
//!   state of its own (never seeing another group's writes, so what it does
//!   is a function of the parent and its own transactions, whatever batch
//!   it shares a thread with), and every contract call's loaded accounts and
//!   slots are recorded with the index of the first transaction that touched
//!   them ([`UnitAccess`]). A reverted call's reads count and its writes do
//!   not: its slots come back unchanged.
//! - **Validation**, once after the wave ([`validate`]): a slot touched by
//!   two groups and written by one is a conflict; so is an account a call
//!   read that another group debits. Of two groups on one slot, the one that
//!   touched it at the higher index loses everything from that transaction
//!   on; on an account, the reader loses. The verdicts are a function of the
//!   groups' access sets, so the block does not depend on the thread count.

use crate::parallel_common::NotParallel;
use alloy_primitives::{
    map::{AddressMap, HashMap},
    Address, B256, U256,
};

/// The W2 token runtime's code hash (`/data/n42-build/perf/W2/code_hash.txt`):
/// the stage-1 allowlist.
pub const W2_CODE_HASH: B256 = alloy_primitives::b256!("a9c228dafeb76d30b60402d750edc29af0b18801b0b86304ea5faa25c333ceaf");

/// `transfer(address,uint256)`'s selector.
pub const TRANSFER_SELECTOR: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// Whether code with `hash` is on the stage-1 allowlist.
pub fn allowlisted(hash: &B256) -> bool {
    *hash == W2_CODE_HASH
}

/// A balance slot of the W2 layout: `keccak256(pad32(holder) ‖ pad32(0))`.
pub fn balance_slot(holder: &Address) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(holder.as_slice());
    U256::from_be_bytes(alloy_primitives::keccak256(preimage).0)
}

/// The two slots a `transfer(to, value)` call from `sender` with `input` is
/// predicted to touch (the sender's balance, then the recipient's), or
/// `None` when `input` is not that call with a clean address word.
pub fn contract_slots(sender: &Address, input: &[u8]) -> Option<[U256; 2]> {
    if input.len() != 68 || input[..4] != TRANSFER_SELECTOR || input[4..16].iter().any(|b| *b != 0) {
        return None;
    }
    let to = Address::from_slice(&input[16..36]);
    Some([balance_slot(sender), balance_slot(&to)])
}

/// `N42_CEILING_SKIP_CONTRACT_EXEC=1` (perf-only negative control, off by
/// default; legs refuse it unless their TAG starts with CTRL,
/// `/data/n42-build/perf/rs/leg-guard.sh`): one batched contract call's
/// storage write per block is corrupted (its present value plus one) before
/// the merge, so the block's post-state is wrong and the offline serial
/// replay must catch it.
pub fn ceiling_skip_contract_exec() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_CEILING_SKIP_CONTRACT_EXEC", false))
}

/// The contract calls among a step's candidates: for each candidate, the two
/// slots of the token (`keys[i].1`) it is keyed by, `None` for a plain
/// transfer -- and the largest group the batches take.
#[derive(Debug, Clone, Default)]
pub struct ContractPlan {
    /// Per candidate, in candidate order.
    pub slots: Vec<Option<[U256; 2]>>,
    /// The component cap ([`partition_keyed`]): a fixed number of
    /// transactions, never derived from the thread or batch count, so the
    /// block does not depend on either.
    pub cap: usize,
    /// The contention bypass ([`bypass_fraction`]): a step whose cap
    /// overflow or largest component is more than this fraction of its
    /// candidates leaves the contract path and runs the plain serial path.
    pub bypass: f64,
}

impl ContractPlan {
    /// A plan over `slots` with the cap `N42_PARALLEL_CONTRACTS_CAP` sets
    /// ([`component_cap`]) and the bypass `N42_PARALLEL_CONTRACTS_BYPASS`
    /// sets ([`bypass_fraction`]).
    pub fn new(slots: Vec<Option<[U256; 2]>>) -> Self {
        Self { slots, cap: component_cap(), bypass: bypass_fraction() }
    }

    /// Whether a step of `candidates` whose partition left `overflow` in the
    /// serial tail (the over-cap components, whole) and whose largest kept
    /// group is `largest` is contended past [`Self::bypass`]: either over
    /// that fraction of the candidates.
    pub fn contended(&self, candidates: usize, largest: usize, overflow: usize) -> bool {
        let line = self.bypass * candidates as f64;
        overflow as f64 > line || largest as f64 > line
    }

    /// Whether candidate `i` is a contract call.
    #[inline]
    pub fn is_contract(&self, i: usize) -> bool {
        self.slots.get(i).is_some_and(Option::is_some)
    }

    /// Whether any candidate is.
    pub fn any(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }
}

/// `N42_PARALLEL_CONTRACTS_CAP` (default [`DEFAULT_COMPONENT_CAP`]): the
/// largest group the batches take, in transactions, at least one. A fixed
/// number rather than a multiple of the mean batch: the batch count follows
/// the thread count, and the block must not.
pub fn component_cap() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        std::env::var("N42_PARALLEL_CONTRACTS_CAP").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(DEFAULT_COMPONENT_CAP).max(1)
    })
}

/// [`component_cap`]'s default.
pub const DEFAULT_COMPONENT_CAP: usize = 4096;

/// `N42_PARALLEL_CONTRACTS_BYPASS` (default [`DEFAULT_BYPASS`], a fraction
/// in (0, 1]; 1 or above never bypasses): the contention bypass of
/// [`ContractPlan::contended`]. PCT contention legs: one 70,000-call
/// component kept 4,096 on the batches and ran 65,904 serially behind them,
/// 0.36 s cycles against 0.33 s for the plain serial path.
pub fn bypass_fraction() -> f64 {
    static FRACTION: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *FRACTION.get_or_init(|| {
        std::env::var("N42_PARALLEL_CONTRACTS_BYPASS")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(DEFAULT_BYPASS)
    })
}

/// [`bypass_fraction`]'s default.
///
/// 0.75 (PSA, was 0.5): a block about half contended calls (the mixed W2
/// set: odd senders pay 64 recipients) carries one component of about half
/// its candidates, which sat on the 0.5 line and flapped; over 0.75 only a
/// block that is mostly one component is bypassed, and the mixed one runs
/// its conflict-free half in parallel and the component's overflow in the
/// serial tail.
pub const DEFAULT_BYPASS: f64 = 0.75;

/// The sticky contention verdict: after a step the bypass refused
/// ([`ContractPlan::contended`]), the next `reprobe - 1` steps leave the
/// contract path before its keying, union-find and plan (the transfer keys
/// only, as with the knob off), and the `reprobe`-th probes again. A step
/// the contract path ran clears it. PCY contention legs: the bypass decided
/// after ~42 ms of keying and partition on every block.
#[derive(Debug, Default)]
pub struct Sticky {
    left: std::sync::atomic::AtomicU32,
}

impl Sticky {
    /// A verdict with nothing pending.
    pub const fn new() -> Self {
        Self { left: std::sync::atomic::AtomicU32::new(0) }
    }

    /// Whether this step skips the contract path (one pending skip used).
    pub fn skip(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.left.fetch_update(Relaxed, Relaxed, |left| left.checked_sub(1)).is_ok()
    }

    /// A step the bypass refused: skip the next `reprobe - 1`.
    pub fn contended(&self, reprobe: u32) {
        self.left.store(reprobe.saturating_sub(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// A step the contract path ran: probe every step again.
    pub fn clear(&self) {
        self.left.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The leader's sticky verdict ([`Sticky`]).
pub static STICKY: Sticky = Sticky::new();

/// `N42_PARALLEL_CONTRACTS_REPROBE` (default [`DEFAULT_REPROBE`], at least
/// 1; 1 probes every step, i.e. no stickiness): how often a sticky
/// contention verdict is probed again, in steps.
pub fn reprobe_steps() -> u32 {
    static STEPS: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *STEPS.get_or_init(|| n42_env::parse("N42_PARALLEL_CONTRACTS_REPROBE", DEFAULT_REPROBE).max(1))
}

/// [`reprobe_steps`]'s default.
pub const DEFAULT_REPROBE: u32 = 8;

/// The cheap contention probe, before any keying: `sample` candidates taken
/// at an even stride over the step's `n` (so a sender's frame run does not
/// fill it), each a token transfer's `(token, recipient)` from `key` (`None`
/// for anything else). Contended when at least [`SAMPLE_MIN_CALLS`] of them
/// are calls and their distinct recipient slots over the calls sampled is
/// below `min_distinct`. A recipient slot two calls of a block both credit
/// is what joins the union-find's components ([`DEFAULT_SAMPLE_DISTINCT`]
/// has the W2 sets' readings). `sample` 0 is off.
pub fn sample_contended(
    n: usize,
    key: impl Fn(usize) -> Option<(Address, Address)>,
    sample: usize,
    min_distinct: f64,
) -> bool {
    if sample == 0 || n == 0 {
        return false;
    }
    let stride = (n / sample).max(1);
    let mut seen: alloy_primitives::map::HashSet<(Address, Address)> = Default::default();
    let mut calls = 0usize;
    for i in (0..n).step_by(stride).take(sample) {
        if let Some(k) = key(i) {
            calls += 1;
            seen.insert(k);
        }
    }
    calls >= SAMPLE_MIN_CALLS && (seen.len() as f64) < min_distinct * calls as f64
}

/// The fewest calls in a sample for [`sample_contended`] to call a step
/// contended.
pub const SAMPLE_MIN_CALLS: usize = 64;

/// `N42_PARALLEL_CONTRACTS_SAMPLE` (default [`DEFAULT_SAMPLE`], 0 = no
/// sample): [`sample_contended`]'s sample size.
pub fn sample_size() -> usize {
    static SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SIZE.get_or_init(|| n42_env::parse("N42_PARALLEL_CONTRACTS_SAMPLE", DEFAULT_SAMPLE))
}

/// [`sample_size`]'s default.
pub const DEFAULT_SAMPLE: usize = 512;

/// `N42_PARALLEL_CONTRACTS_SAMPLE_DISTINCT` (default
/// [`DEFAULT_SAMPLE_DISTINCT`]): the distinct share under which a sample is
/// contended.
pub fn sample_min_distinct() -> f64 {
    static SHARE: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *SHARE.get_or_init(|| {
        std::env::var("N42_PARALLEL_CONTRACTS_SAMPLE_DISTINCT")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(DEFAULT_SAMPLE_DISTINCT)
    })
}

/// [`sample_min_distinct`]'s default.
///
/// 0.6: the sample's distinct share on the W2 sets' blocks (tx_flood's
/// rules, 70,000 calls in frame order, 512 samples): contention 0.40,
/// mixed by sender 0.78, conflict-free 1.00. The mixed block goes on to the
/// full keying, where the partition keeps its conflict-free half parallel.
pub const DEFAULT_SAMPLE_DISTINCT: f64 = 0.6;

/// A pool transaction's `(token, recipient)` when it is a
/// `transfer(address,uint256)` call with a clean address word.
pub fn call_recipient(to: Option<Address>, input: &[u8]) -> Option<(Address, Address)> {
    let token = to?;
    (input.len() == 68 && input[..4] == TRANSFER_SELECTOR && input[4..16].iter().all(|b| *b == 0))
        .then(|| (token, Address::from_slice(&input[16..36])))
}

/// The groups of a step with contract calls: a union-find over each
/// candidate's sender and, for a contract call, its two `(token, slot)` keys,
/// in candidate order, every root the group's lowest index; the groups in
/// root order, each in candidate order. A group over `cap` is handed back
/// whole (sorted, with every other over-cap group) for the serial tail and
/// leaves no group behind: PSA's mixed W2 blocks ran a 4,096-call prefix of
/// the contended component as one batch and its ~31,000-call rest in the
/// tail, 532-542 ms a block against ~330 ms serial; the prefix batch was
/// the one long thread the tail then waited behind. Refused as [`crate::parallel_common::partition_by_sender`]
/// refuses a candidate that touches the beneficiary.
pub fn partition_keyed(
    keys: &[(Address, Address)],
    plan: &ContractPlan,
    beneficiary: Address,
    cap: usize,
) -> Result<(Vec<Vec<usize>>, Vec<usize>), NotParallel> {
    fn find(parent: &mut [u32], mut x: u32) -> u32 {
        while parent[x as usize] != x {
            let up = parent[parent[x as usize] as usize];
            parent[x as usize] = up;
            x = up;
        }
        x
    }
    fn union(parent: &mut [u32], a: u32, b: u32) {
        let (ra, rb) = (find(parent, a), find(parent, b));
        if ra != rb {
            let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
            parent[high as usize] = low;
        }
    }
    let n = keys.len();
    let mut parent: Vec<u32> = (0..n as u32).collect();
    let mut by_sender: AddressMap<u32> = AddressMap::with_capacity_and_hasher(n, Default::default());
    let mut by_slot: HashMap<(Address, U256), u32> = HashMap::default();
    for (i, &(sender, to)) in keys.iter().enumerate() {
        if sender == beneficiary || to == beneficiary {
            return Err(NotParallel::TouchesBeneficiary(i));
        }
        let at = i as u32;
        match by_sender.entry(sender) {
            alloy_primitives::map::Entry::Occupied(first) => union(&mut parent, *first.get(), at),
            alloy_primitives::map::Entry::Vacant(entry) => {
                entry.insert(at);
            }
        }
        if let Some(slots) = plan.slots.get(i).copied().flatten() {
            for slot in slots {
                match by_slot.entry((to, slot)) {
                    alloy_primitives::map::Entry::Occupied(first) => union(&mut parent, *first.get(), at),
                    alloy_primitives::map::Entry::Vacant(entry) => {
                        entry.insert(at);
                    }
                }
            }
        }
    }
    let mut group_of = vec![u32::MAX; n];
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for i in 0..n {
        let root = find(&mut parent, i as u32) as usize;
        if group_of[root] == u32::MAX {
            group_of[root] = groups.len() as u32;
            groups.push(Vec::new());
        }
        groups[group_of[root] as usize].push(i);
    }
    let mut overflow = Vec::new();
    groups.retain_mut(|group| {
        if group.len() > cap {
            overflow.append(group);
            false
        } else {
            true
        }
    });
    overflow.sort_unstable();
    Ok((groups, overflow))
}

/// What one group's contract calls touched: every location at the index of
/// the first call that touched it.
#[derive(Debug, Default, Clone)]
pub struct UnitAccess {
    /// `(address, slot)` -> (first index, written by some call).
    pub slots: HashMap<(Address, U256), (u32, bool)>,
    /// Accounts a call loaded -> first index.
    pub reads: AddressMap<u32>,
    /// Accounts a call debited (balance down, nonce or code changed) ->
    /// first index.
    pub debits: AddressMap<u32>,
}

impl UnitAccess {
    /// Candidate `i`'s loaded accounts and slots. A slot counts as written
    /// when the transaction left it changed: a reverted call's writes are
    /// undone by then, and only its reads remain.
    pub fn record<'a>(&mut self, i: usize, changes: impl Iterator<Item = evm2::evm::AccountChanges<'a>>) {
        let i = i as u32;
        for account in changes {
            let address = account.address;
            self.reads.entry(address).or_insert(i);
            let debited = match account.current {
                Some(current) => {
                    crate::graft_fold::debits(account.original, current)
                        || account.original.is_some_and(|o| o.code_hash != current.code_hash)
                }
                None => account.original.is_some(),
            };
            if debited {
                self.debits.entry(address).or_insert(i);
            }
            for (slot, value) in &account.storage.slots {
                let wrote = value.value.original != value.value.current;
                let entry = self.slots.entry((address, *slot)).or_insert((i, false));
                entry.1 |= wrote;
            }
        }
    }
}

/// One group with contract calls, as [`validate`] reads it.
#[derive(Debug)]
pub struct Unit<'a> {
    /// The group's root: its lowest candidate index.
    pub id: usize,
    /// What its calls touched.
    pub access: &'a UnitAccess,
}

/// What [`validate`] decided: per losing unit (its position in the units
/// given), the index from which its transactions are lost; and how many
/// conflicts there were (one a location and losing unit).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// `(unit position, first lost index)`, sorted by position.
    pub cuts: Vec<(usize, usize)>,
    /// Conflicts found.
    pub conflicts: usize,
}

/// One slot access in a validation shard: (location, unit position, first
/// index, written).
type SlotEntry = ((Address, U256), usize, u32, bool);

/// The shards the slot map is checked in.
const SHARDS: usize = 16;

/// The conflicts among `units` (the groups with contract calls) and the
/// rest of the step: `debited_by(address)` names the groups whose
/// transactions debit `address` outside the units' records (the senders of
/// every candidate), by group root.
///
/// - A slot touched by two units and written by either: of the units on it
///   in order of their first touch, one loses at its first touch when it
///   writes the slot or an earlier one does. The lowest keeps it.
/// - An account a unit's call read and another group debits (a sender of
///   theirs, or a debit in another unit's calls): the reader loses at its
///   read.
///
/// The slot map is sharded by location and checked on `pool` when given.
pub fn validate(
    units: &[Unit<'_>],
    debited_by: &(dyn Fn(&Address) -> Vec<usize> + Sync),
    pool: Option<&rayon::ThreadPool>,
) -> Verdict {
    // Slots: every (location, unit position, first, wrote) in its shard.
    let mut shards: Vec<Vec<SlotEntry>> = (0..SHARDS).map(|_| Vec::new()).collect();
    for (u, unit) in units.iter().enumerate() {
        for (location, &(first, wrote)) in &unit.access.slots {
            let shard = (location.1.as_limbs()[0] as usize ^ location.0[19] as usize) % SHARDS;
            shards[shard].push((*location, u, first, wrote));
        }
    }
    let check = |mut shard: Vec<SlotEntry>| -> (Vec<(usize, usize)>, usize) {
        shard.sort_unstable_by_key(|a| (a.0, a.2, a.1));
        let (mut cuts, mut conflicts) = (Vec::new(), 0);
        let mut start = 0;
        while start < shard.len() {
            let mut end = start + 1;
            while end < shard.len() && shard[end].0 == shard[start].0 {
                end += 1;
            }
            let mut written = shard[start].3;
            for entry in &shard[start + 1..end] {
                if entry.3 || written {
                    cuts.push((entry.1, entry.2 as usize));
                    conflicts += 1;
                }
                written |= entry.3;
            }
            start = end;
        }
        (cuts, conflicts)
    };
    let checked: Vec<(Vec<(usize, usize)>, usize)> = match pool {
        Some(pool) => {
            use rayon::prelude::*;
            pool.install(|| shards.into_par_iter().map(check).collect())
        }
        None => shards.into_iter().map(check).collect(),
    };
    let mut cut: Vec<Option<usize>> = vec![None; units.len()];
    let mut conflicts = 0;
    let mut lose = |u: usize, at: usize| {
        cut[u] = Some(cut[u].map_or(at, |c| c.min(at)));
    };
    for (cuts, n) in checked {
        conflicts += n;
        for (u, at) in cuts {
            lose(u, at);
        }
    }
    // Accounts: a read against another group's debit.
    let mut debits_in_units: AddressMap<Vec<usize>> = AddressMap::default();
    for unit in units {
        for address in unit.access.debits.keys() {
            debits_in_units.entry(*address).or_default().push(unit.id);
        }
    }
    for (u, unit) in units.iter().enumerate() {
        let mut reads: Vec<(&Address, &u32)> = unit.access.reads.iter().collect();
        reads.sort_unstable();
        for (address, &at) in reads {
            let other = |by: &usize| *by != unit.id;
            if debited_by(address).iter().any(other) || debits_in_units.get(address).is_some_and(|by| by.iter().any(other)) {
                lose(u, at as usize);
                conflicts += 1;
            }
        }
    }
    let cuts = cut.into_iter().enumerate().filter_map(|(u, c)| c.map(|c| (u, c))).collect();
    Verdict { cuts, conflicts }
}

/// `N42_CEILING_SKIP_CONTRACT_EXEC`'s fault: in the first of `bundles` that
/// holds a slot, its lowest account's lowest slot written one higher than
/// the call left it. Whether one was found.
pub fn corrupt_one_slot<'a>(bundles: impl Iterator<Item = &'a mut reth_trie::bundle_state::BundleState>) -> bool {
    for bundle in bundles {
        let Some(address) = bundle.state.iter().filter(|(_, a)| !a.storage.is_empty()).map(|(address, _)| *address).min() else {
            continue;
        };
        let Some(account) = bundle.state.get_mut(&address) else { continue };
        let Some(slot) = account.storage.keys().min().copied() else { continue };
        if let Some(value) = account.storage.get_mut(&slot) {
            value.present_value = value.present_value.wrapping_add(U256::from(1u64));
            tracing::warn!(target: "n42::parallel_build", %address, %slot, "N42_CEILING_SKIP_CONTRACT_EXEC: one contract call's storage write corrupted");
            return true;
        }
    }
    false
}

/// The contract path's counts for one step, on the build's log line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ContractStats {
    /// Contract calls the parallel prefix kept.
    pub contract_txs_batched: usize,
    /// Conflicts the validation found.
    pub conflicts: usize,
    /// Transactions lost from a losing group's suffix.
    pub lost_suffix_txs: usize,
    /// Transactions the contract path sent to the serial tail: the cap's
    /// overflow, the lost suffixes and, on a guard trip, every group with a
    /// contract call.
    pub serial_tail_txs: usize,
    /// 1 when the lost suffixes passed a tenth of the step and the contract
    /// calls were taken out of the batches.
    pub guard_trips: usize,
}

/// Whether the lost suffixes (`lost` of `len` candidates) trip the guard:
/// more than a tenth of the step.
pub fn guard_trips(lost: usize, len: usize) -> bool {
    lost * 10 > len
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(i: u64) -> Address {
        Address::left_padding_from(&i.to_be_bytes())
    }

    fn calldata(to: Address, value: u64) -> Vec<u8> {
        let mut input = TRANSFER_SELECTOR.to_vec();
        input.extend_from_slice(B256::left_padding_from(to.as_slice()).as_slice());
        input.extend_from_slice(&U256::from(value).to_be_bytes::<32>());
        input
    }

    #[test]
    fn the_slots_come_from_the_calldata() {
        let input = calldata(addr(9), 5);
        assert_eq!(contract_slots(&addr(1), &input), Some([balance_slot(&addr(1)), balance_slot(&addr(9))]));
        let mut dirty = input.clone();
        dirty[4] = 1;
        assert_eq!(contract_slots(&addr(1), &dirty), None, "a dirty address word");
        assert_eq!(contract_slots(&addr(1), &input[..67]), None, "short calldata");
        let mut other = input;
        other[0] = 0x70;
        assert_eq!(contract_slots(&addr(1), &other), None, "another selector");
    }

    /// Senders 1..: tx 0 (1 -> h7), tx 1 (2 -> h7) share the recipient's
    /// slot; tx 2 a plain transfer of sender 1; tx 3 (3 -> h8) alone; tx 4
    /// (8 -> h3): sender 8's own slot is h8, tx 3's recipient's.
    #[test]
    fn the_union_find_roots_groups_at_their_lowest_index() {
        let token = addr(0x4242);
        let keys = vec![(addr(1), token), (addr(2), token), (addr(1), addr(50)), (addr(3), token), (addr(8), token)];
        let plan = ContractPlan {
            cap: DEFAULT_COMPONENT_CAP,
            bypass: DEFAULT_BYPASS,
            slots: vec![
                contract_slots(&addr(1), &calldata(addr(7), 1)),
                contract_slots(&addr(2), &calldata(addr(7), 1)),
                None,
                contract_slots(&addr(3), &calldata(addr(8), 1)),
                contract_slots(&addr(8), &calldata(addr(3), 1)),
            ],
        };
        let (groups, overflow) = partition_keyed(&keys, &plan, addr(0xbe), 100).expect("no beneficiary");
        assert_eq!(groups, vec![vec![0, 1, 2], vec![3, 4]]);
        assert!(overflow.is_empty());
        // Over the cap the whole component goes to the tail, no prefix kept.
        let (groups, overflow) = partition_keyed(&keys, &plan, addr(0xbe), 2).expect("no beneficiary");
        assert_eq!(groups, vec![vec![3, 4]]);
        assert_eq!(overflow, vec![0, 1, 2]);
        assert!(matches!(partition_keyed(&keys, &plan, addr(3), 100), Err(NotParallel::TouchesBeneficiary(3))));
    }

    fn access(slots: &[(u64, u32, bool)], reads: &[(u64, u32)], debits: &[(u64, u32)]) -> UnitAccess {
        UnitAccess {
            slots: slots.iter().map(|&(s, i, w)| ((addr(0x4242), U256::from(s)), (i, w))).collect(),
            reads: reads.iter().map(|&(a, i)| (addr(a), i)).collect(),
            debits: debits.iter().map(|&(a, i)| (addr(a), i)).collect(),
        }
    }

    #[test]
    fn the_later_toucher_of_a_written_slot_loses_and_readers_share() {
        // Unit 0 reads s1 at 2, unit 1 writes it at 5, unit 2 reads it at 9:
        // unit 1 loses at 5 (an earlier unit touched it), unit 2 at 9.
        let a = access(&[(1, 2, false)], &[], &[]);
        let b = access(&[(1, 5, true)], &[], &[]);
        let c = access(&[(1, 9, false), (2, 9, false)], &[], &[]);
        let d = access(&[(2, 11, false)], &[], &[]);
        let units = [Unit { id: 0, access: &a }, Unit { id: 3, access: &b }, Unit { id: 6, access: &c }, Unit { id: 10, access: &d }];
        let none = |_: &Address| Vec::new();
        let verdict = validate(&units, &none, None);
        assert_eq!(verdict, Verdict { cuts: vec![(1, 5), (2, 9)], conflicts: 2 });
        // Readers alone never conflict.
        let units = [Unit { id: 0, access: &a }, Unit { id: 6, access: &c }];
        assert_eq!(validate(&units, &none, None), Verdict::default());
    }

    #[test]
    fn a_read_of_an_account_another_group_debits_loses() {
        let a = access(&[], &[(20, 4), (21, 4)], &[(21, 4)]);
        let b = access(&[], &[(21, 7)], &[]);
        let units = [Unit { id: 4, access: &a }, Unit { id: 7, access: &b }];
        // Sender 20 is debited by group 1 (a transfer group).
        let debited_by = |address: &Address| if *address == addr(20) { vec![1] } else { Vec::new() };
        let verdict = validate(&units, &debited_by, None);
        assert_eq!(verdict, Verdict { cuts: vec![(0, 4), (1, 7)], conflicts: 2 });
    }
}

#[cfg(test)]
mod bypass_tests {
    use super::{sample_contended, ContractPlan, Sticky, DEFAULT_BYPASS, DEFAULT_SAMPLE, DEFAULT_SAMPLE_DISTINCT};
    use alloy_primitives::Address;

    fn a(i: u64) -> Address {
        Address::from_word(alloy_primitives::B256::from(alloy_primitives::U256::from(i)))
    }

    /// tx_flood's W2 rules (`crates/n42/h2-node/examples/tx_flood.rs`): the
    /// token of global index `i` (splitmix64, token 0 for 90 of 300
    /// buckets) and its recipient slot (Knuth's hash mod the spread).
    fn w2_pair(i: u64, spread: u64) -> (Address, Address) {
        let mut z = i.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let bucket = (z ^ (z >> 31)) % 300;
        let token = if bucket < 90 { 0 } else { 1 + (bucket - 90) % 15 };
        let slot = u64::from((i as u32).wrapping_mul(2_654_435_761)) % spread;
        (a(0x4242_0000 + token), a(0x1_0000_0000 + slot))
    }

    /// A 70,000-call block as the ingest delivers it: frames of 500 nonces,
    /// one sender each, the 64 workers' senders at one index of their
    /// 293-sender parts side by side; `spread(sender)` is the sender's
    /// recipient spread.
    fn w2_block(spread: impl Fn(u64) -> u64) -> Vec<(Address, Address)> {
        let mut out = Vec::with_capacity(70_000);
        'all: for j in 0..293u64 {
            for w in 0..64u64 {
                let sender = w * 293 + j;
                if sender >= 18_750 {
                    continue;
                }
                for n in 0..500u64 {
                    out.push(w2_pair(sender * 32_000 + n, spread(sender)));
                    if out.len() == 70_000 {
                        break 'all;
                    }
                }
            }
        }
        out
    }

    /// The contention W2 set (64 recipients) is contended at the defaults;
    /// the conflict-free one (2,000,000) and the mixed one (odd senders at
    /// 64) are not: they go on to the full keying.
    #[test]
    fn the_sample_tells_the_contention_set_from_the_conflict_free_and_the_mixed_ones() {
        let run = |spread: &dyn Fn(u64) -> u64| {
            let block = w2_block(spread);
            sample_contended(block.len(), |i| Some(block[i]), DEFAULT_SAMPLE, DEFAULT_SAMPLE_DISTINCT)
        };
        assert!(run(&|_| 64));
        assert!(!run(&|_| 2_000_000));
        assert!(!run(&|s| if s % 2 == 1 { 64 } else { 2_000_000 }));
    }

    /// Both sides of the line, too few calls, and off.
    #[test]
    fn the_sample_line_the_minimum_and_off() {
        // 512 calls over 400 distinct recipients: 0.78.
        let k = |i: usize| Some((a(1), a(i as u64 % 400)));
        assert!(sample_contended(512, k, 512, 0.85));
        assert!(!sample_contended(512, k, 512, 0.75));
        // Plain transfers (no calls) or fewer than 64 calls: never contended.
        assert!(!sample_contended(70_000, |_| None, 512, 0.85));
        assert!(!sample_contended(70_000, |i| (i % 1000 == 0).then(|| (a(1), a(2))), 512, 0.85));
        // One recipient for all, but the sample is off.
        assert!(!sample_contended(70_000, |_| Some((a(1), a(2))), 0, 0.85));
        assert!(sample_contended(70_000, |_| Some((a(1), a(2))), 512, 0.85));
    }

    /// The address word of a `transfer` call, nothing else.
    #[test]
    fn a_call_recipient_is_read_from_the_calldata() {
        let mut input = vec![0xa9, 0x05, 0x9c, 0xbb];
        input.extend_from_slice(alloy_primitives::B256::left_padding_from(a(7).as_slice()).as_slice());
        input.extend_from_slice(&[0u8; 32]);
        assert_eq!(super::call_recipient(Some(a(9)), &input), Some((a(9), a(7))));
        assert_eq!(super::call_recipient(None, &input), None);
        assert_eq!(super::call_recipient(Some(a(9)), &input[..67]), None);
    }

    /// A contended step skips the next seven of eight, then probes; a step
    /// the contract path ran clears the verdict; reprobe 1 never skips.
    #[test]
    fn the_sticky_verdict_skips_reprobe_minus_one_steps_then_probes() {
        let sticky = Sticky::new();
        assert!(!sticky.skip(), "nothing pending at the start");
        sticky.contended(8);
        for step in 0..7 {
            assert!(sticky.skip(), "step {step} after the verdict skips");
        }
        assert!(!sticky.skip(), "the eighth probes");
        sticky.contended(8);
        assert!(sticky.skip());
        sticky.clear();
        assert!(!sticky.skip(), "cleared by a step the contract path ran");
        sticky.contended(1);
        assert!(!sticky.skip(), "reprobe 1: every step probes");
        sticky.contended(0);
        assert!(!sticky.skip(), "reprobe 0 is read as 1");
    }

    fn plan(cap: usize, bypass: f64) -> ContractPlan {
        ContractPlan { slots: Vec::new(), cap, bypass }
    }

    /// Both sides of the line, on the overflow and on the component.
    #[test]
    fn contended_is_over_the_share_on_either_measure() {
        let p = plan(4096, 0.5);
        // PCF/PCT contention step: one component of 70,000, all in the tail.
        assert!(p.contended(70_000, 0, 70_000));
        // Conflict-free W2: many small components, nothing over the cap.
        assert!(!p.contended(70_000, 300, 0));
        // Exactly half is not over.
        assert!(!p.contended(100, 50, 0));
        assert!(p.contended(100, 51, 0));
        // An overflow over half, or a kept group over it.
        assert!(p.contended(100, 10, 51));
        assert!(!p.contended(10_000, 4096, 100));
        // A bypass of 1 never fires.
        assert!(!plan(4096, 1.0).contended(70_000, 0, 70_000));
        // The default: the contention step is over it, the mixed one (a
        // component of about half the block, overflowing the cap) is not.
        let d = plan(4096, DEFAULT_BYPASS);
        assert!(d.contended(70_000, 0, 70_000));
        assert!(!d.contended(70_000, 500, 35_500));
        assert!(p.contended(70_000, 500, 35_500));
    }
}
