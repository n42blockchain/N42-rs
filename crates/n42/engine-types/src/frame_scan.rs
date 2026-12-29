// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A frame's includability facts, summed once at ingest
//! (`N42_FOLLOWER_FRAME_SCAN=1`, `docs/BREAKTHROUGH_DESIGN.md` section 1).
//!
//! The follower's includability check (`check_includable` in `bin/n42`)
//! scanned every transaction of a block on the vote road: its chain id, fee
//! cap, priority fee, authorization list, intrinsic gas, the nonces chaining
//! within a sender's run and the run's cost -- 163,000 transactions on the
//! check pool beside the execution's batches. All of that but the fee cap
//! against the block's base fee is a fact about the transaction alone, so it
//! is summed here per frame when the ingest admits the frame, in frame
//! order: the gas total, the smallest fee cap, the chain id the frame's
//! transactions carry, and the sender runs with their nonces and costs. The
//! check then reads ~326 summaries and their runs instead of the
//! transactions.
//!
//! Only a *clean* frame is summed: one in which no transaction is refused on
//! its own terms (under [`SUMMARY_SPEC`]) and every run's nonces are
//! contiguous. Anything else -- a frame with a flaw, a cut last frame, a
//! frame the proposer's fill supplied, a block under another fork -- is
//! scanned transaction by transaction exactly as before, so a verdict and its
//! message never depend on whether a summary existed.

use alloy_primitives::{map::B256HashMap, Address, B256, U256};
use evm2::SpecId;
use std::sync::{Arc, Mutex};

use crate::N42PooledTransaction;
use n42_tx_types::N42TxEnvelope as TransactionSigned;

/// The fork the summaries' intrinsic gas is computed under; a block under any
/// other is scanned per transaction.
pub const SUMMARY_SPEC: SpecId = SpecId::OSAKA;

/// The rules a transaction's own gas is judged by: a spec's, or profile 1's
/// before Amsterdam (Osaka with neither EIP-7825's cap nor EIP-7623's floor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxGasRules {
    /// The spec the block executes under.
    pub spec: SpecId,
    /// Whether the chain is a profile-1 one.
    pub profile1: bool,
}

impl From<SpecId> for TxGasRules {
    fn from(spec: SpecId) -> Self {
        Self { spec, profile1: false }
    }
}

impl TxGasRules {
    /// Changes `version`, the spec's own, to these rules.
    pub fn apply(self, version: &mut evm2::Version) {
        if self.profile1 && self.spec == SpecId::OSAKA {
            version.tx_gas_limit_cap = u64::MAX;
            version.features.remove(evm2::EvmFeatures::EIP7623);
        }
    }

    /// The EVM version with these rules.
    pub fn version(self) -> evm2::Version {
        let mut version = evm2::Version::new(self.spec);
        self.apply(&mut version);
        version
    }
}

/// How many summaries are kept; the oldest leave first. Twice the queue's
/// frame index bound: a frame is read once, by the block that carries it.
const MAX_SUMMARIES: usize = 32_768;

/// One sender's consecutive transactions within a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRun {
    /// The sender.
    pub sender: Address,
    /// The run's first position within the frame.
    pub offset: u32,
    /// The first transaction's nonce; the run's nonces follow it one by one.
    pub first_nonce: u64,
    /// How many transactions.
    pub len: u64,
    /// The run's cost ([`tx_cost`] summed with [`cost_add`]).
    pub cost: U256,
}

/// A clean frame's includability facts ([`summarize`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameScan {
    /// How many transactions the frame holds.
    pub len: usize,
    /// The chain id every transaction that carries one carries; `None` when
    /// none does.
    pub chain_id: Option<u64>,
    /// The smallest fee cap: the frame passes a block's base fee when this does.
    pub min_fee_cap: u128,
    /// The sum of the gas limits, saturating.
    pub gas_total: u64,
    /// The sender runs, in frame order.
    pub runs: Vec<FrameRun>,
}

impl FrameScan {
    /// Whether this summary answers for a block under `spec`, of chain
    /// `chain_id`, at `base_fee`: anything else and the frame is scanned.
    pub fn usable(&self, chain_id: u64, spec: SpecId, base_fee: u128) -> bool {
        spec == SUMMARY_SPEC && self.chain_id.is_none_or(|id| id == chain_id) && self.min_fee_cap >= base_fee
    }
}

/// The intrinsic gas -- the transaction's kind, calldata, access list and
/// authorizations under this fork -- that its gas limit does not cover, or
/// `None` if it does. The one definition the check and the summaries share.
pub fn intrinsic_gas_shortfall(tx: &TransactionSigned, spec: SpecId) -> Option<u64> {
    intrinsic_gas_shortfall_from(tx, None, spec)
}

/// [`intrinsic_gas_shortfall`] for a transaction whose sender is known. From
/// [`SpecId::AMSTERDAM`] on the intrinsic base is EIP-2780's, which depends on
/// the value and on whether the transaction calls its own sender (12,000 for
/// a self-transfer, +3,000 for another recipient, +6,000 with value); without
/// the sender a call is priced as one to another account.
pub fn intrinsic_gas_shortfall_from(tx: &TransactionSigned, sender: Option<Address>, rules: impl Into<TxGasRules>) -> Option<u64> {
    use alloy_consensus::Transaction as _;

    let (al_accounts, al_storages) = tx
        .access_list()
        .map(|list| (list.len() as u64, list.iter().map(|item| item.storage_keys.len() as u64).sum::<u64>()))
        .unwrap_or((0, 0));
    // evm2's own intrinsic rule (`intrinsic_and_floor_gas`, the one its
    // handlers validate with), plus EIP-7702's per-authorization charge as
    // reth's `EvmTransactionValidationGasRules` adds it. evm2 charges no state
    // gas at the intrinsic phase (EIP-2780 moved it to the runtime phase).
    let version = rules.into().version();
    // Without the sender a call is priced as one to another account.
    let caller = sender.unwrap_or_else(|| match tx.kind().to() {
        Some(to) if to.is_zero() => Address::with_last_byte(1),
        _ => Address::ZERO,
    });
    let (mut intrinsic, floor) = evm2::ethereum::intrinsic_and_floor_gas(
        &version,
        caller,
        tx.kind(),
        tx.input(),
        al_accounts,
        al_storages,
        tx.value(),
    );
    if version.feature(evm2::EvmFeatures::EIP7702) {
        intrinsic += tx.authorization_list().map_or(0, |list| list.len() as u64)
            * version.gas_params.get(evm2::version::GasId::TxEip7702PerEmptyAccountCost);
    }
    let needed = intrinsic.max(floor);
    (tx.gas_limit() < needed).then_some(needed)
}

/// The cost that stands for "does not fit in 256 bits". A sum that overflows
/// becomes this and stays this, and [`cost_over`] refuses it against any
/// balance, so an overflow is a balance fault and never a wrapped or merely
/// capped figure. (A true cost of exactly 2^256-1 is refused too: no balance
/// can pay it.)
pub const COST_OVERFLOW: U256 = U256::MAX;

/// `a + b`, or [`COST_OVERFLOW`] when the sum does not fit.
pub fn cost_add(a: U256, b: U256) -> U256 {
    a.checked_add(b).unwrap_or(COST_OVERFLOW)
}

/// Whether `cost` is more than `balance` can pay, an overflow included.
pub fn cost_over(cost: U256, balance: U256) -> bool {
    cost >= COST_OVERFLOW || cost > balance
}

/// The per-run cost of one transaction: value plus gas at the fee cap plus
/// blob gas at its cap, or [`COST_OVERFLOW`] when that does not fit. The one
/// definition the check and the summaries share.
pub fn tx_cost(tx: &TransactionSigned) -> U256 {
    use alloy_consensus::Transaction as _;
    let gas = U256::from(tx.gas_limit()) * U256::from(tx.max_fee_per_gas());
    let blobs = U256::from(tx.blob_gas_used().unwrap_or(0)) * U256::from(tx.max_fee_per_blob_gas().unwrap_or(0));
    cost_add(cost_add(tx.value(), gas), blobs)
}

/// A frame's summary from its transactions and senders in frame order, or
/// `None` when any of them would make the check say something other than
/// "includable" on its own terms (see the module docs).
pub fn summarize<'a>(txs: impl IntoIterator<Item = (&'a TransactionSigned, Address)>) -> Option<FrameScan> {
    use alloy_consensus::Transaction as _;
    let mut scan = FrameScan { len: 0, chain_id: None, min_fee_cap: u128::MAX, gas_total: 0, runs: Vec::new() };
    for (offset, (tx, sender)) in txs.into_iter().enumerate() {
        if let Some(id) = tx.chain_id() {
            match scan.chain_id {
                Some(held) if held != id => return None,
                _ => scan.chain_id = Some(id),
            }
        }
        let cap = tx.max_fee_per_gas();
        if tx.max_priority_fee_per_gas().is_some_and(|tip| tip > cap) {
            return None;
        }
        if tx.authorization_list().is_some_and(|list| list.is_empty()) {
            return None;
        }
        // Not includable under deferred execution (gov5's rule): the check
        // refuses it transaction by transaction.
        if alloy_consensus::Typed2718::is_eip4844(tx) {
            return None;
        }
        if intrinsic_gas_shortfall(tx, SUMMARY_SPEC).is_some() {
            return None;
        }
        scan.min_fee_cap = scan.min_fee_cap.min(cap);
        scan.gas_total = scan.gas_total.saturating_add(tx.gas_limit());
        match scan.runs.last_mut() {
            Some(run) if run.sender == sender => {
                if tx.nonce() != run.first_nonce.saturating_add(run.len) {
                    return None;
                }
                run.len += 1;
                run.cost = cost_add(run.cost, tx_cost(tx));
            }
            _ => scan.runs.push(FrameRun {
                sender,
                offset: u32::try_from(offset).ok()?,
                first_nonce: tx.nonce(),
                len: 1,
                cost: tx_cost(tx),
            }),
        }
        scan.len += 1;
    }
    Some(scan)
}

#[derive(Debug, Default)]
struct Store {
    by_id: B256HashMap<Arc<FrameScan>>,
    order: std::collections::VecDeque<B256>,
}

fn store() -> &'static Mutex<Store> {
    static STORE: std::sync::OnceLock<Mutex<Store>> = std::sync::OnceLock::new();
    STORE.get_or_init(Mutex::default)
}

/// `N42_FOLLOWER_FRAME_SCAN=1`, read once: the ingest sums its frames and the
/// check reads the sums.
pub fn enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| n42_env::flag("N42_FOLLOWER_FRAME_SCAN", false))
}

/// Files a frame's summary under its id.
pub fn remember(id: B256, scan: FrameScan) {
    let mut store = store().lock().unwrap_or_else(|p| p.into_inner());
    if store.by_id.insert(id, Arc::new(scan)).is_none() {
        store.order.push_back(id);
    }
    while store.order.len() > MAX_SUMMARIES {
        if let Some(old) = store.order.pop_front() {
            store.by_id.remove(&old);
        }
    }
}

/// The summaries of `ids`, one lock for all of them.
pub fn lookup(ids: impl IntoIterator<Item = B256>) -> Vec<Option<Arc<FrameScan>>> {
    let store = store().lock().unwrap_or_else(|p| p.into_inner());
    ids.into_iter().map(|id| store.by_id.get(&id).cloned()).collect()
}

/// A checked block's frame layout, filed by the frame road
/// ([`crate::engine_validator`]'s `describe_frames`) for its includability
/// check: each frame's id, its count in the block, and whether the block's
/// transactions there are the frame's own, taken whole from this node's index
/// (only then may the frame's summary stand for them).
pub type Layout = Vec<(B256, usize, bool)>;

/// The last few blocks' layouts, newest last.
type Layouts = Mutex<std::collections::VecDeque<(B256, Arc<Layout>)>>;

fn layouts() -> &'static Layouts {
    static LAYOUTS: std::sync::OnceLock<Layouts> = std::sync::OnceLock::new();
    LAYOUTS.get_or_init(Mutex::default)
}

/// Files `block`'s layout for its check (a few blocks are kept).
pub fn remember_layout(block: B256, layout: Layout) {
    if !enabled() {
        return;
    }
    let mut held = layouts().lock().unwrap_or_else(|p| p.into_inner());
    held.retain(|(hash, _)| *hash != block);
    held.push_back((block, Arc::new(layout)));
    while held.len() > 16 {
        held.pop_front();
    }
}

/// `block`'s layout, when its frame road filed one.
pub fn layout_of(block: &B256) -> Option<Arc<Layout>> {
    if !enabled() {
        return None;
    }
    let held = layouts().lock().unwrap_or_else(|p| p.into_inner());
    held.iter().rev().find(|(hash, _)| hash == block).map(|(_, layout)| Arc::clone(layout))
}

/// The ingest's hook: a frame admitted whole, its transactions as decoded
/// (in any order) and its hashes in frame order. Sums it when the flag is on,
/// the transactions are this node's pooled type and they are exactly the
/// frame's; otherwise does nothing.
/// `decoded` is the ingest's `Vec` of its pool's transaction type, as `Any`
/// (`n42_tx_ingest::FrameHook`).
pub fn note_admitted_any(id: B256, hashes: &[B256], decoded: &dyn std::any::Any) {
    use reth_transaction_pool::PoolTransaction as _;
    if !enabled() {
        return;
    }
    let Some(decoded) = decoded.downcast_ref::<Vec<N42PooledTransaction>>().map(Vec::as_slice) else {
        return;
    };
    if hashes.len() != decoded.len() {
        return;
    }
    let in_order = decoded.iter().zip(hashes).all(|(tx, hash)| tx.hash() == hash);
    let ordered: Vec<&N42PooledTransaction> = if in_order {
        decoded.iter().collect()
    } else {
        let at: B256HashMap<&N42PooledTransaction> = decoded.iter().map(|tx| (*tx.hash(), tx)).collect();
        match hashes.iter().map(|hash| at.get(hash).copied()).collect::<Option<Vec<_>>>() {
            Some(ordered) => ordered,
            None => return,
        }
    };
    if let Some(scan) = summarize(ordered.iter().map(|tx| (tx.transaction().inner(), tx.transaction().signer()))) {
        remember(id, scan);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Signed, TxEip1559};
    use alloy_primitives::{Signature, TxKind};

    fn transfer(nonce: u64, gas_limit: u64, fee: u128) -> TransactionSigned {
        let tx = TxEip1559 {
            chain_id: 7,
            nonce,
            gas_limit,
            max_fee_per_gas: fee,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(Address::repeat_byte(9)),
            value: U256::from(5),
            ..Default::default()
        };
        let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::random());
        TransactionSigned::from(reth_ethereum_primitives::TransactionSigned::from(signed))
    }

    #[test]
    fn a_clean_frame_sums_its_runs() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let txs = [(transfer(3, 21_000, 10), a), (transfer(4, 21_000, 12), a), (transfer(0, 21_000, 11), b)];
        let scan = summarize(txs.iter().map(|(tx, s)| (tx, *s))).expect("clean");
        assert_eq!(scan.len, 3);
        assert_eq!(scan.chain_id, Some(7));
        assert_eq!(scan.min_fee_cap, 10);
        assert_eq!(scan.gas_total, 63_000);
        assert_eq!(scan.runs.len(), 2);
        assert_eq!((scan.runs[0].offset, scan.runs[0].first_nonce, scan.runs[0].len), (0, 3, 2));
        assert_eq!(scan.runs[0].cost, tx_cost(&txs[0].0) + tx_cost(&txs[1].0));
        assert_eq!((scan.runs[1].offset, scan.runs[1].len), (2, 1));
        assert!(scan.usable(7, SUMMARY_SPEC, 10));
        assert!(!scan.usable(7, SUMMARY_SPEC, 11));
        assert!(!scan.usable(8, SUMMARY_SPEC, 1));
        assert!(!scan.usable(7, SpecId::PRAGUE, 1));
    }

    #[test]
    fn a_flawed_frame_is_not_summed() {
        let a = Address::repeat_byte(1);
        let gap = [(transfer(3, 21_000, 10), a), (transfer(5, 21_000, 10), a)];
        assert!(summarize(gap.iter().map(|(tx, s)| (tx, *s))).is_none());
        let short = [(transfer(0, 20_000, 10), a)];
        assert!(summarize(short.iter().map(|(tx, s)| (tx, *s))).is_none());
    }

    fn with_chain(mut tx: TxEip1559, nonce: u64) -> TransactionSigned {
        tx.nonce = nonce;
        let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::random());
        TransactionSigned::from(reth_ethereum_primitives::TransactionSigned::from(signed))
    }

    fn base_tx() -> TxEip1559 {
        TxEip1559 {
            chain_id: 7,
            gas_limit: 21_000,
            max_fee_per_gas: 10,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(Address::repeat_byte(9)),
            ..Default::default()
        }
    }

    #[test]
    fn frames_that_mix_chains_or_invert_fees_are_not_summed() {
        let a = Address::repeat_byte(1);
        let other_chain = [(with_chain(base_tx(), 0), a), (with_chain(TxEip1559 { chain_id: 8, ..base_tx() }, 1), a)];
        assert!(summarize(other_chain.iter().map(|(tx, s)| (tx, *s))).is_none());
        let tip_over_cap = [(with_chain(TxEip1559 { max_priority_fee_per_gas: 11, ..base_tx() }, 0), a)];
        assert!(summarize(tip_over_cap.iter().map(|(tx, s)| (tx, *s))).is_none());
    }

    #[test]
    fn an_empty_frame_is_clean_and_usable_at_any_base_fee() {
        let scan = summarize(std::iter::empty()).expect("nothing to refuse");
        assert_eq!((scan.len, scan.chain_id, scan.gas_total, scan.runs.len()), (0, None, 0, 0));
        assert_eq!(scan.min_fee_cap, u128::MAX);
        // No chain id of its own: any chain's block will do.
        assert!(scan.usable(1, SUMMARY_SPEC, u128::MAX));
    }

    #[test]
    fn a_sender_that_returns_after_another_starts_a_new_run() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let txs = [(with_chain(base_tx(), 0), a), (with_chain(base_tx(), 4), b), (with_chain(base_tx(), 9), a)];
        let scan = summarize(txs.iter().map(|(tx, s)| (tx, *s))).expect("clean");
        let shape: Vec<_> = scan.runs.iter().map(|r| (r.sender, r.offset, r.first_nonce, r.len)).collect();
        assert_eq!(shape, vec![(a, 0, 0, 1), (b, 1, 4, 1), (a, 2, 9, 1)]);
        assert_eq!(scan.len, 3);
    }

    #[test]
    fn the_intrinsic_shortfall_names_what_the_gas_limit_misses() {
        let enough = with_chain(base_tx(), 0);
        assert_eq!(intrinsic_gas_shortfall(&enough, SUMMARY_SPEC), None);
        let short = with_chain(TxEip1559 { gas_limit: 20_999, ..base_tx() }, 0);
        assert_eq!(intrinsic_gas_shortfall(&short, SUMMARY_SPEC), Some(21_000));
        // A creation costs more than a call.
        let create = with_chain(TxEip1559 { to: TxKind::Create, ..base_tx() }, 0);
        assert!(intrinsic_gas_shortfall(&create, SUMMARY_SPEC).is_some_and(|needed| needed > 21_000));
        // Calldata is charged.
        let data = with_chain(TxEip1559 { input: vec![1u8; 100].into(), ..base_tx() }, 0);
        assert!(intrinsic_gas_shortfall(&data, SUMMARY_SPEC).is_some_and(|needed| needed > 21_000));
    }

    #[test]
    fn a_transactions_cost_is_value_plus_gas_at_the_cap_saturating() {
        let tx = with_chain(TxEip1559 { value: U256::from(5), gas_limit: 30_000, max_fee_per_gas: 7, ..base_tx() }, 0);
        assert_eq!(tx_cost(&tx), U256::from(5 + 30_000 * 7));
        let huge = with_chain(TxEip1559 { value: U256::MAX, ..base_tx() }, 0);
        assert_eq!(tx_cost(&huge), U256::MAX);
        // A value near 2^256 plus gas at a high fee cap overflows: refused
        // against any balance, U256::MAX included.
        let near = with_chain(
            TxEip1559 { value: U256::MAX - U256::from(10), gas_limit: 30_000, max_fee_per_gas: u128::MAX, ..base_tx() },
            0,
        );
        assert_eq!(tx_cost(&near), COST_OVERFLOW);
        assert!(cost_over(tx_cost(&near), U256::MAX));
        assert!(!cost_over(U256::from(5), U256::from(5)));
        assert_eq!(cost_add(COST_OVERFLOW, U256::ZERO), COST_OVERFLOW);
    }

    #[test]
    fn summaries_are_filed_by_id_replaced_in_place_and_the_oldest_leave_first() {
        let scan = |len: usize| FrameScan { len, chain_id: None, min_fee_cap: 1, gas_total: 0, runs: Vec::new() };
        // Ids built from a tag no other test uses.
        let id = |n: u32| {
            let mut bytes = [0xC7u8; 32];
            bytes[..4].copy_from_slice(&n.to_be_bytes());
            B256::from(bytes)
        };
        remember(id(0), scan(1));
        remember(id(0), scan(2));
        assert_eq!(lookup([id(0)])[0].as_ref().map(|s| s.len), Some(2), "replaced");
        assert!(lookup([id(u32::MAX)])[0].is_none());
        let found = lookup([id(0), id(u32::MAX), id(0)]);
        assert_eq!(found.iter().map(Option::is_some).collect::<Vec<_>>(), [true, false, true]);
        // Fill the store past its bound: id(0) was the oldest of ours.
        for n in 1..=(MAX_SUMMARIES as u32 + 1) {
            remember(id(n), scan(3));
        }
        assert!(lookup([id(0)])[0].is_none(), "the oldest left");
        assert!(lookup([id(MAX_SUMMARIES as u32 + 1)])[0].is_some());
        assert!(store().lock().unwrap_or_else(|p| p.into_inner()).by_id.len() <= MAX_SUMMARIES);
    }

    #[test]
    fn with_the_flag_off_nothing_is_filed_and_no_layout_is_kept() {
        // The flag is read from the environment once; these tests never set it.
        assert!(!enabled());
        let block = B256::repeat_byte(0xD1);
        remember_layout(block, vec![(B256::repeat_byte(1), 2, true)]);
        assert!(layout_of(&block).is_none());
        let id = B256::repeat_byte(0xD2);
        note_admitted_any(id, &[], &Vec::<N42PooledTransaction>::new());
        note_admitted_any(id, &[], &5u8);
        assert!(lookup([id])[0].is_none());
    }
}
