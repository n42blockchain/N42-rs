// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Profile 1's includability check (`docs/P1_INCLUDABILITY_DRAFT.md` 3.2),
//! stages 0-5: the transactions of a block against its parent's post-state.
//!
//! It gates the Round-1 vote, the leader's proposal and the builder; it is
//! not an import rule (coordinator ruling 1: import is decided by stage H,
//! decode, type, the body rules, the deferred fields and execution). Stage
//! H runs where the block's bytes are (the validator's intake, the engine's
//! payload conversion and `validate_header_against_parent`); this module
//! takes a block that decoded and recovered.
//!
//! A transcription of the vectors' reference check
//! (`examples/p1_includability_vectors.rs`, `reference_check`), in the
//! draft's order (3.3): the id reported is the first in that order, which
//! is conforming whatever else the block violates.

use alloy_eips::eip7702::SignedAuthorization;
use alloy_primitives::{map::AddressHashMap, Address, U256};
#[cfg(test)]
use n42_tx_types::N42TxEnvelope;

/// The Ed25519 transaction type (`docs/spec/N42_TX_0x50.md`), not on profile 1.
const ALT_SIG_TX_TYPE: u8 = 0x50;

/// EIP-8037's regular-gas cap, which binds the intrinsic and floor gas on
/// Profile 1 from Amsterdam on (`execution_gas_cap`); before it the same
/// number is EIP-7825's cap on the declared gas limit.
pub const EXECUTION_GAS_CAP: u64 = 1 << 24;

/// What the check reads of a sender in the parent's post-state. An absent
/// account is the default: nonce 0, balance 0, no code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParentAccount {
    /// The account's nonce.
    pub nonce: u64,
    /// The account's balance.
    pub balance: U256,
    /// Whether the account has code, an EIP-7702 delegation designator
    /// included (`sender_code`).
    pub has_code: bool,
}

/// A refusal: the draft's check id, the transaction it was found at (`None`
/// for a block-level id) and what was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The check id of `docs/P1_INCLUDABILITY_DRAFT.md` 3.2.
    pub check: &'static str,
    /// The transaction's position in the block, for a per-transaction id.
    pub index: Option<usize>,
    /// What was seen.
    pub detail: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.index {
            Some(index) => write!(f, "{}: transaction {index}: {}", self.check, self.detail),
            None => write!(f, "{}: {}", self.check, self.detail),
        }
    }
}

fn refuse(check: &'static str, index: Option<usize>, detail: impl Into<String>) -> Result<(), Refusal> {
    Err(Refusal { check, index, detail: detail.into() })
}

/// The block's fields the check reads.
#[derive(Debug, Clone, Copy)]
pub struct BlockContext {
    /// The chain's id.
    pub chain_id: u64,
    /// Whether the block executes under Amsterdam, else under Osaka.
    pub amsterdam: bool,
    /// The header's base fee.
    pub base_fee: u64,
    /// The header's gas limit.
    pub gas_limit: u64,
}

impl BlockContext {
    /// The context of the block with `header` on `chain_spec`'s chain.
    pub fn of(
        chain_spec: &impl reth_chainspec::EthChainSpec,
        header: &impl reth_primitives_traits::AlloyBlockHeader,
    ) -> Self {
        Self {
            chain_id: chain_spec.chain().id(),
            amsterdam: reth_chainspec::qmdb::glamsterdam_execution_active_at(chain_spec.genesis(), header.timestamp()),
            base_fee: header.base_fee_per_gas().unwrap_or_default(),
            gas_limit: header.gas_limit(),
        }
    }
}

/// The EVM version whose transaction rules a block is checked by.
fn version_of(amsterdam: bool) -> evm2::Version {
    evm2::Version::new(if amsterdam { evm2::SpecId::AMSTERDAM } else { evm2::SpecId::OSAKA })
}

/// The gas of a transaction [`EXECUTION_GAS_CAP`] binds: what it needs at the
/// least from Amsterdam on, what it declares before.
fn capped_gas(amsterdam: bool, declared: u64, intrinsic: u64, floor: u64) -> u64 {
    if amsterdam { intrinsic.max(floor) } else { declared }
}

/// `(intrinsic incl. EIP-7702 authorizations, floor)` of `tx` from `caller`,
/// as evm2 computes them for `version` (the vectors' generator does the
/// same).
pub fn intrinsic_and_floor<T: alloy_consensus::Transaction>(version: &evm2::Version, tx: &T, caller: Address) -> (u64, u64) {
    let (accounts, keys) = tx
        .access_list()
        .map(|list| (list.len() as u64, list.iter().map(|item| item.storage_keys.len() as u64).sum::<u64>()))
        .unwrap_or((0, 0));
    let (mut intrinsic, floor) =
        evm2::ethereum::intrinsic_and_floor_gas(version, caller, tx.kind(), tx.input(), accounts, keys, tx.value());
    if version.feature(evm2::EvmFeatures::EIP7702) {
        intrinsic = intrinsic.saturating_add(
            (tx.authorization_list().map_or(0, |list| list.len() as u64))
                .saturating_mul(version.gas_params.get(evm2::version::GasId::TxEip7702PerEmptyAccountCost)),
        );
    }
    (intrinsic, floor)
}

/// A transaction's worst-case cost, `gas_limit * max_fee_per_gas + value +
/// blob_gas * max_fee_per_blob_gas`, `None` past 2^256 - 1 (no wrap).
pub fn worst_case<T: alloy_consensus::Transaction>(tx: &T) -> Option<U256> {
    U256::from(tx.gas_limit())
        .checked_mul(U256::from(tx.max_fee_per_gas()))
        .and_then(|gas| gas.checked_add(tx.value()))
        .and_then(|sum| {
            U256::from(tx.blob_gas_used().unwrap_or(0))
                .checked_mul(U256::from(tx.max_fee_per_blob_gas().unwrap_or(0)))
                .and_then(|blob| sum.checked_add(blob))
        })
}

/// F3: the authority an authorization recovers to under EIP-7702's bounds
/// (y-parity 0 or 1, 0 < r < n, 0 < s <= n/2, ecrecover succeeds); `None`
/// for a tuple execution skips. The pool's admission rule reads the same
/// function (`n42_tx_types::p1_admission`).
pub fn recovers(authorization: &SignedAuthorization) -> Option<Address> {
    n42_tx_types::p1_admission::recovers(authorization)
}

/// Stages 0 (type and chain id; decoding and recovery are the caller's) to
/// 5 over a block's transactions and their senders, in the draft's order.
/// `parent` reads a sender in the parent's post-state, once per sender; its
/// error is not a refusal (the state could not be read) and is returned as
/// the outer `Err`.
pub fn check<T: alloy_consensus::Transaction, E>(
    ctx: BlockContext,
    txs: &[T],
    senders: &[Address],
    mut parent: impl FnMut(Address) -> Result<ParentAccount, E>,
) -> Result<Result<(), Refusal>, E> {
    if txs.len() != senders.len() {
        return Ok(refuse("signature", None, format!("{} transactions, {} senders", txs.len(), senders.len())));
    }
    let version = version_of(ctx.amsterdam);

    // Stage 0: the type and the chain id (decode and signature: the caller).
    for (index, tx) in txs.iter().enumerate() {
        // Type 3 (D4) and 0x50 (not on profile 1); any other unknown type
        // does not decode.
        if tx.is_eip4844() || tx.ty() == ALT_SIG_TX_TYPE {
            return Ok(refuse("tx_type", Some(index), format!("type {:#x}", tx.ty())));
        }
        // O1: a legacy transaction without a chain id is refused too.
        match tx.chain_id() {
            Some(id) if id == ctx.chain_id => {}
            Some(id) => return Ok(refuse("chain_id", Some(index), format!("chain id {id}, the chain's is {}", ctx.chain_id))),
            None => return Ok(refuse("chain_id", Some(index), "no chain id (pre-EIP-155)")),
        }
    }

    // Stage 1: each transaction alone.
    let base_fee = u128::from(ctx.base_fee);
    for (index, (tx, sender)) in txs.iter().zip(senders).enumerate() {
        let cap = tx.max_fee_per_gas();
        if tx.max_priority_fee_per_gas().is_some_and(|tip| tip > cap) {
            return Ok(refuse("priority_fee_above_fee_cap", Some(index), "priority fee over the fee cap"));
        }
        if cap < base_fee {
            return Ok(refuse("fee_cap_below_base_fee", Some(index), format!("fee cap {cap} under the base fee {base_fee}")));
        }
        if tx.authorization_list().is_some_and(<[SignedAuthorization]>::is_empty) {
            return Ok(refuse("empty_authorization_list", Some(index), "empty authorization list"));
        }
        if tx.kind().is_create() && tx.input().len() > version.max_initcode_size {
            return Ok(refuse(
                "initcode_size",
                Some(index),
                format!("initcode of {} bytes, over {}", tx.input().len(), version.max_initcode_size),
            ));
        }
        if tx.nonce() == u64::MAX {
            return Ok(refuse("nonce_max", Some(index), "nonce 2^64 - 1"));
        }
        let (intrinsic, floor) = intrinsic_and_floor(&version, tx, *sender);
        let gas = tx.gas_limit();
        if gas < intrinsic {
            return Ok(refuse("intrinsic_gas", Some(index), format!("gas limit {gas} under the intrinsic {intrinsic}")));
        }
        if gas < floor {
            return Ok(refuse("floor_gas", Some(index), format!("gas limit {gas} under the calldata floor {floor}")));
        }
        let capped = capped_gas(ctx.amsterdam, gas, intrinsic, floor);
        if capped > EXECUTION_GAS_CAP {
            return Ok(refuse(
                "execution_gas_cap",
                Some(index),
                format!("gas {capped} over {EXECUTION_GAS_CAP}"),
            ));
        }
    }

    // Stage 2: the declared gas.
    let declared: u128 = txs.iter().map(|tx| u128::from(tx.gas_limit())).sum();
    if declared > u128::from(ctx.gas_limit) {
        return Ok(refuse("block_gas", None, format!("gas limits sum to {declared}, over the block's {}", ctx.gas_limit)));
    }

    // Stage 3: no recovered authority is a sender, in either order, the
    // transaction's own sender included.
    if txs.iter().any(|tx| tx.authorization_list().is_some_and(|list| !list.is_empty())) {
        let sender_set: alloy_primitives::map::AddressHashSet = senders.iter().copied().collect();
        for (index, tx) in txs.iter().enumerate() {
            for authorization in tx.authorization_list().unwrap_or_default() {
                if let Some(authority) = recovers(authorization)
                    && sender_set.contains(&authority)
                {
                    return Ok(refuse("authority_is_sender", Some(index), format!("authority {authority} is a sender")));
                }
            }
        }
    }

    // Stage 4: code and nonces against the parent state, in block order;
    // stage 5's totals on the way.
    let mut seen: AddressHashMap<(ParentAccount, u64, usize, Option<U256>)> = AddressHashMap::default();
    let mut order: Vec<Address> = Vec::new();
    for (index, (tx, sender)) in txs.iter().zip(senders).enumerate() {
        let worst = worst_case(tx);
        let expected = match seen.get_mut(sender) {
            Some((_, next, _, total)) => {
                *total = total.and_then(|total| worst.and_then(|worst| total.checked_add(worst)));
                let expected = *next;
                *next = expected.wrapping_add(1);
                expected
            }
            None => {
                let account = parent(*sender)?;
                if account.has_code {
                    return Ok(refuse("sender_code", Some(index), format!("sender {sender} has code")));
                }
                seen.insert(*sender, (account, account.nonce.wrapping_add(1), index, worst));
                order.push(*sender);
                account.nonce
            }
        };
        if tx.nonce() != expected {
            return Ok(refuse("nonce", Some(index), format!("sender {sender}: nonce {}, expected {expected}", tx.nonce())));
        }
    }

    // Stage 5: each sender's worst case against its parent balance, no
    // credit from the block; the sender with the lowest first index first.
    for sender in order {
        let (account, _, first, total) = seen[&sender];
        match total {
            Some(total) if total <= account.balance => {}
            Some(total) => {
                return Ok(refuse(
                    "balance",
                    Some(first),
                    format!("sender {sender}: worst case {total} of a balance of {}", account.balance),
                ))
            }
            None => return Ok(refuse("balance", Some(first), format!("sender {sender}: worst case past 2^256 - 1"))),
        }
    }
    Ok(Ok(()))
}

/// The builder's side of the rule (section 14.1 item 4): a transaction is
/// admitted only where the block stays includable. What execution does not
/// enforce is screened here -- the chain id (a legacy transaction without
/// one), the calldata floor and the 2^24 cap, the nonce and initcode
/// bounds, a sender with code, and an authority that is a sender in either
/// order; the declared gas and the balance are the builder's `GasBudget`
/// and `SenderLedger`.
#[derive(Debug, Default)]
pub struct BuilderRules {
    senders: alloy_primitives::map::AddressHashSet,
    authorities: alloy_primitives::map::AddressHashSet,
    code: AddressHashMap<bool>,
}

impl BuilderRules {
    /// Notes a transaction already in the block (the parallel step's).
    pub fn note<T: alloy_consensus::Transaction>(&mut self, tx: &T, sender: Address) {
        self.senders.insert(sender);
        for authorization in tx.authorization_list().unwrap_or_default() {
            if let Some(authority) = recovers(authorization) {
                self.authorities.insert(authority);
            }
        }
    }

    /// The id a transaction would violate in this block, or `None`; on
    /// `None` it is noted as in the block. `has_code` reads the sender in
    /// the parent's state (once per sender).
    pub fn screen<T: alloy_consensus::Transaction, E>(
        &mut self,
        tx: &T,
        sender: Address,
        chain_id: u64,
        amsterdam: bool,
        has_code: impl FnOnce() -> Result<bool, E>,
    ) -> Result<Option<&'static str>, E> {
        if tx.chain_id() != Some(chain_id) {
            return Ok(Some("chain_id"));
        }
        if tx.is_eip4844() || tx.ty() == ALT_SIG_TX_TYPE {
            return Ok(Some("tx_type"));
        }
        let version = version_of(amsterdam);
        if tx.kind().is_create() && tx.input().len() > version.max_initcode_size {
            return Ok(Some("initcode_size"));
        }
        if tx.nonce() == u64::MAX {
            return Ok(Some("nonce_max"));
        }
        if tx.authorization_list().is_some_and(<[SignedAuthorization]>::is_empty) {
            return Ok(Some("empty_authorization_list"));
        }
        let (intrinsic, floor) = intrinsic_and_floor(&version, tx, sender);
        if tx.gas_limit() < intrinsic {
            return Ok(Some("intrinsic_gas"));
        }
        if tx.gas_limit() < floor {
            return Ok(Some("floor_gas"));
        }
        if capped_gas(amsterdam, tx.gas_limit(), intrinsic, floor) > EXECUTION_GAS_CAP {
            return Ok(Some("execution_gas_cap"));
        }
        if self.authorities.contains(&sender) {
            return Ok(Some("authority_is_sender"));
        }
        let authorities: Vec<Address> =
            tx.authorization_list().unwrap_or_default().iter().filter_map(recovers).collect();
        if authorities.iter().any(|authority| *authority == sender || self.senders.contains(authority)) {
            return Ok(Some("authority_is_sender"));
        }
        let coded = match self.code.get(&sender) {
            Some(coded) => *coded,
            None => {
                let coded = has_code()?;
                self.code.insert(sender, coded);
                coded
            }
        };
        if coded {
            return Ok(Some("sender_code"));
        }
        self.senders.insert(sender);
        self.authorities.extend(authorities);
        Ok(None)
    }
}

/// Transactions this node's builder found to make its own block fail the
/// check (a refusal the screen did not foresee), or whose deposit log would
/// make a block invalid: excluded from every later
/// build, so one unincludable transaction cannot fail the leader's builds
/// for good. Bounded; the oldest goes first.
pub mod excluded {
    use alloy_primitives::B256;
    use std::{
        collections::{HashSet, VecDeque},
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
    };

    /// How many exclusions are kept.
    pub const KEPT: usize = 1 << 14;

    static SET: Mutex<Option<(HashSet<B256>, VecDeque<B256>)>> = Mutex::new(None);

    /// Whether anything was ever excluded: the builder asks for every
    /// transaction, and takes no lock while nothing was.
    static ANY: AtomicBool = AtomicBool::new(false);

    /// Excludes `tx` from later builds.
    pub fn record(tx: B256) {
        let mut guard = SET.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (set, order) = guard.get_or_insert_with(Default::default);
        if set.insert(tx) {
            order.push_back(tx);
            ANY.store(true, Ordering::Release);
            while order.len() > KEPT {
                if let Some(old) = order.pop_front() {
                    set.remove(&old);
                }
            }
        }
    }

    /// Whether `tx` is excluded.
    pub fn contains(tx: &B256) -> bool {
        if !ANY.load(Ordering::Acquire) {
            return false;
        }
        let guard = SET.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().is_some_and(|(set, _)| set.contains(tx))
    }
}

/// The transaction a refusal of a built block names, among the block's
/// transaction hashes: the one to exclude from the next build. `None` for a
/// block-level id (`block_gas`, which the builder's gas budget prevents).
pub fn offender(refusal: &Refusal, tx_hashes: &[alloy_primitives::B256]) -> Option<alloy_primitives::B256> {
    refusal.index.and_then(|index| tx_hashes.get(index).copied())
}

/// The check over a block this node executed, reading each sender's
/// parent-state account from the execution's bundle: every sender is
/// touched (its nonce moves), so its `original_info` is its account in the
/// parent's post-state (`None`: absent).
pub fn check_executed<T: alloy_consensus::Transaction>(
    ctx: BlockContext,
    txs: &[T],
    senders: &[Address],
    bundle: &reth_trie::bundle_state::BundleState,
) -> Result<(), Refusal> {
    let parent = |sender: Address| -> Result<ParentAccount, Refusal> {
        let Some(account) = bundle.state.get(&sender) else {
            return Err(Refusal { check: "balance", index: None, detail: format!("sender {sender} not in the execution's state") });
        };
        Ok(account.original_info.as_ref().map_or_else(ParentAccount::default, |info| ParentAccount {
            nonce: info.nonce,
            balance: info.balance,
            has_code: info.code_hash != alloy_primitives::KECCAK256_EMPTY && !info.code_hash.is_zero(),
        }))
    };
    match check(ctx, txs, senders, parent) {
        Ok(verdict) => verdict,
        Err(refusal) => Err(refusal),
    }
}

/// Installs the engine observer that checks every block the engine
/// executes and records the verdict (`n42Engine_includability`) and the
/// execution itself ([`crate::executed_here`]). Profile 1
/// only; called once at launch.
pub fn install_observer(chain_spec: impl reth_chainspec::EthChainSpec + 'static) -> bool {
    reth_node_builder::invalid_latch::set_executed_observer(Box::new(move |executed, by_engine| {
        let Some(executed) = executed.downcast_ref::<reth_chain_state::ExecutedBlock<n42_tx_types::N42Primitives>>() else {
            tracing::error!(target: "n42::p1", "the includability observer saw an executed block of another type");
            return;
        };
        let block = executed.recovered_block();
        if by_engine {
            crate::executed_here::record(block.hash());
        }
        let header = block.header();
        let ctx = BlockContext::of(&chain_spec, header);
        let verdict = check_executed(ctx, &block.body().transactions, block.senders(), &executed.execution_outcome().state);
        if let Err(refusal) = &verdict {
            tracing::warn!(target: "n42::p1", number = block.header().number, block = ?block.hash(), %refusal, "profile 1: an executed block fails the includability check");
        }
        verdicts::record(block.hash(), verdict);
    }))
}

/// The stored verdict on `block_hash`, or, when none is stored (the node
/// restarted, the store moved on, or the block reached the engine by a road
/// the observer does not see), the check computed now from the block and
/// its parent's state and stored. `load` gives the block's context,
/// transactions and senders (`None`: this node does not hold the block);
/// `read` a sender's account in the parent's state. `None` when the block
/// is not held or its state cannot be read: no verdict.
pub fn verdict_or_compute<T, E>(
    block_hash: alloy_primitives::B256,
    load: impl FnOnce() -> Result<Option<(BlockContext, Vec<T>, Vec<Address>)>, E>,
    read: impl FnMut(Address) -> Result<ParentAccount, E>,
) -> Option<Result<(), Refusal>>
where
    T: alloy_consensus::Transaction,
    E: std::fmt::Display,
{
    if let Some(verdict) = verdicts::get(&block_hash) {
        return Some(verdict);
    }
    let (ctx, txs, senders) = match load() {
        Ok(Some(block)) => block,
        Ok(None) => return None,
        Err(err) => {
            tracing::warn!(target: "n42::p1", block = ?block_hash, %err, "includability: the block could not be read");
            return None;
        }
    };
    match check(ctx, &txs, &senders, read) {
        Ok(verdict) => {
            verdicts::record(block_hash, verdict.clone());
            Some(verdict)
        }
        Err(err) => {
            tracing::warn!(target: "n42::p1", block = ?block_hash, %err, "includability: the parent's state could not be read");
            None
        }
    }
}

/// Verdicts of this execution layer's check on blocks it executed, by block
/// hash, for the validator's Round-1 gate (`n42Engine_includability`). The
/// last [`VERDICTS_KEPT`] are kept.
pub mod verdicts {
    use super::Refusal;
    use alloy_primitives::B256;
    use std::{
        collections::{HashMap, VecDeque},
        sync::Mutex,
    };

    /// How many verdicts are kept.
    pub const VERDICTS_KEPT: usize = 1 << 16;

    #[derive(Default)]
    struct Store {
        by_hash: HashMap<B256, Result<(), Refusal>>,
        order: VecDeque<B256>,
    }

    static STORE: Mutex<Option<Store>> = Mutex::new(None);

    /// Records the verdict on `block`.
    pub fn record(block: B256, verdict: Result<(), Refusal>) {
        let mut guard = STORE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = guard.get_or_insert_with(Store::default);
        if store.by_hash.insert(block, verdict).is_none() {
            store.order.push_back(block);
            while store.order.len() > VERDICTS_KEPT {
                if let Some(old) = store.order.pop_front() {
                    store.by_hash.remove(&old);
                }
            }
        }
    }

    /// The verdict on `block`, when this node executed it and checked it.
    pub fn get(block: &B256) -> Option<Result<(), Refusal>> {
        let guard = STORE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().and_then(|store| store.by_hash.get(block).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction as _, TxEip1559, TxEip7702, TxLegacy};
    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{Bytes, Signature, TxKind, B256};
    use alloy_signer::SignerSync as _;
    use alloy_signer_local::PrivateKeySigner;

    const CHAIN: u64 = 1144;
    const GWEI: u128 = 1_000_000_000;
    const CTX: BlockContext = BlockContext { chain_id: CHAIN, amsterdam: true, base_fee: 1_000_000_000, gas_limit: 480_000_000 };

    fn key(n: u8) -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::repeat_byte(n)).expect("key")
    }

    fn sign<T: alloy_consensus::SignableTransaction<Signature>>(signer: &PrivateKeySigner, tx: T) -> alloy_consensus::Signed<T> {
        let signature = signer.sign_hash_sync(&tx.signature_hash()).expect("signs");
        tx.into_signed(signature)
    }

    fn transfer(from: u8, nonce: u64, gas: u64, value: u128) -> (N42TxEnvelope, Address) {
        let signer = key(from);
        let tx = TxEip1559 {
            chain_id: CHAIN,
            nonce,
            gas_limit: gas,
            max_fee_per_gas: 2 * GWEI,
            max_priority_fee_per_gas: GWEI,
            to: TxKind::Call(Address::repeat_byte(0x77)),
            value: U256::from(value),
            ..Default::default()
        };
        let envelope = alloy_consensus::TxEnvelope::from(sign(&signer, tx));
        (N42TxEnvelope::Eth(envelope.into()), signer.address())
    }

    fn legacy(from: u8, chain_id: Option<u64>) -> (N42TxEnvelope, Address) {
        let signer = key(from);
        let tx = TxLegacy {
            chain_id,
            nonce: 0,
            gas_price: 2 * GWEI,
            gas_limit: 21_000,
            to: TxKind::Call(Address::repeat_byte(0x77)),
            value: U256::from(1u64),
            input: Bytes::new(),
        };
        let envelope = alloy_consensus::TxEnvelope::from(sign(&signer, tx));
        (N42TxEnvelope::Eth(envelope.into()), signer.address())
    }

    fn delegation(from: u8, authority: u8) -> (N42TxEnvelope, Address) {
        let signer = key(from);
        let auth = Authorization { chain_id: U256::from(CHAIN), address: Address::repeat_byte(0x55), nonce: 0 };
        let signature = key(authority).sign_hash_sync(&auth.signature_hash()).expect("signs");
        let tx = TxEip7702 {
            chain_id: CHAIN,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 2 * GWEI,
            max_priority_fee_per_gas: GWEI,
            to: Address::repeat_byte(0x77),
            authorization_list: vec![auth.into_signed(signature)],
            ..Default::default()
        };
        let envelope = alloy_consensus::TxEnvelope::from(sign(&signer, tx));
        (N42TxEnvelope::Eth(envelope.into()), signer.address())
    }

    fn rich(_: Address) -> Result<ParentAccount, ()> {
        Ok(ParentAccount { nonce: 0, balance: U256::from(10u128.pow(24)), has_code: false })
    }

    fn run(txs: &[(N42TxEnvelope, Address)], parent: impl FnMut(Address) -> Result<ParentAccount, ()>) -> Result<(), &'static str> {
        let (t, s): (Vec<_>, Vec<_>) = txs.iter().cloned().unzip();
        check(CTX, &t, &s, parent).expect("state reads").map_err(|refusal| refusal.check)
    }

    #[test]
    fn a_funded_transfer_passes() {
        assert_eq!(run(&[transfer(1, 0, 21_000, 1)], rich), Ok(()));
    }

    #[test]
    fn a_legacy_transaction_without_a_chain_id_is_refused() {
        assert_eq!(run(&[legacy(1, None)], rich), Err("chain_id"));
        assert_eq!(run(&[legacy(1, Some(CHAIN))], rich), Ok(()));
    }

    #[test]
    fn declared_gas_over_the_block_is_refused() {
        let txs: Vec<_> = (0..3).map(|n| transfer(1, n, 170_000_000, 0)).collect();
        assert_eq!(run(&txs, rich), Err("block_gas"));
        assert_eq!(run(&txs[..2], rich), Ok(()));
    }

    #[test]
    fn an_authority_that_is_a_sender_is_refused_in_either_order_and_self_sponsored() {
        let auth = delegation(1, 2);
        let other = transfer(2, 0, 21_000, 0);
        assert_eq!(run(&[auth.clone(), other.clone()], rich), Err("authority_is_sender"));
        assert_eq!(run(&[other, auth], rich), Err("authority_is_sender"));
        assert_eq!(run(&[delegation(3, 3)], rich), Err("authority_is_sender"));
        assert_eq!(run(&[delegation(3, 4)], rich), Ok(()));
    }

    #[test]
    fn a_sender_with_code_is_refused() {
        let coded = |_: Address| Ok(ParentAccount { nonce: 0, balance: U256::from(10u128.pow(24)), has_code: true });
        assert_eq!(run(&[transfer(1, 0, 21_000, 0)], coded), Err("sender_code"));
    }

    #[test]
    fn the_balance_counts_the_worst_case_without_wrap_and_no_credit() {
        let (tx, _) = transfer(1, 0, 21_000, 5);
        let need = worst_case(&tx).expect("fits");
        let exact = move |_: Address| Ok(ParentAccount { nonce: 0, balance: need, has_code: false });
        assert_eq!(run(&[transfer(1, 0, 21_000, 5)], exact), Ok(()));
        let short = move |_: Address| Ok(ParentAccount { nonce: 0, balance: need - U256::from(1u64), has_code: false });
        assert_eq!(run(&[transfer(1, 0, 21_000, 5)], short), Err("balance"));
        // A value near 2^256: the sum overflows, no balance covers it.
        let signer = key(1);
        let tx = TxEip1559 {
            chain_id: CHAIN,
            gas_limit: 21_000,
            max_fee_per_gas: 2 * GWEI,
            to: TxKind::Call(Address::repeat_byte(0x77)),
            value: U256::MAX,
            ..Default::default()
        };
        let envelope = alloy_consensus::TxEnvelope::from(sign(&signer, tx));
        let max = |_: Address| Ok(ParentAccount { nonce: 0, balance: U256::MAX, has_code: false });
        assert_eq!(run(&[(N42TxEnvelope::Eth(envelope.into()), signer.address())], max), Err("balance"));
    }

    #[test]
    fn the_calldata_floor_and_the_cap_are_refused() {
        let signer = key(1);
        let with_data = |gas: u64, len: usize| {
            let tx = TxEip1559 {
                chain_id: CHAIN,
                gas_limit: gas,
                max_fee_per_gas: 2 * GWEI,
                to: TxKind::Call(Address::repeat_byte(0x77)),
                input: Bytes::from(vec![0x01; len]),
                ..Default::default()
            };
            (N42TxEnvelope::Eth(alloy_consensus::TxEnvelope::from(sign(&signer, tx)).into()), signer.address())
        };
        let version = evm2::Version::new(evm2::SpecId::AMSTERDAM);
        let (probe, _) = with_data(0, 1_000);
        let (intrinsic, floor) = intrinsic_and_floor(&version, &probe, signer.address());
        assert!(floor > intrinsic, "a data-heavy transaction is floor-bound");
        assert_eq!(run(&[with_data(floor, 1_000)], rich), Ok(()));
        assert_eq!(run(&[with_data(floor - 1, 1_000)], rich), Err("floor_gas"));
        // Enough calldata that the floor is over 2^24.
        let len = (EXECUTION_GAS_CAP / 64) as usize + 1_000;
        assert_eq!(run(&[with_data(30_000_000, len)], rich), Err("execution_gas_cap"));
    }

    /// A block before Amsterdam is held to Osaka's rules.
    #[test]
    fn a_block_before_amsterdam_is_checked_by_osakas_rules() {
        let signer = key(1);
        let data = |to: TxKind, gas_limit: u64, len: usize| {
            let input = Bytes::from(vec![0x01; len]);
            let tx = TxEip1559 { chain_id: CHAIN, gas_limit, max_fee_per_gas: 2 * GWEI, to, input, ..Default::default() };
            let envelope = alloy_consensus::TxEnvelope::from(sign(&signer, tx));
            (N42TxEnvelope::Eth(envelope.into()), signer.address())
        };
        let call = TxKind::Call(Address::repeat_byte(0x77));
        let at = |amsterdam: bool, (tx, sender): (N42TxEnvelope, Address)| {
            let ctx = BlockContext { amsterdam, ..CTX };
            let screened = BuilderRules::default().screen(&tx, sender, CHAIN, amsterdam, || Ok::<_, ()>(false)).expect("reads");
            let checked = check(ctx, &[tx], &[sender], rich).expect("state reads").map_err(|refusal| refusal.check);
            assert_eq!(checked.err(), screened, "the builder's screen agrees");
            screened
        };
        // 16 gas a non-zero byte, EIP-7623's floor of 40, EIP-7976's of 64.
        assert_eq!(at(false, data(call, 36_999, 1_000)), Some("intrinsic_gas"));
        assert_eq!(at(false, data(call, 60_999, 1_000)), Some("floor_gas"));
        assert_eq!(at(false, data(call, 61_000, 1_000)), None);
        assert_eq!(at(true, data(call, 61_000, 1_000)), Some("floor_gas"));
        // 2^24 bounds the declared gas before, the required gas from it.
        assert_eq!(at(false, data(call, EXECUTION_GAS_CAP, 0)), None);
        assert_eq!(at(false, data(call, EXECUTION_GAS_CAP + 1, 0)), Some("execution_gas_cap"));
        assert_eq!(at(true, data(call, 29_000_000, 0)), None);
        let len = (EXECUTION_GAS_CAP / 16) as usize + 1_000;
        assert_eq!(at(true, data(call, 100_000_000, len)), Some("execution_gas_cap"));
        // EIP-3860's initcode size before, EIP-7954's from it.
        assert_eq!(at(false, data(TxKind::Create, 10_000_000, 49_152)), None);
        assert_eq!(at(false, data(TxKind::Create, 10_000_000, 49_153)), Some("initcode_size"));
        assert_eq!(at(true, data(TxKind::Create, 10_000_000, 49_153)), None);
    }

    #[test]
    fn nonces_run_on_from_the_parent() {
        assert_eq!(run(&[transfer(1, 0, 21_000, 0), transfer(1, 1, 21_000, 0)], rich), Ok(()));
        assert_eq!(run(&[transfer(1, 0, 21_000, 0), transfer(1, 2, 21_000, 0)], rich), Err("nonce"));
    }

    #[test]
    fn the_builder_screens_what_execution_does_not() {
        let mut rules = BuilderRules::default();
        let screen = |rules: &mut BuilderRules, (tx, sender): &(N42TxEnvelope, Address), coded: bool| {
            rules.screen(tx, *sender, CHAIN, true, || Ok::<_, ()>(coded)).expect("reads")
        };
        assert_eq!(screen(&mut rules, &legacy(1, None), false), Some("chain_id"));
        assert_eq!(screen(&mut rules, &transfer(5, 0, 21_000, 0), true), Some("sender_code"));
        assert_eq!(screen(&mut rules, &transfer(2, 0, 21_000, 0), false), None);
        // 2 is a sender now: a tuple of 2 is refused, of 4 taken; then 4
        // cannot send, and a self-sponsored tuple is refused.
        assert_eq!(screen(&mut rules, &delegation(1, 2), false), Some("authority_is_sender"));
        assert_eq!(screen(&mut rules, &delegation(1, 4), false), None);
        assert_eq!(screen(&mut rules, &transfer(4, 0, 21_000, 0), false), Some("authority_is_sender"));
        assert_eq!(screen(&mut rules, &delegation(3, 3), false), Some("authority_is_sender"));
    }

    /// Finding (2): a built block the check refuses names its offender;
    /// excluded, the next build's screen skips it and the rest of the pool
    /// makes an includable block.
    #[test]
    fn a_refused_build_excludes_its_offender_from_the_next() {
        let bad = transfer(11, 0, 21_000, 0);
        let good = transfer(12, 0, 21_000, 0);
        let hashes = [B256::repeat_byte(0xB1), B256::repeat_byte(0xB2)];
        let bad_sender = bad.1;
        let coded = move |sender: Address| {
            Ok::<_, ()>(ParentAccount { nonce: 0, balance: U256::MAX, has_code: sender == bad_sender })
        };
        // The first build took both (say the screen could not see the code).
        let (txs, senders): (Vec<_>, Vec<_>) = [bad.clone(), good.clone()].into_iter().unzip();
        let refusal = check(CTX, &txs, &senders, coded).expect("reads").expect_err("sender_code");
        let offender = offender(&refusal, &hashes).expect("a transaction");
        assert_eq!(offender, hashes[0]);
        excluded::record(offender);
        // The next build: the excluded transaction is skipped, the block passes.
        let next: Vec<_> = [(bad, hashes[0]), (good, hashes[1])]
            .into_iter()
            .filter(|(_, hash)| !excluded::contains(hash))
            .map(|(pair, _)| pair)
            .collect();
        let (txs, senders): (Vec<_>, Vec<_>) = next.into_iter().unzip();
        assert_eq!(txs.len(), 1);
        assert_eq!(check(CTX, &txs, &senders, coded).expect("reads"), Ok(()));
    }

    /// Finding (3): a block the store has no verdict for gets one computed
    /// on request from the block and its parent's state, and stored; a
    /// block not held gets none.
    #[test]
    fn a_missing_verdict_is_computed_on_request() {
        let (tx, sender) = transfer(9, 0, 21_000, 1);
        let hash = B256::repeat_byte(0xC3);
        let coded = |_: Address| Ok::<_, String>(ParentAccount { nonce: 0, balance: U256::MAX, has_code: true });
        let load = || Ok::<_, String>(Some((CTX, vec![tx.clone()], vec![sender])));
        let verdict = verdict_or_compute(hash, load, coded).expect("computed");
        assert_eq!(verdict.map_err(|r| r.check), Err("sender_code"));
        assert_eq!(verdicts::get(&hash).map(|v| v.map_err(|r| r.check)), Some(Err("sender_code")), "stored");
        let none = || Ok::<Option<(BlockContext, Vec<N42TxEnvelope>, Vec<Address>)>, String>(None);
        assert_eq!(verdict_or_compute(B256::repeat_byte(0xC4), none, coded), None, "not held: no verdict");
    }

    #[test]
    fn the_verdict_store_keeps_the_last_ones() {
        let first = B256::repeat_byte(0xE1);
        verdicts::record(first, Ok(()));
        assert_eq!(verdicts::get(&first), Some(Ok(())));
        for n in 0..verdicts::VERDICTS_KEPT as u64 + 1 {
            verdicts::record(B256::from(U256::from(n + 1_000_000)), Ok(()));
        }
        assert_eq!(verdicts::get(&first), None);
    }

}
