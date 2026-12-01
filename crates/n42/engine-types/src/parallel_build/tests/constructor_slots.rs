// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Slots a constructor stores reach the block's QMDB write set.
//!
//! gov5's replay tool once dropped them: it wrote plain state transaction by
//! transaction, then read the "pre-block" value back, saw its own write, and
//! took the constructor's `SSTORE`s for no-ops. These tests run real
//! bytecode through every execution path this node uses to produce a
//! block's bundle -- the stock import (reth's engine tree, `strategy.rs`),
//! the executor driven transaction by transaction (the leader's
//! `BasicBlockBuilder` drives this same executor), the leader's batches with
//! a serial tail (`execute_batches_into` + `commit_run`), and the follower's
//! `import_block` with its plan made inside and ahead -- and check, for each:
//!
//! - (a) the operations `sorted_operations_from_execution` makes of the
//!   bundle (what the leader's root job and the follower's import apply;
//!   `changes_from_execution`'s are checked equal to them)
//!   hold the created contract's account leaf and every live slot at its
//!   final value, and a slot the block set back to zero as a deletion;
//! - (b) the tree those operations leave holds exactly the plain state's
//!   leaves (`BundleState::to_plain_state`, the change set reth writes to its
//!   plain tables) and nothing else -- no zero-valued slot leaf -- and each
//!   contract slot proves against the root;
//! - (c) that root equals the root of a tree given, at the same history, the
//!   plain state's diff in gov5's terms only (`twig_core::qmdb_compat`'s key
//!   derivation, leaf encoding and sorted apply), with no
//!   `n42_qmdb_reth::changes` code involved.
//!
//! A QMDB root is a function of the write history, not only of the final
//! state, so "a tree built fresh from the plain state" is built here on the
//! same genesis as the node's tree and given the plain diff as one block:
//! the only history under which the two roots can be compared.

use super::*;
use alloy_primitives::keccak256;
use n42_twig_core::{
    qmdb_compat::{encode_gov5_account_value, gov5_account_key, gov5_storage_key, QmdbCompatTree, QmdbOperation},
    Hash,
};
use reth_trie::bundle_state::OriginalValuesKnown;
use std::collections::BTreeMap;

/// The deployed code: `SSTORE(calldata[32..64], calldata[0..32])`.
const RUNTIME: [u8; 8] = [
    0x60, 0x00, 0x35, // PUSH1 0 CALLDATALOAD   (value)
    0x60, 0x20, 0x35, // PUSH1 32 CALLDATALOAD  (slot)
    0x55, // SSTORE
    0x00, // STOP
];

/// The constructor's stores: slot 0, 1 and 3.
const CTOR_SLOTS: [(u64, u64); 3] = [(0, 0x11), (1, 0x22), (3, 0x33)];

/// The creating sender (funded in [`parent`]).
const CREATOR: u64 = 20;

/// The init code: the constructor's three `SSTORE`s, then the runtime
/// copied to memory and returned.
fn initcode() -> Bytes {
    let mut code = Vec::new();
    for (slot, value) in CTOR_SLOTS {
        code.extend_from_slice(&[0x60, value as u8, 0x60, slot as u8, 0x55]);
    }
    let runtime_at = code.len() as u8 + 12;
    // PUSH1 len PUSH1 offset PUSH1 0 CODECOPY; PUSH1 len PUSH1 0 RETURN
    code.extend_from_slice(&[0x60, RUNTIME.len() as u8, 0x60, runtime_at, 0x60, 0x00, 0x39]);
    code.extend_from_slice(&[0x60, RUNTIME.len() as u8, 0x60, 0x00, 0xf3]);
    assert_eq!(code.len(), runtime_at as usize);
    code.extend_from_slice(&RUNTIME);
    Bytes::from(code)
}

/// The contract [`create_tx`] deploys.
fn contract() -> Address {
    addr(CREATOR).create(0)
}

fn create_tx() -> Recovered<N42TxEnvelope> {
    let tx = TxEip1559 {
        chain_id: 1,
        nonce: 0,
        gas_limit: 300_000,
        max_fee_per_gas: 100,
        max_priority_fee_per_gas: 3,
        to: TxKind::Create,
        value: U256::ZERO,
        input: initcode(),
        ..Default::default()
    };
    let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::left_padding_from(&(CREATOR * 1000 + 777).to_be_bytes()));
    Recovered::new_unchecked(N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::from(signed)), addr(CREATOR))
}

/// A call of `from` storing `value` at `slot` of [`contract`].
fn store(from: u64, slot: u64, value: u64) -> Recovered<N42TxEnvelope> {
    let mut input = B256::from(U256::from(value)).to_vec();
    input.extend_from_slice(B256::from(U256::from(slot)).as_slice());
    tx(from, 0, contract(), 0, 100_000, Bytes::from(input))
}

/// One block: leading plain transfers (so the batch paths take part of it),
/// then the contract's transactions, and the contract's expected storage
/// after the block (a slot not named is absent).
struct Case {
    name: &'static str,
    lead: Vec<Recovered<N42TxEnvelope>>,
    tail: Vec<Recovered<N42TxEnvelope>>,
    /// What the leading transfers credit the contract's address before it
    /// is created.
    precredit: u64,
    storage: BTreeMap<u64, u64>,
}

fn cases() -> Vec<Case> {
    let scenarios: [(&str, Vec<Recovered<N42TxEnvelope>>, &[(u64, u64)]); 3] = [
        // The slots exist only because the constructor stored them.
        ("constructor only", vec![create_tx()], &[(0, 0x11), (1, 0x22), (3, 0x33)]),
        // A later transaction rewrites a constructor slot, a third writes a new one.
        (
            "constructor, then slot 0 rewritten and slot 2 written",
            vec![create_tx(), store(21, 0, 0x44), store(22, 2, 0x55)],
            &[(0, 0x44), (1, 0x22), (2, 0x55), (3, 0x33)],
        ),
        // A constructor slot set back to zero: a deletion against a slot
        // that never existed before the block, so it must end absent.
        ("constructor, then slot 3 set back to zero", vec![create_tx(), store(21, 3, 0)], &[(0, 0x11), (1, 0x22)]),
    ];
    let mut cases = Vec::new();
    for (name, tail, storage) in scenarios {
        let storage: BTreeMap<u64, u64> = storage.iter().copied().collect();
        cases.push(Case { name, lead: vec![transfer(1, 0, addr(2), 100)], tail: tail.clone(), precredit: 0, storage: storage.clone() });
        // The contract's address credited by a batch first: the account the
        // batches merge as a plain one is then created by the tail.
        cases.push(Case {
            name,
            lead: vec![transfer(1, 0, addr(2), 100), transfer(3, 0, contract(), 1_000)],
            tail,
            precredit: 1_000,
            storage,
        });
    }
    cases
}

/// The block's bundle from every path that makes one.
fn outputs(c: &Config, case: &Case) -> Vec<(String, Output)> {
    use alloy_consensus::Typed2718 as _;
    use reth_evm::execute::Executor as _;
    let txs: Vec<_> = case.lead.iter().chain(&case.tail).cloned().collect();
    let block = prague_block_of(&txs, 30_000_000);
    let env = prague_env(c);
    let w = withdrawals();
    let mut outputs: Vec<(String, Output)> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();

    outputs.push(("the stock import".to_owned(), c.executor(direct_parent()).execute(&block).expect("the stock import")));

    // The executor driven transaction by transaction, as the leader's
    // serial build drives it.
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(direct_parent(), env.clone()), timing_ctx(&w));
    ex.apply_pre_execution_changes().expect("pre");
    for t in &txs {
        ex.execute_transaction(t.clone()).expect("the transaction executes");
    }
    outputs.push(("the serial build".to_owned(), ex.finish().expect("the finish")));

    // The leader's batches over the leading transfers, on evm2 alone and with
    // the direct path, then the contract's transactions as the serial tail.
    let direct = DirectTransfers::of_env(&env, crate::direct_transfer::shape_of).expect("Prague has the path");
    let convert = |i: usize| txs[i].clone().map(evm2::ethereum::TxEnvelope::from);
    let lead_keys = keys(&case.lead);
    let base_fee = reth_evm::EvmEnv::block_base_fee(&env);
    let tip_of = |i: usize| alloy_consensus::Transaction::effective_tip_per_gas(txs[i].inner(), base_fee).unwrap_or_default();
    for (what, direct) in [("the leader's batches on evm2", None), ("the leader's batches with the direct path", Some(&direct))] {
        let run = execute_batches_into(
            c,
            &env,
            &lead_keys,
            None,
            &convert,
            &|| Some(direct_parent()),
            None,
            addr(BENEFICIARY),
            Dispatch::LargestFirst(4),
            None,
            &[],
            direct,
            Some(&tip_of),
        )
        .expect("the batches run");
        assert!(run.skipped.is_empty(), "{what}: skipped {:?}", run.skipped);
        let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(direct_parent(), env.clone()), timing_ctx(&w));
        ex.apply_pre_execution_changes().expect("pre");
        let results = run.executed.into_iter().map(|e| {
            let tx_type = n42_tx_types::N42TxType::try_from(txs[e.index].ty()).expect("a type");
            (e.result, tx_type)
        });
        commit_run(&mut ex, results, run.merged, CacheScope::All).expect("the commit");
        for t in &case.tail {
            ex.execute_transaction(t.clone()).expect("the tail transaction executes");
        }
        match ex.finish() {
            Ok(out) => outputs.push((what.to_owned(), out)),
            // The fold refuses a block whose serial tail wrote the storage of
            // an account the batches changed; the payload builder then
            // rebuilds the block serially (`finish_or_rebuild`), which is the
            // serial build above. Only the pre-credited contract may do that.
            Err(err) => {
                let refused = match &err {
                    reth_evm::BlockExecutionError::Internal(internal) => internal.downcast_other::<crate::graft_fold::FoldRefused>().copied(),
                    _ => None,
                };
                assert_eq!(refused, Some(crate::graft_fold::FoldRefused::SerialStorage(contract())), "{what}: {err}");
                assert!(case.precredit > 0, "{what}: refused although no batch touched the contract");
                refusals.push(what.to_owned());
            }
        }
    }

    // The follower's parallel import, the plan made inside and ahead.
    for plan in [None, Some(plan_import(&block))] {
        let what = format!("import_block (plan ahead {})", plan.is_some());
        match import_block(c, &block, direct_parent(), &|| Some(direct_parent()), Dispatch::LargestFirst(4), plan) {
            Ok((out, stats)) => {
                assert_eq!((stats.txs, stats.tail), (case.lead.len(), case.tail.len()), "{what}: {stats:?}");
                outputs.push((what, out));
            }
            // As above: the follower then imports the block serially (the
            // stock import).
            Err(err) => {
                assert!(
                    matches!(err, Refused::Fold(crate::graft_fold::FoldRefused::SerialStorage(a)) if a == contract()),
                    "{what}: {err:?}"
                );
                assert!(case.precredit > 0, "{what}: refused although no batch touched the contract");
                refusals.push(what);
            }
        }
    }
    // A contract the batches credited is always refused to the serial
    // path; one they did not touch never is.
    assert_eq!(refusals.len(), if case.precredit > 0 { 4 } else { 0 }, "{}: refusals {refusals:?}", case.name);
    outputs
}

/// A plain state: accounts and their non-zero slots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Plain {
    accounts: BTreeMap<Address, AccountInfo>,
    storage: BTreeMap<(Address, U256), U256>,
}

impl Plain {
    /// The parent's plain state ([`direct_parent`] holds no storage).
    fn parent() -> Self {
        let db = direct_parent();
        assert!(db.cache.storage.values().all(|slots| slots.slots.is_empty()), "the parent holds no storage");
        let accounts = db.cache.accounts.iter().filter_map(|(a, info)| info.clone().map(|info| (*a, info))).collect();
        Self { accounts, storage: BTreeMap::new() }
    }

    /// `self` with the block's change set applied as reth writes it to its
    /// plain tables: an account `None` removed, a wiped storage cleared, a
    /// zero slot removed.
    fn after(&self, bundle: &BundleState) -> Self {
        let mut next = self.clone();
        let changes = bundle.to_plain_state(OriginalValuesKnown::Yes);
        for (address, info) in changes.accounts {
            match info {
                Some(info) => {
                    next.accounts.insert(address, info);
                }
                None => {
                    next.accounts.remove(&address);
                }
            }
        }
        for change in changes.storage {
            if change.wipe_storage {
                next.storage.retain(|(a, _), _| *a != change.address);
            }
            for (slot, value) in change.storage {
                if value.is_zero() {
                    next.storage.remove(&(change.address, slot));
                } else {
                    next.storage.insert((change.address, slot), value);
                }
            }
        }
        next
    }

    /// The leaves gov5 holds for this state: every account in its encoding,
    /// every slot as 32 big-endian bytes; on a Prague block also the system
    /// caller, which gov5 writes as a live empty account and reth's plain
    /// state never holds (`n42_qmdb_reth::changes::with_prague_system_caller`).
    fn leaves(&self, system_caller: bool) -> BTreeMap<Hash, Vec<u8>> {
        let mut leaves = BTreeMap::new();
        for (address, info) in &self.accounts {
            leaves.insert(gov5_account_key(&address.0 .0), encode_gov5_account_value(info.nonce, &info.balance.to_be_bytes::<32>(), &info.code_hash.0));
        }
        for ((address, slot), value) in &self.storage {
            leaves.insert(gov5_storage_key(&address.0 .0, &slot.to_be_bytes::<32>()), value.to_be_bytes::<32>().to_vec());
        }
        if system_caller {
            leaves.insert(
                gov5_account_key(&n42_qmdb_reth::changes::PRAGUE_SYSTEM_CALLER.0 .0),
                encode_gov5_account_value(0, &[0; 32], &alloy_primitives::KECCAK256_EMPTY.0),
            );
        }
        leaves
    }
}

/// A tree holding `leaves`, written as one block.
fn genesis_tree(leaves: &BTreeMap<Hash, Vec<u8>>) -> QmdbCompatTree {
    let mut tree = QmdbCompatTree::new();
    tree.apply_sorted_ops(leaves.iter().map(|(key, value)| QmdbOperation { key: *key, value: Some(value.clone()) }))
        .expect("the genesis applies");
    tree
}

/// The block in gov5's terms only: from the plain states before and after,
/// every leaf that changed or appeared is set and every one that went is
/// deleted, applied in gov5's sorted order.
fn plain_diff_ops(before: &BTreeMap<Hash, Vec<u8>>, after: &BTreeMap<Hash, Vec<u8>>) -> Vec<QmdbOperation> {
    let mut ops: Vec<QmdbOperation> = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(*value))
        .map(|(key, value)| QmdbOperation { key: *key, value: Some(value.clone()) })
        .collect();
    ops.extend(before.keys().filter(|key| !after.contains_key(*key)).map(|key| QmdbOperation { key: *key, value: None }));
    ops
}

fn slot_key(slot: u64) -> Hash {
    gov5_storage_key(&contract().0 .0, &U256::from(slot).to_be_bytes::<32>())
}

fn check(what: &str, case: &Case, out: &Output, stock_ops: &n42_twig_core::qmdb_compat::QmdbOps) {
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&out.state, true);
    assert_eq!(&ops, stock_ops, "{what}: the QMDB operations equal the stock import's");
    // The change-set route (`changes_from_execution`, the follower's
    // `N42_PARALLEL_STATE_COMMIT=0` path and the assembler's fallback)
    // makes the same operations.
    let mut via_changes = n42_qmdb_reth::changes_from_execution(&out.state, true).ops();
    via_changes.sort();
    assert_eq!(via_changes, ops, "{what}: the change-set route's operations");
    let list = ops.to_operations();
    let op = |key: &Hash| list.iter().find(|op| op.key == *key).map(|op| op.value.clone());

    // (a) the contract's account leaf and every slot at its final value.
    let code_hash = keccak256(RUNTIME);
    let account = encode_gov5_account_value(1, &U256::from(case.precredit).to_be_bytes::<32>(), &code_hash.0);
    assert_eq!(op(&gov5_account_key(&contract().0 .0)), Some(Some(account)), "{what}: the contract's account leaf");
    for slot in 0..4u64 {
        match case.storage.get(&slot) {
            Some(value) => assert_eq!(
                op(&slot_key(slot)),
                Some(Some(U256::from(*value).to_be_bytes::<32>().to_vec())),
                "{what}: slot {slot} at its final value"
            ),
            // Never written, or written and set back to zero: no leaf may
            // hold it (a deletion of a key never live is a no-op).
            None => assert!(matches!(op(&slot_key(slot)), None | Some(None)), "{what}: slot {slot} must not be written"),
        }
    }

    // The plain state reth writes for the block, and the contract's
    // storage in it.
    let before = Plain::parent();
    let after = before.after(&out.state);
    let contract_storage: BTreeMap<u64, u64> = after
        .storage
        .iter()
        .filter(|((a, _), _)| *a == contract())
        .map(|((_, slot), value)| (slot.to::<u64>(), value.to::<u64>()))
        .collect();
    assert_eq!(contract_storage, case.storage, "{what}: the plain state's contract storage");
    assert_eq!(after.accounts.get(&contract()).map(|i| i.code_hash), Some(code_hash), "{what}: the plain state's contract");

    // (b) the node's tree after the block holds exactly the plain state's leaves.
    let before_leaves = before.leaves(false);
    let after_leaves = after.leaves(true);
    let mut node = genesis_tree(&before_leaves);
    let (node_root, _) = node.apply_ops_phased(&ops).expect("the node's operations apply");
    for (key, value) in &after_leaves {
        assert_eq!(node.get(key), Some(value.as_slice()), "{what}: leaf {key:?} as the plain state holds it");
    }
    assert_eq!(node.len(), after_leaves.len(), "{what}: the tree holds no leaf the plain state does not");
    assert_eq!(node.get(&slot_key(3)).is_some(), case.storage.contains_key(&3), "{what}: slot 3 present exactly when live");
    for slot in case.storage.keys() {
        let key = slot_key(*slot);
        let proof = node.prove(&key).unwrap_or_else(|| panic!("{what}: slot {slot} has a proof"));
        assert!(proof.verify_for_key(&node_root, &key), "{what}: slot {slot} proves against the root");
    }

    // (c) the same root from the plain state's diff through gov5's primitives alone.
    let mut gov5 = genesis_tree(&before_leaves);
    let gov5_root = gov5.apply_sorted_ops(plain_diff_ops(&before_leaves, &after_leaves)).expect("the plain diff applies");
    assert_eq!(node_root, gov5_root, "{what}: the node's root equals the plain state's in gov5's terms");
}

/// Every case on every path, Prague and Osaka.
#[test]
fn constructor_slots_reach_the_qmdb_write_set_on_every_path() {
    for osaka in [false, true] {
        let c = prague(osaka);
        for case in cases() {
            let outputs = outputs(&c, &case);
            for (what, out) in &outputs {
                assert!(out.result.receipts.iter().all(|r| r.success), "{} ({what}): every transaction succeeds", case.name);
            }
            let stock_ops = n42_qmdb_reth::sorted_operations_from_execution(&outputs[0].1.state, true);
            for (what, out) in &outputs {
                let what = format!("{} / precredit {} / {what} (osaka {osaka})", case.name, case.precredit);
                check(&what, &case, out, &stock_ops);
            }
        }
    }
}

/// The slots a constructor stored are in the bundle with an original value
/// of zero, and a constructor slot set back to zero within the block is
/// either left out of the bundle (evm2 drops a slot whose present value is
/// its original) or kept as zero to zero; either way the conversion writes
/// no leaf for it (checked by the test above). Pinned so the shape the
/// conversion relies on is a known one.
#[test]
fn constructor_slots_in_the_bundle_start_from_zero() {
    let c = prague(true);
    let case = cases().into_iter().find(|case| case.name.contains("back to zero")).expect("the case");
    let outputs = outputs(&c, &case);
    for (what, out) in &outputs {
        let account = out.state.state.get(&contract()).unwrap_or_else(|| panic!("{what}: the contract in the bundle"));
        for (slot, value) in CTOR_SLOTS {
            match account.storage.get(&U256::from(slot)) {
                Some(entry) => {
                    assert_eq!(entry.previous_or_original_value, U256::ZERO, "{what}: slot {slot} was zero before the block");
                    let expected = if slot == 3 { U256::ZERO } else { U256::from(value) };
                    assert_eq!(entry.present_value, expected, "{what}: slot {slot}'s present value");
                }
                None => assert_eq!(slot, 3, "{what}: a live constructor slot {slot} missing from the bundle"),
            }
        }
    }
}
