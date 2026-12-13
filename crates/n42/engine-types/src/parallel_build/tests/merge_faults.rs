// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Injected faults on the leader's parallel merge path (negative tests).
//!
//! The differential tests beside these show that an honest parallel build
//! equals the plain one. These break the merge on purpose and check that
//! each fault is either refused (by the merge, or by the QMDB tree the
//! block's root is made in) or leaves a post-state whose QMDB root differs
//! from the plain build's, so the root comparison (the followers
//! re-executing the block) catches it. Two merge paths are driven
//! with the same batches:
//!
//! - the output shards (`N42_OUTPUT_SHARDS`, both the v4 fold and the index
//!   mode `N42_OUTPUT_INDEX=1` the x22 profile runs): each batch's bundle,
//!   the beneficiary split off, handed to [`OutputShards::add`], frozen, the
//!   beneficiary alone merged and committed with [`commit_run`], and the
//!   block's post-state read through [`FrozenShards::view`] (what the QMDB
//!   root reads) and [`FrozenShards::merged`] (the published bundle);
//! - the graft (shards off): every bundle through [`merge_batches`] and the
//!   fold at `finish`.
//!
//! The batches are executed here, one EVM over the parent each, by the rule
//! of `execute_batches_into`'s batch loop, so a test can place transactions
//! in batches and corrupt a batch or a frozen shard deterministically.
//!
//! The faults: a dropped transaction, a transaction covered twice, a stale
//! read, a duplicate write (one account in two shards) and a shard altered
//! after it was built. No shard carries a root or digest of its own: the
//! block's QMDB root over the view is the only commitment, so "a wrong shard
//! root" is injected as a frozen shard's account changed after the freeze.

use super::*;
use crate::output_shards::{FrozenShards, OutputShards};
use reth_trie::bundle_state::BundleAccount;

/// One batch's executed transactions and its bundle.
struct Batch {
    results: Vec<evm2::TxResult<TypesOf<Config>>>,
    bundle: BundleState,
}

/// `txs` executed in order on one EVM over `pre`, their changes folded into a
/// [`BatchState`]: one batch of `execute_batches_into`, without the direct
/// path. `stale`, when given, is a transaction index whose transaction runs
/// instead on a fresh EVM over the parent (`pre`): a pre-state that misses
/// every earlier write of the batch.
fn run_batch(txs: &[Recovered<N42TxEnvelope>], pre: fn() -> CacheDB<EmptyDB>, stale: Option<usize>) -> Batch {
    let c = config();
    let mut evm = c.evm_with_env(pre(), env());
    let mut state = BatchState::with_capacity(16);
    let mut results = Vec::with_capacity(txs.len());
    for (i, t) in txs.iter().enumerate() {
        let tx = t.clone().map(evm2::ethereum::TxEnvelope::from);
        if stale == Some(i) {
            let mut fresh = c.evm_with_env(pre(), env());
            let out = reth_evm::Evm::transact(&mut fresh, &tx).expect("the stale transfer executes");
            state.commit(&out.pending_state).expect("a transfer");
            results.push(out.result);
            continue;
        }
        let out = reth_evm::Evm::transact(&mut evm, &tx).expect("the transfer executes");
        state.commit(&out.pending_state).expect("a transfer");
        reth_evm::Evm::commit_state(&mut evm, &out.pending_state);
        results.push(out.result);
    }
    Batch { results, bundle: state.take_bundle() }
}

/// The QMDB root of a block's post-state accounts over an empty tree (the
/// leader's root job: `sorted_operations_from_accounts` over the view), or
/// the tree's refusal.
fn root_of(accounts: &[(&Address, &BundleAccount)]) -> Result<B256, String> {
    let ops = n42_qmdb_reth::sorted_operations_from_accounts(accounts, false);
    let mut tree = n42_twig_core::qmdb_compat::QmdbCompatTree::new();
    tree.apply_ops_phased(&ops).map(|(root, _)| B256::from(root)).map_err(|error| format!("{error:?}"))
}

fn bundle_root(bundle: &BundleState) -> Result<B256, String> {
    root_of(&bundle.state.iter().collect::<Vec<_>>())
}

/// The plain build: the block's transactions one by one on the stock
/// executor over `pre`, with the withdrawals.
fn plain(txs: &[Recovered<N42TxEnvelope>], pre: fn() -> CacheDB<EmptyDB>) -> Output {
    let c = config();
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(pre(), env()), ctx(&w));
    for t in txs {
        ex.execute_transaction(t.clone()).expect("the plain build executes the transaction");
    }
    ex.finish().expect("the plain build finishes")
}

/// What a sharded build left: the root over the view, the root over the
/// merged bundle, and the merged bundle.
#[derive(Debug)]
struct Sharded {
    view_root: Result<B256, String>,
    merged_root: Result<B256, String>,
    merged: BundleState,
}

/// The batches' results in block order, typed for [`commit_run`] (every
/// transfer here is an EIP-1559 one).
fn typed(results: Vec<evm2::TxResult<TypesOf<Config>>>) -> impl Iterator<Item = (evm2::TxResult<TypesOf<Config>>, n42_tx_types::N42TxType)> {
    let eip1559 = n42_tx_types::N42TxType::try_from(2u8).expect("the EIP-1559 type");
    results.into_iter().map(move |r| (r, eip1559))
}

/// The shard path: `shard_inputs` (each a batch's bundle, the beneficiary
/// split off it on the way, as the sink does) handed to the output shards in
/// the order given, frozen, `tamper` applied to the frozen set, the
/// beneficiary's credits merged and committed with `results`, and the block
/// finished over `pre`.
fn sharded(
    shard_inputs: Vec<BundleState>,
    results: Vec<evm2::TxResult<TypesOf<Config>>>,
    index: bool,
    pre: fn() -> CacheDB<EmptyDB>,
    tamper: impl FnOnce(&mut FrozenShards),
) -> Result<Sharded, Refused> {
    let beneficiary = addr(BENEFICIARY);
    let shards = OutputShards::with_index_live(beneficiary, 16, 4, index, false);
    let mut own = Vec::with_capacity(shard_inputs.len());
    for mut bundle in shard_inputs {
        own.push(split_accounts(&mut bundle, &[beneficiary]));
        shards.add(bundle);
    }
    let merged = merge_batches(own).map_err(Refused::Fold)?;
    let mut frozen = shards.freeze();
    assert_eq!(frozen.is_indexed(), index);
    tamper(&mut frozen);
    let c = config();
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(pre(), env()), ctx(&w));
    commit_run(&mut ex, typed(results), merged, CacheScope::Only(&[beneficiary]))?;
    let out = ex.finish().map_err(|error| Refused::Commit(error.to_string()))?;
    let overlaps = frozen.overlaps(&out.state);
    let view = frozen.view(&out.state, &overlaps);
    let view_root = root_of(&view);
    let merged = frozen.merged(&out.state);
    Ok(Sharded { view_root, merged_root: bundle_root(&merged), merged })
}

/// The graft path: every bundle through [`merge_batches`], the cache half,
/// `results` committed, and the fold at `finish` over `pre`.
fn grafted(
    bundles: Vec<BundleState>,
    results: Vec<evm2::TxResult<TypesOf<Config>>>,
    pre: fn() -> CacheDB<EmptyDB>,
) -> Result<Output, Refused> {
    let merged = merge_batches(bundles).map_err(Refused::Fold)?;
    let c = config();
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(pre(), env()), ctx(&w));
    commit_run(&mut ex, typed(results), merged, CacheScope::All)?;
    ex.finish().map_err(|error| Refused::Commit(error.to_string()))
}

/// The block's batches: sender 1 twice and sender 3 (paying sender 1's
/// second recipient, 13) in A, sender 5 paying A's recipient 2 (an account
/// two batches write) and sender 6 in B, sender 8 alone in C. None touches a
/// withdrawal recipient.
fn batches() -> Vec<Vec<Recovered<N42TxEnvelope>>> {
    vec![
        vec![transfer(1, 0, addr(2), 100), transfer(1, 1, addr(13), 5), transfer(3, 0, addr(13), 10)],
        vec![transfer(5, 0, addr(2), 300), transfer(6, 0, addr(14), 400)],
        vec![transfer(8, 0, addr(9), 1)],
    ]
}

/// The block: the batches' transactions in batch order.
fn block() -> Vec<Recovered<N42TxEnvelope>> {
    batches().into_iter().flatten().collect()
}

/// Every batch run honestly.
fn honest() -> Vec<Batch> {
    batches().iter().map(|txs| run_batch(txs, parent, None)).collect()
}

/// The batches' results in block order and their bundles.
fn parts(batches: Vec<Batch>) -> (Vec<evm2::TxResult<TypesOf<Config>>>, Vec<BundleState>) {
    let mut results = Vec::new();
    let mut bundles = Vec::new();
    for batch in batches {
        results.extend(batch.results);
        bundles.push(batch.bundle);
    }
    (results, bundles)
}

/// The plain build's root and state.
fn reference(txs: &[Recovered<N42TxEnvelope>], pre: fn() -> CacheDB<EmptyDB>) -> (B256, BundleState) {
    let out = plain(txs, pre);
    let root = bundle_root(&out.state).expect("the plain root");
    (root, out.state)
}

/// A shard run the root comparison catches: the root over the view -- the
/// block's state root, what the followers' re-execution is compared with --
/// differs from the plain build's (or the tree refused the view), and so
/// does the root over the merged bundle the block publishes.
fn assert_caught(what: &str, run: &Sharded, plain_root: B256) {
    assert_ne!(run.view_root.as_ref().ok(), Some(&plain_root), "{what}: the root over the view equals the plain build's");
    assert_ne!(run.merged_root.as_ref().ok(), Some(&plain_root), "{what}: the root over the merged bundle equals the plain build's");
}

/// The position, among `source_maps_mut_for_test`'s maps, of the one that
/// holds `address`.
fn holder(frozen: &mut FrozenShards, address: &Address) -> usize {
    frozen
        .source_maps_mut_for_test()
        .iter()
        .position(|map| map.contains_key(address))
        .expect("the account is in the frozen output")
}

/// The honest runs of both paths equal the plain build: the baseline every
/// fault below is measured against.
#[test]
fn the_honest_merge_paths_equal_the_plain_build() {
    let (plain_root, plain_state) = reference(&block(), parent);
    for index in [false, true] {
        let (results, bundles) = parts(honest());
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the honest shard path");
        assert_eq!(run.view_root.as_ref(), Ok(&plain_root), "index {index}: the view");
        assert_eq!(run.merged_root.as_ref(), Ok(&plain_root), "index {index}: the merged bundle");
        assert_eq!(run.merged.state, plain_state.state, "index {index}: the merged state");
    }
    let (results, bundles) = parts(honest());
    let out = grafted(bundles, results, parent).expect("the honest graft");
    assert_eq!(bundle_root(&out.state), Ok(plain_root), "the graft");
}

/// Fault 1, a dropped transaction: sender 1's second transfer is in the
/// block (its receipt is committed) but its batch's bundle was made without
/// it. Neither path refuses; both roots differ from the plain build's.
#[test]
fn a_dropped_transaction_is_caught_by_the_root() {
    let (plain_root, _) = reference(&block(), parent);
    let dropped = || {
        let mut runs = honest();
        let full = runs[0].results.len();
        let mut short = batches()[0].clone();
        short.remove(1);
        runs[0].bundle = run_batch(&short, parent, None).bundle;
        assert_eq!(runs[0].results.len(), full, "the receipt is kept");
        parts(runs)
    };
    for index in [false, true] {
        let (results, bundles) = dropped();
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the shard path takes it");
        assert_caught(&format!("dropped, index {index}"), &run, plain_root);
        let one = run.merged.state.get(&addr(1)).and_then(|a| a.info.as_ref()).map(|i| i.nonce);
        assert_eq!(one, Some(1), "index {index}: sender 1's second nonce is missing");
    }
    let (results, bundles) = dropped();
    let out = grafted(bundles, results, parent).expect("the graft takes it");
    assert_ne!(bundle_root(&out.state), Ok(plain_root), "dropped: the graft's root");
}

/// Fault 2, a transaction covered twice: batch C replayed, its bundle (and
/// its beneficiary credit) handed over a second time. The shards sum the
/// second copy's deltas (sender 8 at nonce 2, recipient 9 credited twice):
/// no refusal, the root differs. The graft's merge refuses it: two batches
/// debited sender 8.
#[test]
fn a_transaction_covered_twice_is_caught_by_the_root_or_refused() {
    let (plain_root, _) = reference(&block(), parent);
    let replayed = || {
        let (results, mut bundles) = parts(honest());
        let again = bundles[2].clone();
        bundles.push(again);
        (results, bundles)
    };
    for index in [false, true] {
        let (results, bundles) = replayed();
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the shard path takes it");
        assert_caught(&format!("replayed, index {index}"), &run, plain_root);
        let eight = run.merged.state.get(&addr(8)).and_then(|a| a.info.as_ref()).map(|i| i.nonce);
        assert_eq!(eight, Some(2), "index {index}: sender 8's one transfer counted twice");
    }
    // The same transaction in two batches: batch C's transfer run again in B.
    for index in [false, true] {
        let (results, mut bundles) = parts(honest());
        let mut both = batches()[1].clone();
        both.extend(batches()[2].clone());
        bundles[1] = run_batch(&both, parent, None).bundle;
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the shard path takes it");
        assert_caught(&format!("in two batches, index {index}"), &run, plain_root);
    }
    let (results, bundles) = replayed();
    assert!(
        matches!(grafted(bundles, results, parent), Err(Refused::Fold(FoldRefused::TwoDebits(a))) if a == addr(8)),
        "the graft refuses two debits of sender 8"
    );
}

/// Fault 3, a stale read inside a batch: sender 3's transfer runs on the
/// parent's state, missing the batch's earlier writes, so its commit
/// overwrites recipient 13's credit from sender 1 and the beneficiary's fees
/// from sender 1's transfers (lost updates). Neither path refuses (each batch's bundle is taken as it is);
/// both roots differ from the plain build's.
#[test]
fn a_stale_read_inside_a_batch_is_caught_by_the_root() {
    let (plain_root, _) = reference(&block(), parent);
    let stale = || {
        let mut runs = honest();
        runs[0] = run_batch(&batches()[0], parent, Some(2));
        parts(runs)
    };
    for index in [false, true] {
        let (results, bundles) = stale();
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the shard path takes it");
        assert_caught(&format!("stale in batch, index {index}"), &run, plain_root);
        let thirteen = run.merged.state.get(&addr(13)).and_then(|a| a.info.as_ref()).map(|i| i.balance);
        assert_eq!(thirteen, Some(U256::from(FUND + 10)), "index {index}: sender 1's credit to 13 lost");
    }
    let (results, bundles) = stale();
    let out = grafted(bundles, results, parent).expect("the graft takes it");
    assert_ne!(bundle_root(&out.state), Ok(plain_root), "stale in batch: the graft's root");
}

/// The cross-batch stale read's block: sender 20 pays twice, its second
/// transfer in a batch of its own.
fn split_sender() -> Vec<Vec<Recovered<N42TxEnvelope>>> {
    vec![vec![transfer(20, 0, addr(21), 1_000)], vec![transfer(20, 1, addr(22), 2_000)]]
}

/// The parent as the second batch of [`split_sender`] reads it: sender 20's
/// nonce past its first transfer, its balance the parent's -- the first
/// batch's debit missing.
fn stale_parent() -> CacheDB<EmptyDB> {
    let mut db = parent();
    db.insert_account_info(&addr(20), AccountInfo { balance: U256::from(FUND), nonce: 1, ..Default::default() });
    db
}

/// Fault 3, a stale read across batches: one sender split over two batches
/// (the partition by sender broken), the second batch reading the sender
/// without the first batch's debit. The graft's merge refuses it (the two
/// batches loaded the sender with different originals). The shards take it
/// and sum the deltas, so the outcome depends on the order the batches
/// handed their bundles over: with the stale batch first its original
/// (nonce 1) is kept and the first batch's delta pushes the nonce to 3 --
/// the root differs; with it second, the deltas sum to the plain build's
/// state -- nothing to catch, the read was harmless (a transfer's debit is a
/// delta whatever balance it read, as long as the balance covered it).
#[test]
fn a_stale_read_across_batches_is_refused_by_the_graft_or_caught_by_the_root() {
    let txs: Vec<_> = split_sender().into_iter().flatten().collect();
    let (plain_root, plain_state) = reference(&txs, parent);
    let both = || {
        let blocks = split_sender();
        vec![run_batch(&blocks[0], parent, None), run_batch(&blocks[1], stale_parent, None)]
    };
    let (results, bundles) = parts(both());
    assert!(
        matches!(grafted(bundles, results, parent), Err(Refused::Fold(FoldRefused::Originals(a))) if a == addr(20)),
        "the graft refuses the two originals of sender 20"
    );
    for index in [false, true] {
        // The stale batch handed over first.
        let (results, mut bundles) = parts(both());
        bundles.reverse();
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the shard path takes it");
        assert_caught(&format!("stale batch first, index {index}"), &run, plain_root);
        let twenty = run.merged.state.get(&addr(20)).and_then(|a| a.info.as_ref()).map(|i| i.nonce);
        assert_eq!(twenty, Some(3), "index {index}: the stale original's nonce plus both deltas");
        // The stale batch second: the deltas sum to the plain state.
        let (results, bundles) = parts(both());
        let run = sharded(bundles, results, index, parent, |_| {}).expect("the shard path takes it");
        assert_eq!(run.view_root.as_ref(), Ok(&plain_root), "index {index}: harmless in this order");
        assert_eq!(run.merged.state, plain_state.state, "index {index}: harmless in this order");
    }
}

/// `account` (recipient 13's, `bump` added to its balance) written after the
/// freeze into a second source map as well: one placed before the map that
/// owns the address (`before`) or after it. v4: a shard that does not own
/// the address; index mode: a batch map (or a conflicts map) the index does
/// not name it in. The view then lists the address twice.
fn duplicate(frozen: &mut FrozenShards, bump: u64, before: bool) {
    let owner = holder(frozen, &addr(13));
    let mut maps = frozen.source_maps_mut_for_test();
    let mut account = maps[owner][&addr(13)].clone();
    if let Some(info) = account.info.as_mut() {
        info.balance += U256::from(bump);
    }
    let other = if before { (0..owner).next() } else { (owner + 1..maps.len()).next() };
    let other = other.or_else(|| (0..maps.len()).find(|m| *m != owner)).expect("a second map");
    maps[other].insert(addr(13), account);
}

/// Fault 4, a duplicate write: two source maps both hold recipient 13,
/// whichever comes first, with the same value or one with a credit more.
/// The view lists the address twice and the QMDB tree refuses the root's
/// operations (`DuplicateKey`): the block's root cannot be made, so the
/// block is not sealed. The merged bundle (built beside the root, a later
/// map's account replacing an earlier one's) keeps one of the two: with
/// another value it is not the plain build's either.
#[test]
fn a_duplicate_write_is_refused_by_the_roots_tree() {
    let (plain_root, plain_state) = reference(&block(), parent);
    for index in [false, true] {
        for before in [false, true] {
            for bump in [0u64, 1] {
                let what = format!("index {index}, before {before}, bump {bump}");
                let (results, bundles) = parts(honest());
                let run = sharded(bundles, results, index, parent, |frozen| duplicate(frozen, bump, before)).expect("the shard path takes it");
                assert!(
                    run.view_root.as_ref().is_err_and(|error| error.starts_with("DuplicateKey")),
                    "{what}: the tree refuses the view's repeated key, got {:?}",
                    run.view_root
                );
                if bump == 0 {
                    assert_eq!(run.merged.state, plain_state.state, "{what}: the merged state");
                    assert_eq!(run.merged_root.as_ref(), Ok(&plain_root), "{what}: the merged root");
                } else {
                    assert_ne!(run.merged_root.as_ref(), Ok(&plain_root), "{what}: the merged root");
                }
            }
        }
    }
}

/// Fault 5, a shard altered after it was built: the balance of recipient 13
/// or of the shared recipient 2 changed in the map that holds it, after
/// the freeze and before the root and the merge read it. No shard carries a
/// root of its own; the block's root over the view is the commitment, and it
/// differs from the plain build's, as does the merged bundle's.
#[test]
fn a_shard_altered_after_the_freeze_is_caught_by_the_root() {
    let (plain_root, _) = reference(&block(), parent);
    for (address, what) in [(addr(13), "a single-batch account"), (addr(2), "an account two batches wrote")] {
        for index in [false, true] {
            let (results, bundles) = parts(honest());
            let run = sharded(bundles, results, index, parent, |frozen| {
                let owner = holder(frozen, &address);
                let mut maps = frozen.source_maps_mut_for_test();
                let account = maps[owner].get_mut(&address).expect("held");
                if let Some(info) = account.info.as_mut() {
                    info.balance += U256::from(1u64);
                }
            })
            .expect("the shard path takes it");
            assert_caught(&format!("altered {what}, index {index}"), &run, plain_root);
        }
    }
}
