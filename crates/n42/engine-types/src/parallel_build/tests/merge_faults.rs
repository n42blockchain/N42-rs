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
    // The fold's own checks, as payload.rs reads them.
    if let Some(err) = frozen.refused() {
        return Err(Refused::Fold(err));
    }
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
/// its beneficiary credit) handed over a second time. Both paths refuse it:
/// two batches debited sender 8 (the shard fold's own check; without it the
/// shards summed the second copy's deltas, sender 8 at nonce 2, and only the
/// root differed).
#[test]
fn a_transaction_covered_twice_is_refused() {
    let replayed = || {
        let (results, mut bundles) = parts(honest());
        let again = bundles[2].clone();
        bundles.push(again);
        (results, bundles)
    };
    for index in [false, true] {
        let (results, bundles) = replayed();
        let run = sharded(bundles, results, index, parent, |_| {});
        assert!(
            matches!(run, Err(Refused::Fold(FoldRefused::TwoDebits(a))) if a == addr(8)),
            "replayed, index {index}: the shard fold refuses two debits of sender 8, got {run:?}"
        );
    }
    // The same transaction in two batches: batch C's transfer run again in B.
    for index in [false, true] {
        let (results, mut bundles) = parts(honest());
        let mut both = batches()[1].clone();
        both.extend(batches()[2].clone());
        bundles[1] = run_batch(&both, parent, None).bundle;
        let run = sharded(bundles, results, index, parent, |_| {});
        assert!(
            matches!(run, Err(Refused::Fold(FoldRefused::TwoDebits(a))) if a == addr(8)),
            "in two batches, index {index}: the shard fold refuses two debits of sender 8, got {run:?}"
        );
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
/// without the first batch's debit. Both paths refuse it, whichever batch
/// handed its bundle over first: the two batches loaded the sender with
/// different originals. (Before the shard fold checked originals it summed
/// the deltas: with the stale batch first the nonce went to 3 and only the
/// root caught it; with it second the sum happened to equal the plain
/// build's state.)
#[test]
fn a_stale_read_across_batches_is_refused() {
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
        for stale_first in [true, false] {
            let (results, mut bundles) = parts(both());
            if stale_first {
                bundles.reverse();
            }
            let run = sharded(bundles, results, index, parent, |_| {});
            assert!(
                matches!(run, Err(Refused::Fold(FoldRefused::Originals(a))) if a == addr(20)),
                "index {index}, stale first {stale_first}: the shard fold refuses the two originals of sender 20, got {run:?}"
            );
        }
    }
    // Every fold mode, the live index's included.
    for mode in FoldMode::ALL {
        for stale_first in [true, false] {
            let (_, mut bundles) = parts(both());
            if stale_first {
                bundles.reverse();
            }
            assert_eq!(
                fold_refusal(bundles, mode),
                Some(FoldRefused::Originals(addr(20))),
                "{mode:?}, stale first {stale_first}"
            );
        }
    }
}

/// A shard fold's mode: v4, the index, the live index (x22), the live index
/// with every other shard left to the freeze, and the live index with every
/// shard's freeze work split.
#[derive(Debug, Clone, Copy)]
enum FoldMode {
    V4,
    Index,
    Live,
    LiveDeferred,
    LiveSplit,
}

impl FoldMode {
    const ALL: [Self; 5] = [Self::V4, Self::Index, Self::Live, Self::LiveDeferred, Self::LiveSplit];
}

/// `bundles` handed to the output shards in `mode`, in the order given, and
/// frozen: the freeze's refusal, if any.
fn fold_refusal(bundles: Vec<BundleState>, mode: FoldMode) -> Option<FoldRefused> {
    let index = !matches!(mode, FoldMode::V4);
    let live = matches!(mode, FoldMode::Live | FoldMode::LiveDeferred | FoldMode::LiveSplit);
    let mut shards = OutputShards::with_index_live(addr(BENEFICIARY), 16, 4, index, live);
    shards.set_live_defer(false, matches!(mode, FoldMode::LiveDeferred));
    if matches!(mode, FoldMode::LiveSplit) {
        shards.set_freeze_split(2, true);
    }
    for bundle in bundles {
        shards.add(bundle);
    }
    let frozen = shards.freeze();
    assert_eq!(frozen.is_indexed(), index, "{mode:?}");
    frozen.refused()
}

/// The honest batches fold without a refusal in every mode, in either order:
/// the checks only refuse what `merge_batches` refuses.
#[test]
fn the_honest_batches_fold_unrefused_in_every_mode() {
    for mode in FoldMode::ALL {
        let (_, bundles) = parts(honest());
        assert_eq!(fold_refusal(bundles, mode), None, "{mode:?}");
        let (_, mut bundles) = parts(honest());
        bundles.reverse();
        assert_eq!(fold_refusal(bundles, mode), None, "{mode:?}, reversed");
    }
}

/// Two batches debiting one account, both reading it at the parent's value
/// (the same original): sender 20's first transfer in one batch and its
/// first again, to another recipient, in a second -- the partition by
/// sender broken without a stale read. Every fold mode refuses it, in
/// either order; so does the graft's merge.
#[test]
fn two_batches_debiting_one_account_are_refused_by_the_shard_fold() {
    let two = || {
        let txs = [vec![transfer(20, 0, addr(21), 1_000)], vec![transfer(20, 0, addr(22), 2_000)]];
        parts(txs.iter().map(|txs| run_batch(txs, parent, None)).collect())
    };
    for mode in FoldMode::ALL {
        for reversed in [false, true] {
            let (_, mut bundles) = two();
            if reversed {
                bundles.reverse();
            }
            assert_eq!(fold_refusal(bundles, mode), Some(FoldRefused::TwoDebits(addr(20))), "{mode:?}, reversed {reversed}");
        }
    }
    let (results, bundles) = two();
    assert!(
        matches!(grafted(bundles, results, parent), Err(Refused::Fold(FoldRefused::TwoDebits(a))) if a == addr(20)),
        "the graft refuses two debits of sender 20"
    );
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

/// The W2 workload's hand-assembled ERC-20 runtime
/// (`/data/n42-build/perf/W2/runtime.hex`, 221 bytes, Shanghai or later for
/// `PUSH0`): `balances` a mapping at slot 0, `transfer(address,uint256)`
/// (`0xa9059cbb`) debits the caller's slot, then credits the recipient's.
const W2_RUNTIME: &str = "346100325760043610610032575f3560e01c8063a9059cbb1461003657806370a08231146100ad576318160ddd146100d3575b5f5ffd5b5060443610610032576004358060a01c61003257602435335f525f60205260405f208054808311610032578290039055815f5260405f2080548201808311610032579055805f5281337fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef60205fa360015f5260205ff35b5060243610610032576004358060a01c610032575f525f60205260405f20545f5260205ff35b6002545f5260205ff3";

/// The W2 token 0's address.
fn token() -> Address {
    let mut bytes = [0x42u8; 20];
    bytes[18] = 0;
    bytes[19] = 0;
    Address::from(bytes)
}

/// The two ERC-20 senders (funded with ether by [`parent`]), the plain
/// transfer's sender, and the recipient both senders credit.
const TOKEN_A: u64 = 30;
const TOKEN_B: u64 = 31;
const PLAIN_SENDER: u64 = 32;
const TOKEN_RECIPIENT: u64 = 33;
/// Each ERC-20 sender's token balance in the parent.
const TOKEN_FUND: u64 = 1_000_000;

/// A holder's balance slot: `keccak256(pad32(holder) ++ pad32(0))`.
fn balance_slot(holder: Address) -> U256 {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(holder.as_slice());
    U256::from_be_bytes(alloy_primitives::keccak256(preimage).0)
}

/// [`parent`] with the token deployed and senders A and B each holding
/// [`TOKEN_FUND`] of it.
fn token_parent() -> CacheDB<EmptyDB> {
    let mut db = parent();
    let code = alloy_primitives::hex::decode(W2_RUNTIME).expect("the runtime's hex");
    let code = evm2::bytecode::Bytecode::new_raw(alloy_primitives::Bytes::from(code));
    db.insert_account_info(&token(), AccountInfo { nonce: 1, ..AccountInfo::default().with_code(code) });
    for sender in [TOKEN_A, TOKEN_B] {
        db.insert_account_storage(&token(), &balance_slot(addr(sender)), &U256::from(TOKEN_FUND));
    }
    db
}

/// `from`'s `transfer(recipient, value)` on the token, at the W2 gas limit.
fn erc20(from: u64, nonce: u64, recipient: Address, value: u64) -> Recovered<N42TxEnvelope> {
    let mut input = vec![0xa9, 0x05, 0x9c, 0xbb];
    input.extend_from_slice(B256::left_padding_from(recipient.as_slice()).as_slice());
    input.extend_from_slice(&U256::from(value).to_be_bytes::<32>());
    tx(from, nonce, token(), 0, 60_000, alloy_primitives::Bytes::from(input))
}

/// The block: a plain transfer, then A's and B's ERC-20 transfers, both
/// crediting the same recipient (one token, one recipient slot).
fn erc20_block() -> Vec<Recovered<N42TxEnvelope>> {
    vec![
        transfer(PLAIN_SENDER, 0, addr(2), 100),
        erc20(TOKEN_A, 0, addr(TOKEN_RECIPIENT), 7),
        erc20(TOKEN_B, 0, addr(TOKEN_RECIPIENT), 11),
    ]
}

/// (a) Selection: an ERC-20 transfer carries calldata, so the follower's
/// import key refuses it (a plain transfer has one). The leader's
/// `transfer_key` / `plain_transfer_key` (payload.rs) apply the same
/// `input().is_empty()` test on a pool transaction; they are private to
/// `payload`, out of reach here.
#[test]
fn an_erc20_transfer_is_not_a_batch_candidate() {
    let code = alloy_primitives::hex::decode(W2_RUNTIME).expect("the runtime's hex");
    assert_eq!(code.len(), 221, "the W2 runtime's size");
    assert_eq!(
        alloy_primitives::keccak256(&code),
        "0xa9c228dafeb76d30b60402d750edc29af0b18801b0b86304ea5faa25c333ceaf".parse::<B256>().expect("hash"),
        "the W2 runtime's code hash"
    );
    for t in [erc20(TOKEN_A, 0, addr(TOKEN_RECIPIENT), 7), erc20(TOKEN_B, 0, addr(TOKEN_RECIPIENT), 11)] {
        assert_eq!(import_key(t.inner(), t.signer()), None, "an ERC-20 call is not an import candidate");
    }
    let plain = transfer(PLAIN_SENDER, 0, addr(2), 100);
    assert_eq!(import_key(plain.inner(), plain.signer()), Some((addr(PLAIN_SENDER), addr(2))));
}

/// The builder on [`erc20_block`], the ERC-20 transfers forced into the
/// batches as if they were transfer keys, on a block that did not seal at
/// the step's end (the serial loop runs after it): the batches, with
/// `shards` (`Some(index)`) each batch's bundle in the output shards, frozen
/// and merged back with the beneficiary's bundles into one merge, as
/// payload.rs does for such a block; the run's receipts and merge through
/// [`commit_run`] with every merged account cached; the skipped
/// candidates through the stock executor in order; the block's end. Hands
/// back the run's skipped set, every bundle a batch produced, and the
/// block's output.
fn erc20_builder(shards: Option<bool>) -> (Vec<usize>, Vec<BundleState>, Output) {
    use alloy_consensus::Typed2718 as _;
    let txs = erc20_block();
    let keys: Vec<(Address, Address)> =
        txs.iter().map(|t| (t.signer(), alloy_consensus::Transaction::to(t.inner()).expect("a call"))).collect();
    assert_eq!(keys[1].1, token());
    assert_eq!(keys[2].1, token());
    let beneficiary = addr(BENEFICIARY);
    let c = config();
    let convert = |i: usize| txs[i].clone().map(evm2::ethereum::TxEnvelope::from);
    let output = shards.map(|index| OutputShards::with_index_live(beneficiary, keys.len(), 4, index, false));
    let sunk = std::sync::Mutex::new(Vec::new());
    let sink = |bundle: BundleState| {
        sunk.lock().expect("the sink").push(bundle.clone());
        if let Some(output) = &output {
            output.add(bundle);
        }
    };
    let run = execute_batches_into(
        &c,
        &env(),
        &keys,
        None,
        &convert,
        &|| Some(token_parent()),
        None,
        beneficiary,
        Dispatch::LargestFirst(4),
        shards.is_some().then_some(&sink as &(dyn Fn(BundleState) + Sync)),
        &[],
        None,
        None,
    )
    .expect("the batches run");
    assert_eq!(run.batches, 3, "one batch per sender");
    assert!(run.groups.iter().all(|g| g.len() == 1), "A and B in different batches: {:?}", run.groups);
    assert_eq!(run.executed.iter().map(|e| e.index).collect::<Vec<_>>(), vec![0]);
    let mut merged = run.merged;
    let mut bundles = sunk.into_inner().expect("the sink");
    if let Some(output) = output {
        let frozen = output.freeze();
        let mut whole = vec![frozen.merged(&BundleState::default())];
        whole.extend(run.split.iter().cloned());
        merged = merge_batches(whole).expect("the shards merged back");
        bundles.extend(run.split);
    }
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(token_parent(), env()), ctx(&w));
    let results = run.executed.into_iter().map(|e| {
        let tx_type = n42_tx_types::N42TxType::try_from(txs[e.index].ty()).expect("a type");
        (e.result, tx_type)
    });
    commit_run(&mut ex, results, merged, CacheScope::All).expect("the cache half");
    for &i in &run.skipped {
        ex.execute_transaction(txs[i].clone()).expect("the skipped transaction executes serially");
    }
    (run.skipped, bundles, ex.finish().expect("the block finishes with the fold"))
}

/// (b) Forced path: two ERC-20 transfers, A and B in batches of their own,
/// both crediting one recipient slot of one token. Each uses more than the
/// intrinsic gas, so each is skipped before its batch commits it: no batch
/// bundle holds the token, a skipped sender or any storage. The builder's
/// way on (graft, and the output shards merged back, v4 and index mode)
/// equals the plain serial execution of the block: receipts, gas, bundle,
/// QMDB root, the token's slots (recipient 7 + 11, senders debited) and
/// the nonces. A block sealed at the step's end runs no serial loop: its
/// skipped candidates go back to the pool, so the block holds neither.
#[test]
fn erc20_credits_to_one_recipient_from_two_batches_equal_serial() {
    let serial = plain(&erc20_block(), token_parent);
    let root = bundle_root(&serial.state).expect("the serial root");
    for shards in [None, Some(false), Some(true)] {
        let what = format!("shards {shards:?}");
        let (skipped, bundles, ours) = erc20_builder(shards);
        assert_eq!(skipped, vec![1, 2], "{what}: both ERC-20 calls skipped to the serial loop");
        if shards.is_some() {
            assert_eq!(bundles.len(), 6, "{what}: three sunk bundles and three beneficiary splits");
        }
        for bundle in &bundles {
            assert!(!bundle.state.contains_key(&token()), "{what}: a batch holds the token");
            assert!(bundle.state.values().all(|a| a.storage.is_empty()), "{what}: a batch holds storage");
            for sender in [TOKEN_A, TOKEN_B] {
                assert!(!bundle.state.contains_key(&addr(sender)), "{what}: skipped sender {sender} in a batch");
            }
        }
        assert_eq!(ours.result.receipts, serial.result.receipts, "{what}: receipts");
        assert_eq!(ours.result.gas_used, serial.result.gas_used, "{what}: gas used");
        assert_eq!(ours.state.state, serial.state.state, "{what}: state");
        assert_eq!(ours.state.contracts, serial.state.contracts, "{what}: contracts");
        assert_eq!(bundle_root(&ours.state), Ok(root), "{what}: the QMDB root");
    }
    assert!(serial.result.receipts.iter().all(|r| r.success), "every transaction succeeds");
    let t = serial.state.state.get(&token()).expect("the token changed");
    assert_eq!(t.storage_slot(balance_slot(addr(TOKEN_RECIPIENT))), Some(U256::from(18u64)), "the recipient's slot: 7 + 11");
    assert_eq!(t.storage_slot(balance_slot(addr(TOKEN_A))), Some(U256::from(TOKEN_FUND - 7)));
    assert_eq!(t.storage_slot(balance_slot(addr(TOKEN_B))), Some(U256::from(TOKEN_FUND - 11)));
    for sender in [TOKEN_A, TOKEN_B, PLAIN_SENDER] {
        let nonce = serial.state.state.get(&addr(sender)).and_then(|a| a.info.as_ref()).map(|i| i.nonce);
        assert_eq!(nonce, Some(1), "sender {sender}'s nonce");
    }
}

/// (c) A batch state refuses a storage change outright: the ERC-20
/// transfer's pending state committed straight into a [`BatchState`] is
/// `Unsupported`, naming the token.
#[test]
fn a_batch_state_refuses_an_erc20_storage_change() {
    let c = config();
    let mut evm = c.evm_with_env(token_parent(), env());
    let t = erc20(TOKEN_A, 0, addr(TOKEN_RECIPIENT), 7).map(evm2::ethereum::TxEnvelope::from);
    let out = reth_evm::Evm::transact(&mut evm, &t).expect("the ERC-20 transfer executes");
    let token_changes = out.pending_state.account_changes().find(|changes| changes.address == token()).expect("the token changed");
    assert!(token_changes.storage.is_changed(), "the transfer wrote the token's storage");
    let mut state = BatchState::with_capacity(4);
    assert_eq!(state.commit(&out.pending_state), Err(crate::batch_state::Unsupported(token())));
    let mut state = BatchState::with_capacity(4);
    assert_eq!(state.commit_account(token_changes), Err(crate::batch_state::Unsupported(token())));
}

// ---------------------------------------------------------------------------
// Storage in the merge layers (`N42_PARALLEL_CONTRACTS`, perf track, stage 1
// step 1; `PARALLEL-CONTRACTS-DESIGN.md` section 6, tests 1, 3, 4, 9, 10, 13
// and 14). The batches here hold ERC-20 transfers committed into batch
// states that model storage; no scheduler places them yet, so the tests
// place them by hand. Every path is driven: the graft, and the output
// shards in every fold mode.
// ---------------------------------------------------------------------------

/// The ERC-20 senders of the contract block, each holding [`TOKEN_FUND`] of
/// the token in [`contract_parent`] (funded with ether by [`parent`]).
const CONTRACT_SENDERS: [u64; 6] = [34, 35, 36, 37, 38, 39];

/// [`token_parent`] with every [`CONTRACT_SENDERS`] holding the token.
fn contract_parent() -> CacheDB<EmptyDB> {
    let mut db = token_parent();
    for sender in CONTRACT_SENDERS {
        db.insert_account_storage(&token(), &balance_slot(addr(sender)), &U256::from(TOKEN_FUND));
    }
    db
}

/// A token holder that has no balance in the parent (its slot is zero).
fn token_holder(i: u64) -> Address {
    addr(0x600 + i)
}

/// `txs` run as [`run_batch`] runs a batch, into a batch state that models
/// storage: the batch's refusal, if it makes a change even that does not
/// model.
fn try_contract_batch(txs: &[Recovered<N42TxEnvelope>], pre: fn() -> CacheDB<EmptyDB>) -> Result<Batch, crate::batch_state::Unsupported> {
    let c = config();
    let mut evm = c.evm_with_env(pre(), env());
    let mut state = BatchState::with_capacity(16).with_storage(true);
    let mut results = Vec::with_capacity(txs.len());
    for t in txs {
        let tx = t.clone().map(evm2::ethereum::TxEnvelope::from);
        let out = reth_evm::Evm::transact(&mut evm, &tx).expect("the transaction executes");
        state.commit(&out.pending_state)?;
        reth_evm::Evm::commit_state(&mut evm, &out.pending_state);
        results.push(out.result);
    }
    Ok(Batch { results, bundle: state.take_bundle() })
}

fn contract_batch(txs: &[Recovered<N42TxEnvelope>]) -> Batch {
    try_contract_batch(txs, contract_parent).expect("a modelled batch")
}

/// The contract block's batches: the token in five of them, each on slots
/// of its own -- a sender paying two fresh holders in turn (its nonce chain
/// and its own slot within one batch), a sender's ERC-20 call and then a
/// plain transfer, three single calls -- and a batch of a plain transfer.
fn contract_batches() -> Vec<Vec<Recovered<N42TxEnvelope>>> {
    vec![
        vec![erc20(34, 0, token_holder(0), 5), erc20(34, 1, token_holder(1), 6)],
        vec![erc20(35, 0, token_holder(2), 7), transfer(35, 1, addr(2), 100)],
        vec![erc20(36, 0, token_holder(3), 8)],
        vec![transfer(8, 0, addr(9), 1)],
        vec![erc20(37, 0, token_holder(4), 9)],
        vec![erc20(38, 0, token_holder(5), 10)],
    ]
}

fn flat(batches: &[Vec<Recovered<N42TxEnvelope>>]) -> Vec<Recovered<N42TxEnvelope>> {
    batches.iter().flatten().cloned().collect()
}

fn contract_parts(batches: &[Vec<Recovered<N42TxEnvelope>>]) -> (Vec<evm2::TxResult<TypesOf<Config>>>, Vec<BundleState>) {
    parts(batches.iter().map(|txs| contract_batch(txs)).collect())
}

/// The output shards of `mode` over `shards` ranges, merging storage.
fn contract_output(mode: FoldMode, shards: usize) -> OutputShards {
    let index = !matches!(mode, FoldMode::V4);
    let live = matches!(mode, FoldMode::Live | FoldMode::LiveDeferred | FoldMode::LiveSplit);
    let mut output = OutputShards::with_index_live(addr(BENEFICIARY), 16, shards, index, live);
    output.set_live_defer(false, matches!(mode, FoldMode::LiveDeferred));
    if matches!(mode, FoldMode::LiveSplit) {
        output.set_freeze_split(2, true);
    }
    output.set_parallel_contracts(true);
    output
}

/// A contract block's run on one path: the block's bundle (the graft's, or
/// the shards' merged one), its receipts and gas, and (shards) the root over
/// the view.
struct ContractRun {
    state: BundleState,
    receipts: Vec<n42_tx_types::Receipt>,
    gas_used: u64,
    view_root: Option<Result<B256, String>>,
}

/// The graft, merging storage.
fn contract_grafted(bundles: Vec<BundleState>, results: Vec<evm2::TxResult<TypesOf<Config>>>) -> Result<ContractRun, Refused> {
    let merged = crate::graft_fold::merge_batches_with(bundles, true).map_err(Refused::Fold)?;
    let c = config();
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(contract_parent(), env()), ctx(&w));
    commit_run(&mut ex, typed(results), merged, CacheScope::All)?;
    let out = ex.finish().map_err(|error| Refused::Commit(error.to_string()))?;
    Ok(ContractRun { state: out.state, receipts: out.result.receipts, gas_used: out.result.gas_used, view_root: None })
}

/// The output shards in `mode` over `shards` ranges, merging storage, as
/// [`sharded`] runs them.
fn contract_sharded(
    bundles: Vec<BundleState>,
    results: Vec<evm2::TxResult<TypesOf<Config>>>,
    mode: FoldMode,
    shards: usize,
) -> Result<ContractRun, Refused> {
    contract_sharded_with(bundles, results, mode, shards, |_| {})
}

/// [`contract_sharded`] with `tamper` applied to the frozen shards before
/// the root and the merge read them.
fn contract_sharded_with(
    bundles: Vec<BundleState>,
    results: Vec<evm2::TxResult<TypesOf<Config>>>,
    mode: FoldMode,
    shards: usize,
    tamper: impl FnOnce(&mut FrozenShards),
) -> Result<ContractRun, Refused> {
    let beneficiary = addr(BENEFICIARY);
    let output = contract_output(mode, shards);
    let mut own = Vec::with_capacity(bundles.len());
    for mut bundle in bundles {
        own.push(split_accounts(&mut bundle, &[beneficiary]));
        output.add(bundle);
    }
    let merged = crate::graft_fold::merge_batches_with(own, true).map_err(Refused::Fold)?;
    let mut frozen = output.freeze();
    if let Some(err) = frozen.refused() {
        return Err(Refused::Fold(err));
    }
    tamper(&mut frozen);
    let c = config();
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(contract_parent(), env()), ctx(&w));
    commit_run(&mut ex, typed(results), merged, CacheScope::Only(&[beneficiary]))?;
    let out = ex.finish().map_err(|error| Refused::Commit(error.to_string()))?;
    let overlaps = frozen.overlaps(&out.state);
    let view_root = root_of(&frozen.view(&out.state, &overlaps));
    let state = frozen.merged(&out.state);
    Ok(ContractRun { state, receipts: out.result.receipts, gas_used: out.result.gas_used, view_root: Some(view_root) })
}

/// Every path of a contract block: the graft, then the shards in every mode
/// over one, four and sixteen ranges.
fn contract_runs(batches: &[Vec<Recovered<N42TxEnvelope>>]) -> Vec<(String, Result<ContractRun, Refused>)> {
    let mut runs = Vec::new();
    let (results, bundles) = contract_parts(batches);
    runs.push(("graft".to_owned(), contract_grafted(bundles, results)));
    for shards in [1, 4, 16] {
        for mode in FoldMode::ALL {
            let (results, bundles) = contract_parts(batches);
            runs.push((format!("{mode:?} over {shards}"), contract_sharded(bundles, results, mode, shards)));
        }
    }
    runs
}

/// A bundle's reverts, every block's, sorted by address.
fn revert_list(bundle: &BundleState) -> Vec<(Address, reth_trie::bundle_state::AccountRevert)> {
    let mut list: Vec<_> = bundle.reverts.iter().flatten().cloned().collect();
    list.sort_by_key(|(address, _)| *address);
    list
}

/// `ours` is the serial execution's: state, reverts, receipts, gas and the
/// QMDB root (over the view too, for the shards) -- and not trivially so:
/// the token's slots and slot reverts are there.
fn assert_contract_serial(what: &str, ours: &ContractRun, serial: &Output, slots: usize) {
    let root = bundle_root(&serial.state).expect("the serial root");
    assert_eq!(ours.receipts, serial.result.receipts, "{what}: receipts");
    assert_eq!(ours.gas_used, serial.result.gas_used, "{what}: gas used");
    assert_eq!(ours.state.state, serial.state.state, "{what}: state");
    assert_eq!(revert_list(&ours.state), revert_list(&serial.state), "{what}: reverts");
    assert_eq!(bundle_root(&ours.state), Ok(root), "{what}: the QMDB root over the bundle");
    if let Some(view_root) = &ours.view_root {
        assert_eq!(view_root.as_ref(), Ok(&root), "{what}: the QMDB root over the view");
    }
    let token_account = ours.state.state.get(&token()).expect("the token changed");
    assert_eq!(token_account.storage.len(), slots, "{what}: the token's slots");
    let (_, token_revert) = revert_list(&ours.state).into_iter().find(|(a, _)| *a == token()).expect("the token's revert");
    assert_eq!(token_revert.storage.len(), slots, "{what}: the token's slot reverts");
    assert_ne!(Ok(root), bundle_root(&BundleState::default()), "{what}: a root over something");
}

/// Test 14: `bundle` unwound through its reverts is the parent: every
/// account it changed is back at the parent's info (or left the bundle),
/// and every slot it changed at the parent's value.
fn assert_unwinds_to_parent(what: &str, bundle: &BundleState, pre: fn() -> CacheDB<EmptyDB>) {
    let parent = pre();
    let before = bundle.clone();
    let mut reverted = bundle.clone();
    // The sizes `revert_latest` takes from, as the merged bundles count
    // them: as reth's accumulator does, so the unwind does not underflow.
    assert_eq!(
        reverted.reverts_size,
        reverted.reverts.iter().flatten().map(|(_, r)| r.size_hint()).sum::<usize>(),
        "{what}: the reverts' size"
    );
    assert!(reverted.revert_latest(), "{what}: a revert to apply");
    let mut slots = 0;
    for (address, changed) in &before.state {
        let Some(now) = reverted.state.get(address) else { continue };
        let want = parent.cache.accounts.get(address).cloned().flatten();
        let have = now.info.clone();
        let key = |i: Option<AccountInfo>| i.map(|i| (i.balance, i.nonce, i.code_hash));
        assert!(
            key(have.clone()) == key(want.clone()) || (have.is_none() && want.as_ref().is_none_or(|w| w.is_empty())),
            "{what}: {address} unwound to {have:?}, the parent has {want:?}"
        );
        for slot in changed.storage.keys() {
            let want = parent.cache.storage.get(address).and_then(|s| s.slots.get(slot)).copied().unwrap_or_default();
            assert_eq!(now.storage_slot(*slot).unwrap_or_default(), want, "{what}: {address} slot {slot:#x}");
            slots += 1;
        }
    }
    assert!(slots > 0, "{what}: no slot was unwound");
}

/// Tests 4 and 13 (and 14): the token in five batches on disjoint slots.
/// Every path unites its slots and slot reverts -- the shard fold used to
/// keep only the first batch's -- and the block equals the serial
/// execution's, bundle, reverts, receipts, gas and root, whatever the fold
/// mode and however many ranges (one fold task or sixteen). Unwound through
/// its reverts, it is the parent.
#[test]
fn the_token_in_many_batches_unites_its_slots_and_equals_serial() {
    let batches = contract_batches();
    let serial = plain(&flat(&batches), contract_parent);
    assert!(serial.result.receipts.iter().all(|r| r.success), "every transaction succeeds");
    // Six holders credited, five senders debited.
    let slots = 11;
    let mut dumps = Vec::new();
    for (what, run) in contract_runs(&batches) {
        let run = run.unwrap_or_else(|err| panic!("{what}: refused: {err:?}"));
        assert_contract_serial(&what, &run, &serial, slots);
        assert_unwinds_to_parent(&what, &run.state, contract_parent);
        let reverts: Vec<_> = revert_list(&run.state)
            .into_iter()
            .map(|(address, revert)| {
                let mut slots: Vec<_> = revert.storage.iter().map(|(k, v)| (*k, format!("{v:?}"))).collect();
                slots.sort_unstable();
                (address, format!("{:?} {:?} {}", revert.account, revert.previous_status, revert.wipe_storage), slots)
            })
            .collect();
        dumps.push((what, format!("{:?}", (sorted_state(&run.state), reverts))));
    }
    let (first, dump) = &dumps[0];
    for (what, other) in &dumps[1..] {
        assert_eq!(other, dump, "{what} against {first}: the same dump");
    }
}

/// One account of [`sorted_state`]: its address, its info, original and
/// status printed, and its slots (key, original, present) in key order.
type SortedAccount = (Address, String, Vec<(U256, U256, U256)>);

/// The state of a bundle in address order, its slots in slot order.
fn sorted_state(bundle: &BundleState) -> Vec<SortedAccount> {
    let mut list: Vec<_> = bundle
        .state
        .iter()
        .map(|(address, account)| {
            let mut slots: Vec<_> =
                account.storage.iter().map(|(k, v)| (*k, v.previous_or_original_value, v.present_value)).collect();
            slots.sort_unstable();
            (*address, format!("{:?} {:?} {:?}", account.info, account.original_info, account.status), slots)
        })
        .collect();
    list.sort_by_key(|(address, _, _)| *address);
    list
}

/// `bundles` frozen in the output shards of `mode` merging storage: the
/// fold's refusal.
fn contract_fold_refusal(bundles: Vec<BundleState>, mode: FoldMode) -> Option<FoldRefused> {
    let output = contract_output(mode, 4);
    for bundle in bundles {
        output.add(bundle);
    }
    output.freeze().refused()
}

/// Tests 1 and 3: two batches crediting one holder's slot, zero in the
/// parent (the partition forced apart): every path refuses the slot, in
/// either order -- the graft's merge and the shard fold in every mode.
/// Placed in one batch (what a key on the slot would do), the two credits
/// run in order there, the first paying the slot's set and the second its
/// reset, and the block equals the serial execution's on every path.
#[test]
fn two_batches_writing_one_slot_are_refused_and_one_batch_equals_serial() {
    let slot = balance_slot(token_holder(9));
    let apart = || vec![vec![erc20(34, 0, token_holder(9), 5)], vec![erc20(35, 0, token_holder(9), 7)]];
    for reversed in [false, true] {
        let ordered = || {
            let mut batches = apart();
            if reversed {
                batches.reverse();
            }
            batches
        };
        let (results, bundles) = contract_parts(&ordered());
        assert!(
            matches!(contract_grafted(bundles, results), Err(Refused::Fold(FoldRefused::DuplicateSlot(a, s))) if a == token() && s == slot),
            "the graft, reversed {reversed}"
        );
        for mode in FoldMode::ALL {
            let (_, bundles) = contract_parts(&ordered());
            assert_eq!(
                contract_fold_refusal(bundles, mode),
                Some(FoldRefused::DuplicateSlot(token(), slot)),
                "{mode:?}, reversed {reversed}"
            );
        }
    }
    let together = vec![vec![erc20(34, 0, token_holder(9), 5), erc20(35, 0, token_holder(9), 7)], vec![erc20(36, 0, token_holder(3), 8)]];
    let serial = plain(&flat(&together), contract_parent);
    let gas: Vec<u64> = serial.result.receipts.iter().map(|r| r.cumulative_gas_used).collect();
    assert!(gas[0] > gas[1] - gas[0], "the first credit sets the slot, the second resets it: {gas:?}");
    // Two holders credited, three senders debited.
    for (what, run) in contract_runs(&together) {
        let run = run.unwrap_or_else(|err| panic!("{what}: refused: {err:?}"));
        assert_contract_serial(&what, &run, &serial, 5);
    }
}

/// Test 9: a creation, a creation with storage and a contract destroyed in
/// the transaction that created it, in a batch that models storage: the
/// batch state still refuses each (`Unsupported`), so none reaches the graft
/// or the shards.
#[test]
fn creation_and_destruction_stay_unsupported_with_storage_modelled() {
    let create = |from: u64, input: &'static [u8]| {
        let tx = alloy_consensus::TxEip1559 {
            chain_id: 1,
            nonce: 0,
            gas_limit: 100_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 3,
            to: alloy_primitives::TxKind::Create,
            input: alloy_primitives::Bytes::from_static(input),
            ..Default::default()
        };
        let signed = alloy_consensus::Signed::new_unchecked(
            tx,
            alloy_primitives::Signature::test_signature(),
            B256::left_padding_from(&(from * 1000 + 999).to_be_bytes()),
        );
        Recovered::new_unchecked(N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::from(signed)), addr(from))
    };
    for (input, what) in [
        (&[0x60u8, 0x00, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3][..], "a deployment"),
        (&[0x60, 0x01, 0x60, 0x00, 0x55, 0x60, 0x00, 0x60, 0x00, 0xf3][..], "a creation that stores"),
        (&[0x60, 0x00, 0xff][..], "a creation that destroys itself"),
    ] {
        let batch = [erc20(34, 0, token_holder(0), 5), create(36, input)];
        assert!(try_contract_batch(&batch, contract_parent).is_err(), "{what} is modelled");
    }
}

/// Test 10: the token's info changed by two batches (its nonce moved in
/// both: two debits), or loaded by them at different originals: refused by
/// the graft and by the shard fold in every mode, with storage merged.
#[test]
fn the_tokens_info_changed_by_two_batches_is_refused() {
    let bundles = || {
        let (_, bundles) = contract_parts(&[vec![erc20(34, 0, token_holder(0), 5)], vec![erc20(35, 0, token_holder(1), 7)]]);
        bundles
    };
    let debited = || {
        let mut bundles = bundles();
        for bundle in &mut bundles {
            let account = bundle.state.get_mut(&token()).expect("the token");
            if let Some(info) = account.info.as_mut() {
                info.nonce += 1;
            }
        }
        bundles
    };
    let moved = || {
        let mut bundles = bundles();
        let account = bundles[1].state.get_mut(&token()).expect("the token");
        if let Some(original) = account.original_info.as_mut() {
            original.balance += U256::from(1u64);
        }
        bundles
    };
    let graft = |bundles| crate::graft_fold::merge_batches_with(bundles, true).map(|_| ()).unwrap_err();
    assert_eq!(graft(debited()), FoldRefused::TwoDebits(token()));
    assert_eq!(graft(moved()), FoldRefused::Originals(token()));
    for mode in FoldMode::ALL {
        assert_eq!(contract_fold_refusal(debited(), mode), Some(FoldRefused::TwoDebits(token())), "{mode:?}");
        assert_eq!(contract_fold_refusal(moved(), mode), Some(FoldRefused::Originals(token())), "{mode:?}");
    }
}

/// With `N42_PARALLEL_CONTRACTS` off, storage is handled exactly as before
/// the knob: the batch state refuses an ERC-20 transfer, the graft's merge
/// refuses a batch bundle with storage (`Storage`), and the shard fold
/// neither refuses nor unites -- an account several batches wrote keeps the
/// first batch's slots only, in every mode (what the shards did before; no
/// batch state that does not model storage can give them any).
#[test]
fn with_the_knob_off_storage_is_handled_as_before() {
    let c = config();
    let mut evm = c.evm_with_env(contract_parent(), env());
    let t = erc20(34, 0, token_holder(0), 5).map(evm2::ethereum::TxEnvelope::from);
    let out = reth_evm::Evm::transact(&mut evm, &t).expect("the ERC-20 transfer executes");
    let mut state = BatchState::with_capacity(4).with_storage(false);
    assert_eq!(state.commit(&out.pending_state), Err(crate::batch_state::Unsupported(token())));

    let (_, bundles) = contract_parts(&contract_batches());
    assert_eq!(crate::graft_fold::merge_batches_with(bundles, false).map(|_| ()).unwrap_err(), FoldRefused::Storage(token()));

    for mode in FoldMode::ALL {
        let (_, bundles) = contract_parts(&contract_batches());
        let mut output = contract_output(mode, 4);
        output.set_parallel_contracts(false);
        // Which batch is first for the token depends on the mode (a
        // deferred shard enters later); one batch's slots are kept.
        let per_batch: Vec<usize> =
            bundles.iter().filter_map(|b| b.state.get(&token())).map(|account| account.storage.len()).collect();
        let united: usize = per_batch.iter().sum();
        for bundle in bundles {
            output.add(bundle);
        }
        let frozen = output.freeze();
        assert_eq!(frozen.refused(), None, "{mode:?}: no refusal, as before");
        let merged = frozen.merged(&BundleState::default());
        let kept = merged.state[&token()].storage.len();
        assert!(per_batch.contains(&kept) && kept < united, "{mode:?}: one batch's slots kept, as before: {kept} of {per_batch:?}");
    }
}

// ---- Step 2: the contract path through `execute_batches_keyed` ----------

use crate::parallel_contracts::{ContractPlan, ContractStats};

/// The plan of `txs`: each token `transfer` call's two slots from its
/// calldata, except at `mispredict`, whose keys are made up (slots nothing
/// touches): a call the keys place apart from what it really touches.
fn plan_of(txs: &[Recovered<N42TxEnvelope>], mispredict: &[usize]) -> ContractPlan {
    let slots = txs
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let input = alloy_consensus::Transaction::input(t.inner());
            crate::parallel_contracts::contract_slots(&t.signer(), input).map(|slots| {
                if mispredict.contains(&i) {
                    let made_up = 0xdead_0000u64 + 2 * i as u64;
                    [U256::from(made_up), U256::from(made_up + 1)]
                } else {
                    slots
                }
            })
        })
        .collect();
    ContractPlan { slots, cap: crate::parallel_contracts::DEFAULT_COMPONENT_CAP, bypass: crate::parallel_contracts::DEFAULT_BYPASS }
}

/// Twenty plain transfers from senders 10..=29 to one recipient: the
/// block's bulk, so that a lost suffix stays under the guard's tenth.
fn filler() -> Vec<Recovered<N42TxEnvelope>> {
    (10..30).map(|i| transfer(i, 0, addr(40), 1 + i)).collect()
}

/// A keyed block built: which candidates the batches executed (in block
/// order) and which went to the serial tail, the contract path's counts,
/// and the block after the serial tail and the finish.
struct Keyed {
    executed: Vec<usize>,
    skipped: Vec<usize>,
    serial_tail: Vec<usize>,
    stats: ContractStats,
    run: ContractRun,
}

/// `txs` through [`execute_batches_keyed`] with `plan` over `pre` in
/// `batches` batches, on a block that did not seal at the step's end: with
/// `shards` each batch's bundle in the output shards (merged back with the
/// split-off bundles, as payload.rs does for such a block), else the
/// graft's merge; the cache half over every merged account, the executed
/// receipts, the serial tail (the skipped candidates through the stock
/// executor, in order), the finish.
fn keyed(
    txs: &[Recovered<N42TxEnvelope>],
    plan: Option<&ContractPlan>,
    pre: fn() -> CacheDB<EmptyDB>,
    batches: usize,
    shards: Option<FoldMode>,
) -> Result<Keyed, Refused> {
    use alloy_consensus::Typed2718 as _;
    let keys: Vec<(Address, Address)> =
        txs.iter().map(|t| (t.signer(), alloy_consensus::Transaction::to(t.inner()).expect("a call"))).collect();
    let beneficiary = addr(BENEFICIARY);
    let c = config();
    let convert = |i: usize| txs[i].clone().map(evm2::ethereum::TxEnvelope::from);
    let output = shards.map(|mode| contract_output(mode, 4));
    let sink = |bundle: BundleState| {
        if let Some(output) = &output {
            output.add(bundle);
        }
    };
    let run = execute_batches_keyed(
        &c,
        &env(),
        &keys,
        None,
        &convert,
        &|| Some(pre()),
        None,
        beneficiary,
        Dispatch::LargestFirst(batches),
        shards.is_some().then_some(&sink as &(dyn Fn(BundleState) + Sync)),
        &[],
        None,
        None,
        plan,
    )?;
    let mut merged = run.merged;
    if let Some(output) = output {
        let frozen = output.freeze();
        if let Some(err) = frozen.refused() {
            return Err(Refused::Fold(err));
        }
        let mut whole = vec![frozen.merged(&BundleState::default())];
        whole.extend(run.split.iter().cloned());
        merged = crate::graft_fold::merge_batches_with(whole, true).map_err(Refused::Fold)?;
    }
    let executed: Vec<usize> = run.executed.iter().map(|e| e.index).collect();
    let w = withdrawals();
    let mut ex = c.block_executor_factory().create_executor(c.evm_with_env(pre(), env()), ctx(&w));
    let results = run.executed.into_iter().map(|e| {
        let tx_type = n42_tx_types::N42TxType::try_from(txs[e.index].ty()).expect("a type");
        (e.result, tx_type)
    });
    commit_run(&mut ex, results, merged, CacheScope::All)?;
    for &i in &run.skipped {
        ex.execute_transaction(txs[i].clone()).map_err(|error| Refused::Commit(error.to_string()))?;
    }
    let out = ex.finish().map_err(|error| Refused::Commit(error.to_string()))?;
    let run_out = ContractRun { state: out.state, receipts: out.result.receipts, gas_used: out.result.gas_used, view_root: None };
    Ok(Keyed { executed, skipped: run.skipped, serial_tail: run.serial_tail, stats: run.contracts, run: run_out })
}

/// The block in the order a keyed build gave it: the executed candidates,
/// then the serial tail.
fn keyed_order(txs: &[Recovered<N42TxEnvelope>], built: &Keyed) -> Vec<Recovered<N42TxEnvelope>> {
    built.executed.iter().chain(&built.skipped).map(|&i| txs[i].clone()).collect()
}

/// `built` equals the serial execution of its block over `pre`: receipts,
/// gas, state, reverts and the QMDB root, a root over something; and it
/// unwinds to the parent.
fn assert_keyed_serial(what: &str, txs: &[Recovered<N42TxEnvelope>], built: &Keyed, pre: fn() -> CacheDB<EmptyDB>) {
    let serial = plain(&keyed_order(txs, built), pre);
    let root = bundle_root(&serial.state).expect("the serial root");
    assert_eq!(built.run.receipts, serial.result.receipts, "{what}: receipts");
    assert_eq!(built.run.gas_used, serial.result.gas_used, "{what}: gas used");
    assert_eq!(sorted_state(&built.run.state), sorted_state(&serial.state), "{what}: state");
    assert_eq!(revert_list(&built.run.state), revert_list(&serial.state), "{what}: reverts");
    assert_eq!(bundle_root(&built.run.state), Ok(root), "{what}: the QMDB root");
    assert_ne!(Ok(root), bundle_root(&BundleState::default()), "{what}: a root over something");
    assert!(built.run.state.state.get(&token()).is_some_and(|a| !a.storage.is_empty()), "{what}: the token's slots changed");
    assert_unwinds_to_parent(what, &built.run.state, pre);
}

/// Every path a keyed block takes: the graft and the shards, v4 and index.
const KEYED_PATHS: [Option<FoldMode>; 3] = [None, Some(FoldMode::V4), Some(FoldMode::Index)];

/// Builds `txs` keyed with `mispredict` on every path and checks it against
/// serial; the counts, the same on every path, handed back with the serial
/// tail.
fn keyed_on_every_path(
    txs: &[Recovered<N42TxEnvelope>],
    mispredict: &[usize],
    pre: fn() -> CacheDB<EmptyDB>,
) -> (Vec<usize>, ContractStats) {
    let plan = plan_of(txs, mispredict);
    let mut seen: Option<(Vec<usize>, ContractStats)> = None;
    for path in KEYED_PATHS {
        let what = format!("{path:?}");
        let built = keyed(txs, Some(&plan), pre, 8, path).unwrap_or_else(|err| panic!("{what}: refused: {err:?}"));
        assert_keyed_serial(&what, txs, &built, pre);
        let got = (built.skipped.clone(), built.stats);
        if let Some(first) = &seen {
            assert_eq!(&got, first, "{what}: the same verdicts on every path");
        }
        seen = Some(got);
    }
    seen.expect("a path")
}

/// Test 2: a stale storage read across groups (the keys mispredicted, so
/// the union-find left them apart). (a) The lower index writes a slot the
/// higher reads: sender 34 credits sender 35's slot, then 35 spends from it
/// twice. (b) The lower reads a slot the higher writes: 35's zero-value
/// call reads its own slot (written back unchanged), then 34 credits it.
/// Either way the higher group loses its whole suffix to the serial tail,
/// which runs it over the batches' state (the cache half wrote the slot),
/// and the block equals serial.
#[test]
fn a_stale_storage_read_across_groups_loses_the_suffix_and_equals_serial() {
    let mut a = vec![erc20(34, 0, addr(35), 5), erc20(35, 0, token_holder(1), 7), erc20(35, 1, token_holder(2), 8)];
    a.extend(filler());
    let (skipped, stats) = keyed_on_every_path(&a, &[1, 2], contract_parent);
    assert_eq!(skipped, vec![1, 2], "(a): 35's suffix to the serial tail");
    let built = keyed(&a, Some(&plan_of(&a, &[1, 2])), contract_parent, 8, None).expect("(a) builds");
    assert_eq!(built.serial_tail, vec![1, 2], "(a): a real conflict's lost suffix is the serial tail the builder runs");
    assert_eq!((stats.conflicts, stats.lost_suffix_txs, stats.serial_tail_txs, stats.guard_trips), (1, 2, 2, 0), "(a): {stats:?}");
    assert_eq!(stats.contract_txs_batched, 1, "(a): 34's call stays in the batches");

    let mut b = vec![erc20(35, 0, token_holder(1), 0), erc20(34, 0, addr(35), 5)];
    b.extend(filler());
    let (skipped, stats) = keyed_on_every_path(&b, &[1], contract_parent);
    assert_eq!(skipped, vec![1], "(b): 34's call to the serial tail");
    assert_eq!((stats.conflicts, stats.lost_suffix_txs, stats.contract_txs_batched), (1, 1, 1), "(b): {stats:?}");
}

/// Test 5: a contract call's storage write dropped from a frozen shard (the
/// token's slot removed after the freeze): the root over the view differs
/// from serial's.
#[test]
fn a_storage_write_dropped_after_the_freeze_is_caught_by_the_root() {
    let batches = contract_batches();
    let serial = plain(&flat(&batches), contract_parent);
    let root = bundle_root(&serial.state).expect("the serial root");
    for mode in [FoldMode::V4, FoldMode::Index] {
        let (results, bundles) = contract_parts(&batches);
        let run = contract_sharded_with(bundles, results, mode, 4, |frozen| {
            let owner = holder(frozen, &token());
            let mut maps = frozen.source_maps_mut_for_test();
            let account = maps[owner].get_mut(&token()).expect("held");
            let slot = *account.storage.keys().min().expect("a slot");
            account.storage.remove(&slot);
        })
        .expect("the shard path takes it");
        let view_root = run.view_root.expect("a view root");
        assert_ne!(view_root.as_ref().ok(), Some(&root), "{mode:?}: the root over the view");
    }
}

/// The parent with token holder 7 a unit short of the largest balance: a
/// credit to it overflows and the call reverts (after it wrote the
/// sender's slot, undone by the revert).
fn overflow_parent() -> CacheDB<EmptyDB> {
    let mut db = contract_parent();
    db.insert_account_storage(&token(), &balance_slot(token_holder(7)), &(U256::MAX - U256::from(1u64)));
    db
}

/// Test 6: a reverted call's reads count and its writes do not. 34's call
/// to holder 7 reverts, having written and lost 34's slot. (a) 35 then
/// credits 34's slot from another group: a conflict on the reverted call's
/// read, 35 loses. (b) 35's zero credit to 34 only reads 34's slot: two
/// reads, no conflict, nothing lost. Both equal serial (the reverted call's
/// receipt a failure).
#[test]
fn a_reverted_calls_reads_count_and_its_writes_do_not() {
    let mut a = vec![erc20(34, 0, token_holder(7), 5), erc20(35, 0, addr(34), 5)];
    a.extend(filler());
    let (skipped, stats) = keyed_on_every_path(&a, &[1], overflow_parent);
    assert_eq!(skipped, vec![1], "(a): the credit after the reverted read goes to the serial tail");
    assert_eq!((stats.conflicts, stats.lost_suffix_txs), (1, 1), "(a): {stats:?}");
    let serial = plain(&a, overflow_parent);
    assert!(!serial.result.receipts[0].success, "the call reverts");

    let mut b = vec![erc20(34, 0, token_holder(7), 5), erc20(35, 0, addr(34), 0), erc20(36, 0, token_holder(3), 4)];
    b.extend(filler());
    let (skipped, stats) = keyed_on_every_path(&b, &[1], overflow_parent);
    assert!(skipped.is_empty(), "(b): nothing lost: {skipped:?}");
    assert_eq!((stats.conflicts, stats.lost_suffix_txs, stats.contract_txs_batched), (0, 0, 3), "(b): {stats:?}");
}

/// A contract not on the allowlist at [`COUNTER`]: `slot0 += 1` whatever the
/// calldata (`PUSH0 SLOAD PUSH1 1 ADD PUSH0 SSTORE STOP`).
const COUNTER: u64 = 0xc0c0;

fn counter_parent() -> CacheDB<EmptyDB> {
    let mut db = contract_parent();
    let code = evm2::bytecode::Bytecode::new_raw(alloy_primitives::Bytes::from_static(&[0x5f, 0x54, 0x60, 0x01, 0x01, 0x5f, 0x55, 0x00]));
    db.insert_account_info(&addr(COUNTER), AccountInfo { nonce: 1, ..AccountInfo::default().with_code(code) });
    db
}

/// A transfer-shaped call to the counter: its keys name the two holders'
/// slots, never the slot it writes.
fn counter_call(from: u64, nonce: u64, recipient: Address) -> Recovered<N42TxEnvelope> {
    let mut input = vec![0xa9, 0x05, 0x9c, 0xbb];
    input.extend_from_slice(B256::left_padding_from(recipient.as_slice()).as_slice());
    input.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
    tx(from, nonce, addr(COUNTER), 0, 60_000, alloy_primitives::Bytes::from(input))
}

/// Test 7: a mispredicted key. (a) The calldata's recipient is not the slot
/// the call touches (made-up keys): 34 and 35 both pay holder 4, a slot zero
/// in the parent; 35 loses and the serial tail pays the reset after the
/// set, as serial does. (b) Code not on the allowlist, keyed anyway: two
/// counter calls whose keys never name slot 0 both write it; the second
/// loses. Validation catches both; the blocks equal serial.
#[test]
fn a_mispredicted_key_is_caught_by_validation() {
    let mut a = vec![erc20(34, 0, token_holder(4), 5), erc20(35, 0, token_holder(4), 6)];
    a.extend(filler());
    let (skipped, stats) = keyed_on_every_path(&a, &[1], contract_parent);
    assert_eq!(skipped, vec![1], "(a)");
    assert_eq!((stats.conflicts, stats.lost_suffix_txs), (1, 1), "(a): {stats:?}");

    let mut b = vec![counter_call(34, 0, token_holder(5)), counter_call(35, 0, token_holder(6)), erc20(36, 0, token_holder(3), 4)];
    b.extend(filler());
    let plan = plan_of(&b, &[]);
    for path in KEYED_PATHS {
        let what = format!("(b) {path:?}");
        let built = keyed(&b, Some(&plan), counter_parent, 8, path).unwrap_or_else(|err| panic!("{what}: refused: {err:?}"));
        assert_eq!(built.skipped, vec![1], "{what}");
        assert_eq!((built.stats.conflicts, built.stats.lost_suffix_txs), (1, 1), "{what}: {:?}", built.stats);
        assert_keyed_serial(&what, &b, &built, counter_parent);
        let counter = built.run.state.state.get(&addr(COUNTER)).expect("the counter changed");
        assert_eq!(counter.storage.get(&U256::ZERO).map(|s| s.present_value), Some(U256::from(2u64)), "{what}: two increments");
    }
}

/// Test 8: a sender's own token slot credited by another group: 34 spends
/// from its slot, then 35 (keys made up) credits it. 35 loses; the serial
/// tail credits the slot 34 left.
#[test]
fn a_senders_own_slot_credited_by_another_group_is_caught() {
    let mut txs = vec![erc20(34, 0, token_holder(1), 3), erc20(35, 0, addr(34), 5)];
    txs.extend(filler());
    let (skipped, stats) = keyed_on_every_path(&txs, &[1], contract_parent);
    assert_eq!(skipped, vec![1]);
    assert_eq!((stats.conflicts, stats.lost_suffix_txs, stats.contract_txs_batched), (1, 1, 1), "{stats:?}");
}

/// The parent as a second batch of sender 34 reads it: its nonce past its
/// first call, its ether and its token slot the parent's (the first batch's
/// debit missing).
fn stale_contract_parent() -> CacheDB<EmptyDB> {
    let mut db = contract_parent();
    db.insert_account_info(&addr(34), AccountInfo { balance: U256::from(FUND), nonce: 1, ..Default::default() });
    db
}

/// Test 11: fault 3b with storage modelled -- one sender's two calls in two
/// batches, the second over a parent without the first's debit: every fold
/// mode and the graft refuse it (two originals of the sender, or the
/// sender's slot written by both).
#[test]
fn a_stale_contract_sender_across_batches_is_refused_with_storage() {
    let both = || {
        let first = try_contract_batch(&[erc20(34, 0, token_holder(0), 5)], contract_parent).expect("modelled");
        let second = try_contract_batch(&[erc20(34, 1, token_holder(1), 6)], stale_contract_parent).expect("modelled");
        parts(vec![first, second])
    };
    let (results, bundles) = both();
    assert!(matches!(contract_grafted(bundles, results), Err(Refused::Fold(_))), "the graft refuses");
    for mode in FoldMode::ALL {
        for reversed in [false, true] {
            let (_, mut bundles) = both();
            if reversed {
                bundles.reverse();
            }
            let refused = contract_fold_refusal(bundles, mode);
            assert!(
                matches!(refused, Some(FoldRefused::Originals(a)) if a == addr(34))
                    || matches!(refused, Some(FoldRefused::DuplicateSlot(a, _)) if a == token()),
                "{mode:?}, reversed {reversed}: {refused:?}"
            );
        }
    }
}

/// A block of many groups: the senders' calls in chains, credits to fresh
/// holders, a mispredicted call that conflicts, and the filler.
fn determinism_block() -> (Vec<Recovered<N42TxEnvelope>>, Vec<usize>) {
    let mut txs = Vec::new();
    for (k, sender) in [34u64, 36, 37, 38, 39].into_iter().enumerate() {
        for nonce in 0..3 {
            txs.push(erc20(sender, nonce, token_holder(10 + 3 * k as u64 + nonce), 1 + nonce));
        }
    }
    // 35 credits 36's slot, keys made up: a conflict with 36's chain.
    txs.push(erc20(35, 0, addr(36), 9));
    let mispredict = vec![txs.len() - 1];
    txs.extend(filler());
    (txs, mispredict)
}

/// Test 12 and the determinism check: the same block in 8, 32 and 64
/// batches (and 1 and 3) is byte-identical -- the executed set, the serial
/// tail, the counts, the state, reverts and receipts -- on the graft and
/// the shards, and equals serial.
#[test]
fn the_same_block_in_any_number_of_batches_is_byte_identical() {
    let (mut txs, mispredict) = determinism_block();
    // Sender 34's chain made a group of 10, over a cap of 6: its last four
    // go to the serial tail whatever the batch count.
    txs.extend((3..10).map(|n| erc20(34, n, token_holder(60 + n), 1)));
    let mut plan = plan_of(&txs, &mispredict);
    plan.cap = 6;
    for path in KEYED_PATHS {
        let mut dumps = Vec::new();
        for batches in [8, 32, 64, 1, 3] {
            let what = format!("{path:?} in {batches}");
            let built = keyed(&txs, Some(&plan), contract_parent, batches, path).unwrap_or_else(|err| panic!("{what}: {err:?}"));
            assert_keyed_serial(&what, &txs, &built, contract_parent);
            assert!(built.stats.conflicts > 0 && built.stats.contract_txs_batched > 0, "{what}: {:?}", built.stats);
            let over: Vec<usize> = (txs.len() - 4..txs.len()).collect();
            assert!(over.iter().all(|i| built.skipped.contains(i)), "{what}: the over-cap suffix in the serial tail: {:?}", built.skipped);
            let reverts: Vec<_> = revert_list(&built.run.state)
                .into_iter()
                .map(|(address, revert)| {
                    let mut slots: Vec<_> = revert.storage.iter().map(|(k, v)| (*k, format!("{v:?}"))).collect();
                    slots.sort_unstable();
                    (address, format!("{:?} {:?} {}", revert.account, revert.previous_status, revert.wipe_storage), slots)
                })
                .collect();
            let dump = format!(
                "{:?}",
                (&built.executed, &built.skipped, built.stats, sorted_state(&built.run.state), reverts, &built.run.receipts, built.run.gas_used)
            );
            dumps.push((what, dump));
        }
        let (first, dump) = &dumps[0];
        for (what, other) in &dumps[1..] {
            assert_eq!(other, dump, "{what} against {first}");
        }
    }
}

/// The guard: lost suffixes over a tenth of the step take every contract
/// call out of the batches (to the serial tail); the block equals serial.
#[test]
fn lost_suffixes_over_a_tenth_trip_the_guard() {
    let txs = vec![erc20(34, 0, addr(35), 5), erc20(35, 0, token_holder(1), 7), erc20(36, 0, token_holder(2), 1), transfer(10, 0, addr(40), 1)];
    let plan = plan_of(&txs, &[1]);
    for path in KEYED_PATHS {
        let what = format!("{path:?}");
        let built = keyed(&txs, Some(&plan), contract_parent, 8, path).unwrap_or_else(|err| panic!("{what}: {err:?}"));
        assert_eq!(built.stats.guard_trips, 1, "{what}: {:?}", built.stats);
        assert_eq!(built.skipped, vec![0, 1, 2], "{what}");
        assert_eq!(built.stats.contract_txs_batched, 0, "{what}");
        assert_keyed_serial(&what, &txs, &built, contract_parent);
    }
}

/// A group over the cap goes to the serial tail whole; the block equals
/// serial.
#[test]
fn a_group_over_the_cap_goes_to_the_serial_tail_whole() {
    // Sender 34's chain of 12 calls in a block of 14, a cap of 8.
    let mut txs: Vec<_> = (0..12).map(|n| erc20(34, n, token_holder(20 + n), 1)).collect();
    txs.push(erc20(36, 0, token_holder(2), 1));
    txs.push(transfer(10, 0, addr(40), 1));
    let mut plan = plan_of(&txs, &[]);
    plan.cap = 8;
    // The group is 12 of 14 candidates: over the default contention bypass,
    // which is not what this test is about (see
    // `the_contention_bypass_refuses_a_step_that_is_mostly_one_component_and_only_then`).
    plan.bypass = 1.0;
    let built = keyed(&txs, Some(&plan), contract_parent, 8, None).expect("the batches run");
    assert_eq!(built.skipped, (0..12).collect::<Vec<_>>());
    assert_eq!((built.stats.serial_tail_txs, built.stats.contract_txs_batched), (12, 1), "{:?}", built.stats);
    assert_keyed_serial("cap", &txs, &built, contract_parent);
}

/// Knob off, byte for byte: a block of transfers only takes the transfer
/// path whether or not a plan is given (a plan with no call is none), in
/// any number of batches; the executed set, the merge and the block equal
/// [`execute_batches_into`]'s.
#[test]
fn a_transfer_only_build_is_byte_identical_with_or_without_a_plan() {
    let txs = block();
    let empty = plan_of(&txs, &[]);
    assert!(!empty.any(), "no call in the transfer block");
    let dump = |b: &Keyed| format!("{:?}", (&b.executed, &b.skipped, b.stats, sorted_state(&b.run.state), revert_list(&b.run.state), &b.run.receipts));
    for batches in [1, 3, 8] {
        let without = keyed(&txs, None, parent, batches, None).expect("the transfer path");
        let with = keyed(&txs, Some(&empty), parent, batches, None).expect("the transfer path");
        assert_eq!(dump(&with), dump(&without), "{batches} batches");
        assert_eq!(without.stats, ContractStats::default());
    }
}

/// PCF contention legs (the W2 set with 64 recipients): every call credits
/// a recipient another call of the block credits, so the union-find makes
/// one component of the whole block and the cap keeps its first `cap`
/// calls. The rest is the serial tail -- named apart from the refusals
/// (`ParallelRun::serial_tail`) so the builder runs it in this block rather
/// than giving it back -- and the capped prefix stays in the batches: the
/// calls do not all go serial. Six senders, three calls each, alternately
/// to two recipients; cap 6. The block equals serial on every path.
#[test]
fn a_contended_component_over_the_cap_goes_to_the_serial_tail_whole_and_the_rest_stays_parallel() {
    let mut txs: Vec<Recovered<N42TxEnvelope>> = Vec::new();
    for nonce in 0..3u64 {
        for (k, &sender) in CONTRACT_SENDERS.iter().enumerate() {
            txs.push(erc20(sender, nonce, token_holder(1 + (k as u64 + nonce) % 2), 1 + nonce));
        }
    }
    let contracts = txs.len();
    txs.extend(filler());
    let mut plan = plan_of(&txs, &[]);
    plan.cap = 6;
    for path in KEYED_PATHS {
        let what = format!("{path:?}");
        let built = keyed(&txs, Some(&plan), contract_parent, 8, path).unwrap_or_else(|err| panic!("{what}: refused: {err:?}"));
        assert_keyed_serial(&what, &txs, &built, contract_parent);
        let component: Vec<usize> = (0..contracts).collect();
        assert_eq!(built.serial_tail, component, "{what}: the over-cap component is the serial tail, whole");
        assert_eq!(built.skipped, component, "{what}: nothing refused besides it");
        assert_eq!(built.stats.contract_txs_batched, 0, "{what}: no prefix of it runs in the batches");
        assert_eq!(built.executed, (contracts..txs.len()).collect::<Vec<_>>(), "{what}: the conflict-free rest runs in the batches");
        assert_eq!((built.stats.conflicts, built.stats.guard_trips), (0, 0), "{what}: {:?}", built.stats);
        assert_eq!(built.stats.serial_tail_txs, contracts, "{what}");
    }
}

/// The contention block of the cap test: six senders, three calls each,
/// alternately to two recipients -- one component of 18 calls -- then
/// `filler` plain transfers from separate senders.
fn contended_block(filler_count: usize) -> Vec<Recovered<N42TxEnvelope>> {
    let mut txs: Vec<Recovered<N42TxEnvelope>> = Vec::new();
    for nonce in 0..3u64 {
        for (k, &sender) in CONTRACT_SENDERS.iter().enumerate() {
            txs.push(erc20(sender, nonce, token_holder(1 + (k as u64 + nonce) % 2), 1 + nonce));
        }
    }
    txs.extend(filler().into_iter().take(filler_count));
    txs
}

/// The contention bypass (`N42_PARALLEL_CONTRACTS_BYPASS`, plan.bypass),
/// both sides of the line. Over it the step refuses as `Contended` (the
/// builder then runs the plain serial path, which is serial by
/// construction; the block is checked to execute serially). Under it -- a
/// lower share, or a bypass of 1 -- the contract path runs and the block
/// equals serial on every path.
#[test]
fn the_contention_bypass_refuses_a_step_that_is_mostly_one_component_and_only_then() {
    // 18 calls in one component of 22 candidates: 0.82 > 0.75.
    let over = contended_block(4);
    let mut plan = plan_of(&over, &[]);
    assert_eq!(plan.bypass, crate::parallel_contracts::DEFAULT_BYPASS);
    match keyed(&over, Some(&plan), contract_parent, 8, None) {
        Err(Refused::NotParallel(crate::parallel_common::NotParallel::Contended { candidates, largest, overflow })) => {
            assert_eq!((candidates, largest, overflow), (22, 18, 0));
        }
        other => panic!("over the line: expected Contended, got {:?}", other.map(|k| (k.executed, k.skipped))),
    }
    let serial = plain(&over, contract_parent);
    assert_eq!(serial.result.receipts.len(), over.len(), "the bypassed block executes serially, whole");
    assert!(serial.result.receipts.iter().all(|r| r.success), "every call and transfer succeeds serially");
    // The same block with the cap at 6: the whole component of 18 of 22 overflows.
    plan.cap = 6;
    assert!(matches!(
        keyed(&over, Some(&plan), contract_parent, 8, None),
        Err(Refused::NotParallel(crate::parallel_common::NotParallel::Contended { overflow: 18, largest: 18, .. }))
    ));
    // A bypass of 1 never bypasses: the contract path runs, equal to serial.
    plan.cap = crate::parallel_contracts::DEFAULT_COMPONENT_CAP;
    plan.bypass = 1.0;
    for path in KEYED_PATHS {
        let built = keyed(&over, Some(&plan), contract_parent, 8, path).unwrap_or_else(|err| panic!("{path:?}: {err:?}"));
        assert_keyed_serial(&format!("bypass 1, {path:?}"), &over, &built, contract_parent);
        assert_eq!(built.stats.contract_txs_batched, 18);
    }
    // Under the line: 18 of 38 (0.47) stays on the contract path at 0.75 ...
    let under = contended_block(20);
    let plan = plan_of(&under, &[]);
    for path in KEYED_PATHS {
        let built = keyed(&under, Some(&plan), contract_parent, 8, path).unwrap_or_else(|err| panic!("{path:?}: {err:?}"));
        assert_keyed_serial(&format!("under, {path:?}"), &under, &built, contract_parent);
        assert_eq!(built.stats.contract_txs_batched, 18, "{path:?}");
    }
    // ... and is bypassed at 0.4.
    let mut low = plan_of(&under, &[]);
    low.bypass = 0.4;
    assert!(matches!(keyed(&under, Some(&low), contract_parent, 8, None), Err(Refused::NotParallel(crate::parallel_common::NotParallel::Contended { .. }))));
}
