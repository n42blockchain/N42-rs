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
