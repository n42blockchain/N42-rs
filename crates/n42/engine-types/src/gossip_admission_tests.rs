// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Gossiped transactions against a reth pool: behind reth's own validator
//! for the fee cap, behind one that admits everything for the limits.

use super::*;
use crate::{
    n42_evm::N42EvmConfig,
    p1_admission::{
        tests::{key, AdmitAll},
        P1AdmissionValidator,
    },
    N42PooledTransaction,
};
use alloy_consensus::{SignableTransaction as _, TxEip1559};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{TxKind, B256, U256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use n42_header::N42ChainSpec;
use n42_tx_types::{N42Primitives, N42TxEnvelope};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_transaction_pool::{
    blobstore::InMemoryBlobStore, CoinbaseTipOrdering, Pool, PoolConfig, SubPoolLimit, TransactionPoolExt as _,
    TransactionValidationTaskExecutor,
};
use std::{collections::BTreeMap, sync::Arc};

const GWEI: u128 = 1_000_000_000;

/// A signed transfer with `tip` and `input`, and its raw bytes.
fn signed(from: &PrivateKeySigner, nonce: u64, max_fee: u128, tip: u128, input: usize) -> (N42TxEnvelope, Bytes) {
    let tx = TxEip1559 {
        chain_id: crate::p1_admission::tests::CHAIN,
        nonce,
        gas_limit: 21_000 + 64 * input as u64,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: tip,
        to: TxKind::Call(Address::repeat_byte(0x77)),
        value: U256::from(1u64),
        input: vec![1u8; input].into(),
        ..Default::default()
    };
    let signature = from.sign_hash_sync(&tx.signature_hash()).expect("signs");
    let tx = N42TxEnvelope::Eth(alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).into());
    let raw = tx.encoded_2718().into();
    (tx, raw)
}

pub(crate) fn transfer(from: &PrivateKeySigner, nonce: u64) -> Bytes {
    signed(from, nonce, 2 * GWEI, GWEI, 0).1
}

/// The same as a transaction submitted at this node's RPC enters the pool.
pub(crate) fn local(from: &PrivateKeySigner, nonce: u64) -> N42PooledTransaction {
    let raw = transfer(from, nonce);
    N42PooledTransaction::from_pooled(recover_raw_transaction(&raw).expect("decodes"))
}

pub(crate) type LimitPool =
    Pool<P1AdmissionValidator<AdmitAll>, CoinbaseTipOrdering<N42PooledTransaction>, InMemoryBlobStore>;

/// Profile 1's limits (`bin/n42`'s `pool_defaults`), with `pending` as the
/// pending pool's.
pub(crate) fn limit_pool(pending: usize) -> LimitPool {
    let limit = |max_txs| SubPoolLimit { max_txs, max_size: 64 << 20 };
    let config = PoolConfig {
        max_account_slots: 1_024,
        pending_limit: limit(pending),
        basefee_limit: limit(16_384),
        queued_limit: limit(16_384),
        ..Default::default()
    };
    let pool = Pool::new(
        P1AdmissionValidator::new(AdmitAll::default(), true),
        CoinbaseTipOrdering::default(),
        InMemoryBlobStore::default(),
        config,
    );
    pool.set_block_info(reth_transaction_pool::BlockInfo { block_gas_limit: 480_000_000, ..pool.block_info() });
    pool
}

/// The refusal counter by reason.
fn refused(snapshots: &Snapshotter) -> BTreeMap<String, u64> {
    snapshots
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, ..)| key.key().name() == METRIC_GOSSIP_REFUSED_TOTAL)
        .map(|(key, _, _, value)| {
            let reason = key.key().labels().find(|label| label.key() == "reason").expect("a reason").value().to_owned();
            let DebugValue::Counter(count) = value else { panic!("a counter") };
            (reason, count)
        })
        .collect()
}

fn pending_nonces<P: TransactionPool>(pool: &P, sender: Address) -> Vec<u64> {
    let mut nonces: Vec<u64> =
        pool.pending_transactions().iter().filter(|tx| tx.sender() == sender).map(|tx| tx.nonce()).collect();
    nonces.sort_unstable();
    nonces
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fee_over_the_cap_enters_by_gossip_and_not_by_rpc() {
    // reth's own validator with its default cap of 1 ETH, as `node.rs` builds it.
    let sender = key(0x71);
    let mut genesis = alloy_genesis::Genesis { gas_limit: 480_000_000, ..Default::default() };
    genesis.config.chain_id = crate::p1_admission::tests::CHAIN;
    let spec = reth_chainspec::ChainSpecBuilder::default()
        .chain(crate::p1_admission::tests::CHAIN.into())
        .genesis(genesis)
        .prague_activated()
        .build();
    let spec = Arc::new(N42ChainSpec::from(spec));
    let provider = MockEthProvider::<N42Primitives, _>::new().with_chain_spec((*spec).clone()).with_genesis_block();
    provider.add_account(sender.address(), ExtendedAccount::new(0, U256::from(100 * GWEI * GWEI)));
    let blobs = InMemoryBlobStore::default();
    let validator = TransactionValidationTaskExecutor::eth_builder(provider, N42EvmConfig::new(spec))
        .build_with_tasks::<N42PooledTransaction, _>(reth_tasks::Runtime::test(), blobs.clone())
        .map(|validator| P1AdmissionValidator::new(validator, true));
    let pool = Pool::new(validator, CoinbaseTipOrdering::default(), blobs, PoolConfig::default());

    // 21,000 gas at 100,000 gwei: 2.1 ETH.
    let (_, raw) = signed(&sender, 0, 100_000 * GWEI, GWEI, 0);
    let by_rpc = N42PooledTransaction::from_pooled(recover_raw_transaction(&raw).expect("decodes"));
    let err = pool.add_transaction(TransactionOrigin::Local, by_rpc).await.expect_err("over the cap");
    assert_eq!(refusal_reason(&err.kind), "fee_cap");
    assert!(EthApiError::from(err).to_string().contains("exceeds the configured cap"));
    assert_eq!(pool.len(), 0);

    assert_eq!(add_gossiped(&pool, vec![raw]).await, [None]);
    let held = pool.pending_transactions();
    assert_eq!(held.len(), 1);
    assert!(held[0].origin.is_external());
}

#[tokio::test]
async fn a_hundred_transactions_of_one_sender_are_offered_in_nonce_order() {
    let sender = key(0x71);
    let pool = limit_pool(16_384);
    // Two calls, the later nonces first: gossip keeps no order.
    let raw: Vec<Bytes> = (0..100).map(|nonce| transfer(&sender, nonce)).collect();
    assert!(add_gossiped(&pool, raw[40..].to_vec()).await.iter().all(Option::is_none));
    assert!(add_gossiped(&pool, raw[..40].to_vec()).await.iter().all(Option::is_none));
    let offered: Vec<u64> = pool.best_transactions().map(|tx| tx.nonce()).collect();
    assert_eq!(offered, (0..100).collect::<Vec<_>>());
}

#[tokio::test]
async fn one_past_the_senders_limit_is_refused_and_counted() {
    let recorder = DebuggingRecorder::new();
    let snapshots = recorder.snapshotter();
    let _recording = metrics::set_default_local_recorder(&recorder);
    let (sender, other) = (key(0x71), key(0x72));
    let pool = limit_pool(16_384);
    let raw: Vec<Bytes> = (0..1_025).map(|nonce| transfer(&sender, nonce)).collect();
    let answers = add_gossiped(&pool, raw).await;
    assert!(answers[..1_024].iter().all(Option::is_none));
    assert_eq!(answers[1_024].as_deref(), Some("txpool is full"), "eth_sendRawTransaction's text");
    assert_eq!(refused(&snapshots), BTreeMap::from([("sender_slots".to_owned(), 1)]));
    // Another sender is not concerned, and neither is this node's own RPC.
    assert_eq!(add_gossiped(&pool, vec![transfer(&other, 0)]).await, [None]);
    pool.add_transaction(TransactionOrigin::Local, local(&sender, 1_024)).await.expect("a local one has no limit");
}

#[tokio::test]
async fn a_full_pool_drops_external_ones_first_and_leaves_no_gap() {
    let recorder = DebuggingRecorder::new();
    let snapshots = recorder.snapshotter();
    let _recording = metrics::set_default_local_recorder(&recorder);
    let (own, a, b) = (key(0x71), key(0x72), key(0x73));
    let pool = limit_pool(30);
    let gossip: Vec<Bytes> = (0..15).flat_map(|nonce| [transfer(&a, nonce), transfer(&b, nonce)]).collect();
    assert!(add_gossiped(&pool, gossip).await.iter().all(Option::is_none));
    // Ten local ones at the same tip push out ten external ones.
    for nonce in 0..10 {
        pool.add_transaction(TransactionOrigin::Local, local(&own, nonce)).await.expect("a local one stays");
    }
    assert_eq!(pool.pool_size().pending, 30);
    assert_eq!(pending_nonces(&pool, own.address()), (0..10).collect::<Vec<_>>(), "every local one");
    let (left_a, left_b) = (pending_nonces(&pool, a.address()), pending_nonces(&pool, b.address()));
    assert_eq!(left_a.len() + left_b.len(), 20);
    for row in [&left_a, &left_b] {
        assert_eq!(*row, (0..row.len() as u64).collect::<Vec<_>>(), "a row is cut from its end only");
    }
    assert_eq!(pool.pool_size().queued, 0, "nothing waits behind a gap");
    // The next external one, at the same tip as everything held, is refused.
    let next = add_gossiped(&pool, vec![transfer(&key(0x74), 0)]).await;
    assert_eq!(next, [Some("txpool is full".to_owned())]);
    assert_eq!(refused(&snapshots), BTreeMap::from([("pool_full".to_owned(), 1)]));
}

#[tokio::test]
async fn the_answers_keep_the_order_and_a_known_transaction_is_no_refusal() {
    let recorder = DebuggingRecorder::new();
    let snapshots = recorder.snapshotter();
    let _recording = metrics::set_default_local_recorder(&recorder);
    let sender = key(0x71);
    let pool = limit_pool(16_384);
    let first = transfer(&sender, 0);
    assert_eq!(add_gossiped(&pool, vec![first.clone()]).await, [None]);
    let answers = add_gossiped(
        &pool,
        vec![Bytes::from_static(&[0x02, 0xff]), first, transfer(&sender, 1), Bytes::new()],
    )
    .await;
    assert!(answers[0].is_some());
    assert_eq!(answers[1].as_deref(), Some("already known"));
    assert_eq!(answers[2], None);
    assert!(answers[3].is_some());
    assert_eq!(refused(&snapshots), BTreeMap::from([("malformed".to_owned(), 2)]));
    assert!(add_gossiped(&pool, Vec::new()).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_local_transactions_are_saved_at_the_stop() {
    let (own, gossiped) = (key(0x71), key(0x72));
    let pool = limit_pool(16_384);
    pool.add_transaction(TransactionOrigin::Local, local(&own, 0)).await.expect("admitted");
    assert_eq!(add_gossiped(&pool, vec![transfer(&gossiped, 0)]).await, [None]);
    let dir = std::env::temp_dir().join(format!("n42-gossip-backup-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("a new directory");
    let file = dir.join("backup");
    let runtime = reth_tasks::Runtime::test();
    let config = reth_transaction_pool::maintain::LocalTransactionBackupConfig::with_local_txs_backup(file.clone());
    let task_pool = pool.clone();
    runtime.spawn_critical_with_graceful_shutdown_signal("backup", move |shutdown| {
        reth_transaction_pool::maintain::backup_local_transactions_task(shutdown, task_pool, config)
    });
    tokio::task::spawn_blocking(move || runtime.graceful_shutdown()).await.expect("stops");
    let saved = String::from_utf8_lossy(&std::fs::read(&file).expect("the backup")).to_lowercase();
    std::fs::remove_dir_all(&dir).expect("removed");
    let holds = |raw: Bytes| saved.contains(alloy_primitives::hex::encode(raw).as_str());
    assert!(holds(transfer(&own, 0)), "{saved}");
    assert!(!holds(transfer(&gossiped, 0)));
}

/// The memory of full sub-pools, measured in this process (run alone:
/// `--ignored --nocapture --test-threads 1`). `N42_POOL_FILL` picks what
/// fills them: `transfers`, or `inputs` for 128 KiB transactions up to the
/// 64 MiB.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement, not a check"]
async fn the_memory_of_a_full_pool() {
    fn rss_kib() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let line = status.lines().find(|line| line.starts_with("VmRSS:")).expect("VmRSS");
        line.split_whitespace().nth(1).and_then(|kib| kib.parse().ok()).expect("a number")
    }
    let inputs = std::env::var("N42_POOL_FILL").is_ok_and(|fill| fill == "inputs");
    let input = if inputs { 127 * 1024 } else { 0 };
    let per_pool = if inputs { 600 } else { 16_384 };
    let pool = limit_pool(16_384);
    // Base fee 10 gwei: a fee cap under it waits in the base-fee pool, a row
    // that starts at nonce 1 in the queued one.
    pool.set_block_info(reth_transaction_pool::BlockInfo { pending_basefee: 10 * GWEI as u64, ..pool.block_info() });
    // The threads and buffers of one call exist before the first reading.
    let _ = add_gossiped(&pool, vec![signed(&key(0x70), 0, 20 * GWEI, GWEI, input).1]).await;
    let mut before = rss_kib();
    println!("start: {before} KiB");
    for (name, max_fee, first) in [("pending", 20 * GWEI, 0u64), ("base fee", 5 * GWEI, 0), ("queued", 20 * GWEI, 1)] {
        // Only a sender's first can wait for the base fee; those behind it queue.
        let per_sender = if name == "base fee" { 1 } else if inputs { 100 } else { 1_024 };
        let mut left = per_pool;
        let mut place = 0u64;
        while left > 0 {
            let seed = B256::from(U256::from(0x1_0000u64 + place) + (U256::from(name.len()) << 64));
            let sender = PrivateKeySigner::from_bytes(&seed).expect("key");
            let count = left.min(per_sender) as u64;
            for nonces in (first..first + count).collect::<Vec<_>>().chunks(100) {
                let raw = nonces.iter().map(|nonce| signed(&sender, *nonce, max_fee, GWEI, input).1).collect();
                let _ = add_gossiped(&pool, raw).await;
            }
            left -= count as usize;
            place += 1;
        }
        let size = pool.pool_size();
        let after = rss_kib();
        println!(
            "{name} full: pending {} ({} KiB counted), base fee {} ({} KiB), queued {} ({} KiB); RSS +{} KiB, now {after}",
            size.pending, size.pending_size >> 10, size.basefee, size.basefee_size >> 10, size.queued, size.queued_size >> 10,
            after.saturating_sub(before),
        );
        before = after;
    }
}
