// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The pool's gossiped transactions over a restart.

use super::*;
use crate::gossip_admission::tests::{limit_pool, local, transfer, LimitPool};
use crate::p1_admission::tests::key;
use reth_transaction_pool::TransactionOrigin;

/// Hashes of the pool's external transactions, sorted.
fn held(pool: &LimitPool) -> Vec<B256> {
    let all = pool.all_transactions();
    let mut held: Vec<B256> =
        all.pending.iter().chain(&all.queued).filter(|tx| tx.origin.is_external()).map(|tx| *tx.hash()).collect();
    held.sort_unstable();
    held
}

fn run(runtime: &reth_tasks::Runtime, pool: &LimitPool, file: &Path, every: Duration) {
    let (pool, file) = (pool.clone(), file.to_owned());
    runtime.spawn_critical_with_graceful_shutdown_signal("backup", move |shutdown| keep(shutdown, pool, file, every));
}

async fn stop(runtime: reth_tasks::Runtime) {
    tokio::task::spawn_blocking(move || runtime.graceful_shutdown()).await.expect("stops");
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not within 10 s: {what}");
}

/// Three senders, one of them with a gap, and a local transaction.
async fn filled() -> LimitPool {
    let pool = limit_pool(16_384);
    let mut raw = Vec::new();
    for (seed, nonces) in [(0x81, vec![0, 1, 2]), (0x82, vec![0]), (0x83, vec![4, 5])] {
        raw.extend(nonces.into_iter().map(|nonce| transfer(&key(seed), nonce)));
    }
    assert!(add_gossiped(&pool, raw).await.iter().all(Option::is_none));
    pool.add_transaction(TransactionOrigin::Local, local(&key(0x84), 0)).await.expect("admitted");
    assert_eq!(held(&pool).len(), 6);
    pool
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_saves_them_and_the_next_start_has_them_as_gossip() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join(FILE);
    let before = filled().await;
    let runtime = reth_tasks::Runtime::test();
    run(&runtime, &before, &file, Duration::from_secs(3_600));
    stop(runtime).await;

    let after = limit_pool(16_384);
    let runtime = reth_tasks::Runtime::test();
    run(&runtime, &after, &file, Duration::from_secs(3_600));
    until("loaded", || held(&after).len() == 6).await;
    assert_eq!(held(&after), held(&before));
    assert!(after.get_local_transactions().is_empty(), "the local ones are reth's to save");
    assert_eq!(after.all_transactions().queued.len(), 2, "behind the gap");
    stop(runtime).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn they_are_saved_without_a_stop_and_an_empty_pool_empties_the_file() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join(FILE);
    let pool = filled().await;
    let runtime = reth_tasks::Runtime::test();
    run(&runtime, &pool, &file, Duration::from_millis(50));
    until("saved", || read(&file).is_ok_and(|raw| raw.len() == 6)).await;
    assert!(add_gossiped(&pool, vec![transfer(&key(0x82), 1)]).await[0].is_none());
    until("the new one too", || read(&file).is_ok_and(|raw| raw.len() == 7)).await;
    pool.remove_transactions(held(&pool));
    until("none", || read(&file).is_ok_and(|raw| raw.is_empty())).await;
    stop(runtime).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_cannot_be_read_costs_the_transactions_and_no_more() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join(FILE);
    let good = alloy_rlp::encode(vec![transfer(&key(0x85), 0)]);
    let longer = [good.as_slice(), &[0]].concat();
    for bad in [&good[..good.len() - 1], &longer, b"", b"text"] {
        std::fs::write(&file, bad).expect("written");
        assert!(read(&file).is_err());
        let pool = limit_pool(16_384);
        let runtime = reth_tasks::Runtime::test();
        run(&runtime, &pool, &file, Duration::from_millis(50));
        until("written anew", || read(&file).is_ok_and(|raw| raw.is_empty())).await;
        assert!(held(&pool).is_empty());
        stop(runtime).await;
    }
    // One that is no transaction costs only itself.
    std::fs::write(&file, alloy_rlp::encode(vec![Bytes::from_static(&[2, 255]), transfer(&key(0x85), 0)])).expect("written");
    let pool = limit_pool(16_384);
    load(&pool, &file).await;
    assert_eq!(held(&pool).len(), 1);
    // Too long to be read at all.
    std::fs::File::create(&file).and_then(|made| made.set_len(MAX_FILE + 1)).expect("made");
    assert!(read(&file).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bound_leaves_out_the_last_and_no_nonce_between() {
    let pool = filled().await;
    let one = transfer(&key(0x81), 0).len();
    let (all, _) = external(&pool, MAX_BYTES);
    assert_eq!(all.len(), 6);
    let (some, _) = external(&pool, 4 * (one + 2));
    assert_eq!(some, all[..some.len()], "the first ones");
    assert_eq!(some.len(), 4, "those that can be mined now");
    assert!(external(&pool, 1).0.is_empty());
}
