// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The pool's gossiped transactions over a restart (Profile 1).
//!
//! reth saves the local transactions when the node stops. The external ones,
//! which the fleet's gossip brings, have a file of their own ([`FILE`], in the
//! data directory): written every [`EVERY`] while they change and at the stop,
//! so that a node which ended without a stop has them too, up to that time. At
//! the start they go through the door they came by ([`add_gossiped`]), with
//! every check and limit of the pool; what is mined meanwhile is refused there.
//!
//! The file is a help and nothing depends on it: one that cannot be read or
//! written gives a warning, and the node goes on.
//! `--txpool.disable-transactions-backup` turns it off.

use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use alloy_eips::{eip2718::EIP4844_TX_TYPE_ID, Typed2718};
use alloy_primitives::{Bytes, B256};
use alloy_rlp::Decodable;
use reth_transaction_pool::TransactionPool;

use crate::gossip_admission::add_gossiped;

/// The file's name.
pub const FILE: &str = "txpool-gossiped-backup.rlp";

/// How often the file is written while the transactions change.
pub const EVERY: Duration = Duration::from_secs(60);

/// The most bytes of transactions that are saved.
const MAX_BYTES: usize = 32 << 20;

/// The longest file that is read: [`MAX_BYTES`] and the list's framing.
const MAX_FILE: u64 = 2 * MAX_BYTES as u64;

/// Transactions that go into the pool in one call.
const AT_ONCE: usize = 1_000;

/// What is saved: the external transactions, each sender's by rising nonce,
/// those that can be mined now first. The second is a mark of the set.
fn external<P: TransactionPool>(pool: &P, max_bytes: usize) -> (Vec<Bytes>, B256) {
    let all = pool.all_transactions();
    let (mut raw, mut mark, mut bytes) = (Vec::new(), B256::ZERO, 0);
    for mut part in [all.pending, all.queued] {
        part.retain(|tx| tx.origin.is_external() && !tx.transaction.is_type(EIP4844_TX_TYPE_ID));
        part.sort_unstable_by_key(|tx| (tx.sender(), tx.nonce()));
        for tx in part {
            let encoded = tx.encoded_2718_consensus();
            bytes += encoded.len();
            if bytes > max_bytes {
                return (raw, mark);
            }
            mark ^= *tx.hash();
            raw.push(encoded);
        }
    }
    (raw, mark)
}

/// Writes `raw` in place of the file; the old one stays whole until then.
fn write(file: &Path, raw: &Vec<Bytes>) -> std::io::Result<()> {
    let beside = file.with_extension("tmp");
    let mut out = std::fs::File::create(&beside)?;
    out.write_all(&alloy_rlp::encode(raw))?;
    out.sync_all()?;
    std::fs::rename(&beside, file)
}

/// The file's transactions, none where there is no file.
fn read(file: &Path) -> std::io::Result<Vec<Bytes>> {
    let bad = |what: String| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
    let long = match std::fs::metadata(file) {
        Ok(meta) => meta.len(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    if long > MAX_FILE {
        return Err(bad(format!("{long} bytes, more than {MAX_FILE}")));
    }
    let data = std::fs::read(file)?;
    let mut rest = data.as_slice();
    let raw = Vec::<Bytes>::decode(&mut rest).map_err(|err| bad(err.to_string()))?;
    if rest.is_empty() { Ok(raw) } else { Err(bad("bytes after the list".to_owned())) }
}

/// Puts the file's transactions into the pool.
async fn load<P: TransactionPool>(pool: &P, file: &Path) {
    let raw = match read(file) {
        Ok(raw) if raw.is_empty() => return,
        Ok(raw) => raw,
        Err(err) => {
            tracing::warn!(target: "txpool", file = %file.display(), %err, "the saved gossiped transactions cannot be read: the node starts without them");
            return;
        }
    };
    let (saved, mut taken) = (raw.len(), 0);
    for part in raw.chunks(AT_ONCE) {
        taken += add_gossiped(pool, part.to_vec()).await.iter().filter(|refused| refused.is_none()).count();
    }
    tracing::info!(target: "txpool", saved, taken, "gossiped transactions of the last run");
}

/// Saves the pool's gossiped transactions, unless they are those of `last`.
async fn save<P: TransactionPool + 'static>(pool: &P, file: &Path, last: &mut Option<B256>) {
    let (pool, file, before) = (pool.clone(), file.to_owned(), *last);
    let done = tokio::task::spawn_blocking(move || {
        let (raw, mark) = external(&pool, MAX_BYTES);
        if before == Some(mark) {
            return Ok(mark);
        }
        write(&file, &raw).map(|()| mark).map_err(|err| format!("{}: {err}", file.display()))
    })
    .await;
    match done {
        Ok(Ok(mark)) => *last = Some(mark),
        Ok(Err(err)) => tracing::warn!(target: "txpool", %err, "the gossiped transactions are not saved"),
        Err(err) => tracing::warn!(target: "txpool", %err, "the gossiped transactions are not saved"),
    }
}

/// Loads the file, then saves every `every` and at the stop.
pub async fn keep<P: TransactionPool + 'static>(
    shutdown: reth_tasks::shutdown::GracefulShutdown,
    pool: P,
    file: PathBuf,
    every: Duration,
) {
    load(&pool, &file).await;
    let mut last = None;
    let mut turns = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = std::pin::pin!(shutdown);
    let guard = loop {
        tokio::select! {
            guard = &mut shutdown => break guard,
            _ = turns.tick() => save(&pool, &file, &mut last).await,
        }
    };
    save(&pool, &file, &mut last).await;
    drop(guard);
}

#[cfg(test)]
#[path = "gossip_backup_tests.rs"]
mod tests;
