//! N42: the `AccountsHistory` index written beside the persistence loop (`N42_ACCOUNT_HISTORY_LAG`).
//!
//! A persisted batch then only hands over the addresses its blocks changed. Once enough blocks
//! have gathered, one job on its own threads writes each account's shard once for all of them.
//! The job covers blocks whose batch is already committed, so every entry it adds is a fact of
//! the database's own chain. How far the index is complete is the account-history gap marker,
//! moved by the next batch in its own MDBX transaction, after the job's writes are durable:
//! readers never trust an entry at or above the marker, and a job cut short is simply done again
//! (adding an entry twice changes nothing).
//!
//! The job reads, extends and writes shards, so nobody else may do the same meanwhile. Jobs start
//! only in `save_blocks`, under the MDBX write transaction; every other writer of the table
//! (unwind, pruner, pipeline stage) holds that transaction too and first waits for a running job
//! ([`RocksDBProvider::n42_wait_history_job`]).

use super::{rocksdb_nosync, RocksDBBatch, RocksDBProvider, RocksDBProviderInner};
use alloy_primitives::{Address, BlockNumber};
use itertools::Itertools;
use parking_lot::{Condvar, Mutex};
use rayon::prelude::*;
use reth_db_api::{
    models::{sharded_key::NUM_OF_INDICES_IN_SHARD, ShardedKey},
    tables, BlockNumberList,
};
use reth_storage_errors::provider::{ProviderError, ProviderResult};
use rocksdb::WriteOptions;
use std::{
    collections::BTreeMap,
    ops::RangeInclusive,
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::{Duration, Instant},
};

/// Below this many `(account, block)` entries a job is one partition.
const SMALL_JOB: usize = 8_192;

/// State shared by the persisted batches and the index job of one database.
#[derive(Default)]
pub(super) struct HistoryLag {
    state: Mutex<State>,
    idle: Condvar,
    /// Mirrors `State::running`, for the check every shard writer makes.
    running: AtomicBool,
    pool: OnceLock<Option<rayon::ThreadPool>>,
}

#[derive(Default)]
struct State {
    running: bool,
    /// The changed addresses of persisted blocks not yet indexed. A block without an entry is
    /// read from the changesets.
    held: BTreeMap<BlockNumber, Vec<Address>>,
    /// The last block a finished job indexed durably.
    done_through: Option<BlockNumber>,
    /// A failed job's error, for the next batch to fail with.
    failed: Option<ProviderError>,
}

/// What one index job did.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct HistoryJobStats {
    /// `(account, block)` entries.
    pub(crate) entries: usize,
    /// Accounts whose shards were read (and written, unless nothing was missing).
    pub(crate) accounts: usize,
    /// Blocks whose addresses came from the changesets and not from memory.
    pub(crate) from_changesets: usize,
    /// Gathering and sorting the addresses.
    pub(crate) sort: Duration,
    /// Reading, extending and writing the shards.
    pub(crate) write: Duration,
    /// Syncing the write-ahead log.
    pub(crate) sync: Duration,
}

/// Ends a job however it ends: a panic must not leave the waiters waiting.
struct Running(RocksDBProvider);

impl Drop for Running {
    fn drop(&mut self) {
        let lag = self.0.n42_lag();
        let mut state = lag.state.lock();
        if std::thread::panicking() && state.failed.is_none() {
            state.failed = Some(job_error("the account-history index job panicked"));
        }
        state.running = false;
        lag.running.store(false, Ordering::Release);
        lag.idle.notify_all();
    }
}

fn job_error(message: impl Into<String>) -> ProviderError {
    ProviderError::other(std::io::Error::other(message.into()))
}

impl RocksDBProvider {
    fn n42_lag(&self) -> &HistoryLag {
        match self.0.as_ref() {
            RocksDBProviderInner::ReadWrite { n42_lag, .. } |
            RocksDBProviderInner::Secondary { n42_lag, .. } => n42_lag,
        }
    }

    /// Waits until no index job runs. Every reader-and-rewriter of `AccountsHistory` shards calls
    /// it before its first read; without a job it is one atomic load.
    pub(crate) fn n42_wait_history_job(&self) {
        let lag = self.n42_lag();
        if lag.running.load(Ordering::Acquire) {
            let mut state = lag.state.lock();
            while state.running {
                lag.idle.wait(&mut state);
            }
        }
    }

    /// Waits for a running job and forgets what is held and what is done but not yet recorded:
    /// blocks are being unwound. The marker in the database stays the only record; what it does
    /// not cover is indexed again.
    pub(crate) fn n42_reset_history_lag(&self) {
        self.n42_wait_history_job();
        let mut state = self.n42_lag().state.lock();
        state.held.clear();
        state.done_through = None;
    }

    /// Keeps the changed addresses of the blocks from `first` on, up to `max` blocks in all.
    pub(crate) fn n42_hold_history(&self, first: BlockNumber, blocks: Vec<Vec<Address>>, max: usize) {
        let mut state = self.n42_lag().state.lock();
        for (number, addresses) in (first..).zip(blocks) {
            // A list left by a batch that never committed must not survive for this block.
            state.held.remove(&number);
            if state.held.len() < max {
                state.held.insert(number, addresses);
            }
        }
    }

    /// The last block a finished job indexed, and whether a job runs now. A failed job's error is
    /// returned once.
    pub(crate) fn n42_history_job_state(&self) -> ProviderResult<(Option<BlockNumber>, bool)> {
        let mut state = self.n42_lag().state.lock();
        match state.failed.take() {
            Some(err) => Err(err),
            None => Ok((state.done_through, state.running)),
        }
    }

    /// Indexes `blocks` on a thread of its own, unless a job runs already. All of them must be
    /// committed. Returns whether a job was started.
    pub(crate) fn n42_start_history_job(
        &self,
        blocks: RangeInclusive<BlockNumber>,
        changed: impl Fn(BlockNumber) -> ProviderResult<Vec<Address>> + Send + Sync + 'static,
        runs: bool,
        threads: usize,
    ) -> bool {
        {
            let lag = self.n42_lag();
            let mut state = lag.state.lock();
            if state.running {
                return false;
            }
            state.running = true;
            lag.running.store(true, Ordering::Release);
        }
        let running = Running(self.clone());
        std::thread::Builder::new()
            .name("n42-history-index".to_string())
            .spawn(move || {
                let provider = running.0.clone();
                if let Err(err) = provider.n42_index_history(blocks, &changed, runs, threads) {
                    tracing::error!(target: "providers::db", %err, "account-history index job failed");
                    provider.n42_lag().state.lock().failed = Some(err);
                }
                drop(provider);
                drop(running);
            })
            // A closure that was never run is dropped, and `Running` with it.
            .is_ok()
    }

    /// Adds the entries of `blocks` to the index and makes them durable, on the job's threads.
    pub(crate) fn n42_index_history(
        &self,
        blocks: RangeInclusive<BlockNumber>,
        changed: &(impl Fn(BlockNumber) -> ProviderResult<Vec<Address>> + Sync),
        runs: bool,
        threads: usize,
    ) -> ProviderResult<HistoryJobStats> {
        let (from, to) = (*blocks.start(), *blocks.end());
        let held = {
            let mut state = self.n42_lag().state.lock();
            // Lists below `from` are of no use any more.
            let mut held = state.held.split_off(&from);
            state.held = held.split_off(&to.saturating_add(1));
            held
        };
        let pool = self.n42_lag().pool.get_or_init(|| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|i| format!("n42-history-{i}"))
                .build()
                .ok()
        });
        let work = || self.n42_index_history_blocks(blocks.clone(), held, changed, runs);
        let stats = match pool {
            Some(pool) => pool.install(work),
            None => work(),
        }?;
        self.n42_lag().state.lock().done_through = Some(to);
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        tracing::info!(
            target: "providers::db",
            from,
            to,
            blocks = to - from + 1,
            entries = stats.entries,
            accounts = stats.accounts,
            from_changesets = stats.from_changesets,
            sort_ms = format_args!("{:.1}", ms(stats.sort)),
            write_ms = format_args!("{:.1}", ms(stats.write)),
            sync_ms = format_args!("{:.1}", ms(stats.sync)),
            "n42 account history index job"
        );
        Ok(stats)
    }

    fn n42_index_history_blocks(
        &self,
        blocks: RangeInclusive<BlockNumber>,
        mut held: BTreeMap<BlockNumber, Vec<Address>>,
        changed: &(impl Fn(BlockNumber) -> ProviderResult<Vec<Address>> + Sync),
        runs: bool,
    ) -> ProviderResult<HistoryJobStats> {
        let start = Instant::now();
        let sources: Vec<_> = blocks.map(|number| (number, held.remove(&number))).collect();
        let from_changesets = sources.iter().filter(|(_, addresses)| addresses.is_none()).count();
        let lists = sources
            .into_par_iter()
            .map(|(number, addresses)| {
                let mut addresses = match addresses {
                    Some(addresses) => addresses,
                    None => changed(number)?,
                };
                addresses.sort_unstable();
                addresses.dedup();
                Ok((number, addresses))
            })
            .collect::<ProviderResult<Vec<_>>>()?;
        let entries: usize = lists.iter().map(|(_, addresses)| addresses.len()).sum();
        let sort = start.elapsed();

        // By the address's first byte: each partition is one write batch in key order, small
        // enough not to hold up the persistence loop's own commit in RocksDB's write queue.
        let start = Instant::now();
        let accounts = if entries < SMALL_JOB {
            self.n42_index_history_partition(&lists, 0..=u8::MAX, runs)?
        } else {
            (0..=u8::MAX)
                .into_par_iter()
                .map(|byte| self.n42_index_history_partition(&lists, byte..=byte, runs))
                .try_reduce(|| 0, |a, b| Ok(a + b))?
        };
        let write = start.elapsed();

        let start = Instant::now();
        if !rocksdb_nosync() {
            self.0
                .db_rw()
                .flush_wal(true)
                .map_err(|err| job_error(format!("account-history index sync: {err}")))?;
        }
        Ok(HistoryJobStats { entries, accounts, from_changesets, sort, write, sync: start.elapsed() })
    }

    /// Writes the shards of the addresses whose first byte is in `first`; returns their number.
    fn n42_index_history_partition(
        &self,
        lists: &[(BlockNumber, Vec<Address>)],
        first: RangeInclusive<u8>,
        runs: bool,
    ) -> ProviderResult<usize> {
        let mut entries: Vec<(Address, BlockNumber)> = Vec::new();
        for (number, addresses) in lists {
            let from = addresses.partition_point(|address| address[0] < *first.start());
            let to = addresses.partition_point(|address| address[0] <= *first.end());
            entries.extend(addresses[from..to].iter().map(|address| (*address, *number)));
        }
        // One ascending run a block, which the stable sort merges.
        entries.sort();

        let mut accounts = 0;
        let mut indices = Vec::new();
        let mut batch = self.batch();
        for same in entries.chunk_by(|a, b| a.0 == b.0) {
            accounts += 1;
            indices.clear();
            indices.extend(same.iter().map(|(_, number)| *number));
            self.n42_add_history(&mut batch, same[0].0, &indices, runs)?;
        }
        if !batch.is_empty() {
            let mut options = WriteOptions::default();
            // Synced once, after the last partition.
            options.set_sync(false);
            self.0
                .db_rw()
                .write_opt(batch.into_inner(), &options)
                .map_err(|err| job_error(format!("account-history index write: {err}")))?;
        }
        Ok(accounts)
    }

    /// Adds `indices` (ascending) to the shards of `address`, whether or not some are there
    /// already. Rows come out as if every block had been appended in order.
    fn n42_add_history(
        &self,
        batch: &mut RocksDBBatch<'_>,
        address: Address,
        indices: &[BlockNumber],
        runs: bool,
    ) -> ProviderResult<()> {
        let Some(&lowest) = indices.first() else { return Ok(()) };
        let last_key = ShardedKey::new(address, u64::MAX);
        let mut list = self
            .get::<tables::AccountsHistory>(last_key.clone())?
            .unwrap_or_else(BlockNumberList::empty);

        if list.0.max().is_none_or(|max| max < lowest) {
            list.append(indices.iter().copied()).map_err(ProviderError::other)?;
        } else {
            // Entries at or above the first new one exist: a job that was cut short, or a writer
            // that went on above the gap. Join from the shard on that `lowest` belongs to.
            let before = list.len();
            let mut joined = false;
            if list.0.min().is_some_and(|min| min > lowest) {
                for (key, shard) in self.account_history_shards(address)? {
                    if key.highest_block_number != u64::MAX && key.highest_block_number >= lowest {
                        joined = true;
                        list.0 |= shard.0;
                        batch.delete::<tables::AccountsHistory>(key)?;
                    }
                }
            }
            list.0.extend(indices.iter().copied());
            if !joined && list.len() == before {
                return Ok(());
            }
            list = BlockNumberList::new_pre_sorted(list.iter());
        }

        if list.len() <= NUM_OF_INDICES_IN_SHARD as u64 {
            if runs {
                list.0.optimize();
            }
            return batch.put::<tables::AccountsHistory>(last_key, &list);
        }
        let chunks = list.iter().chunks(NUM_OF_INDICES_IN_SHARD);
        let mut chunks = chunks.into_iter().peekable();
        while let Some(chunk) = chunks.next() {
            let mut shard = BlockNumberList::new_pre_sorted(chunk);
            if runs {
                shard.0.optimize();
            }
            let highest = match chunks.peek() {
                Some(_) => shard.0.max().unwrap_or(u64::MAX),
                None => u64::MAX,
            };
            batch.put::<tables::AccountsHistory>(ShardedKey::new(address, highest), &shard)?;
        }
        Ok(())
    }
}

/// Timings at line G's shape: `cargo test --release -p reth-provider --lib n42_history_bench --
/// --ignored --nocapture --test-threads 1`.
#[cfg(test)]
mod n42_history_bench {
    use super::*;
    use crate::providers::rocksdb::RocksDBBuilder;
    use reth_db_api::models::StorageSettings;
    use reth_trie::bundle_state::PlainStateReverts;
    use rocksdb::WriteBatchWithTransaction;
    use tempfile::TempDir;

    const ACCOUNTS: u64 = 312_975;
    /// Blocks every shard holds at the start.
    const BEFORE: u64 = 1_000;
    const BLOCKS: u64 = 40;

    fn env(name: &str, default: u64) -> u64 {
        std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
    }

    fn mix(x: u64) -> u64 {
        let x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn address(k: u64) -> Address {
        let mut address = Address::ZERO;
        address[..8].copy_from_slice(&mix(k + 1).to_be_bytes());
        address[8..16].copy_from_slice(&mix(k + 7_777_777).to_be_bytes());
        address
    }

    /// 281,000 of 312,975 accounts change in a block, others each time.
    fn changes(k: u64, block: u64) -> bool {
        mix(k.wrapping_mul(1_000_003) ^ mix(block)) % 1_000 < 898
    }

    /// A database whose shards hold `BEFORE` blocks, stored as runs.
    fn seeded(root: &std::path::Path) -> (TempDir, RocksDBProvider) {
        let dir = TempDir::new_in(root).expect("dir");
        let provider = RocksDBBuilder::new(dir.path()).with_default_tables().build().expect("db");
        (0..ACCOUNTS).collect::<Vec<_>>().par_chunks(4_096).for_each(|accounts| {
            let mut batch = provider.batch();
            for k in accounts {
                let mut list = BlockNumberList::new_pre_sorted(
                    (0..=BEFORE).filter(|block| *block == 0 || changes(*k, *block)),
                );
                list.0.optimize();
                batch
                    .put::<tables::AccountsHistory>(ShardedKey::new(address(*k), u64::MAX), &list)
                    .expect("put");
            }
            batch.commit().expect("commit");
        });
        (dir, provider)
    }

    fn reverts() -> Vec<PlainStateReverts> {
        (BEFORE + 1..=BEFORE + BLOCKS)
            .into_par_iter()
            .map(|block| PlainStateReverts {
                accounts: vec![(0..ACCOUNTS)
                    .filter(|k| changes(*k, block))
                    .map(|k| (address(k), None))
                    .collect()],
                ..Default::default()
            })
            .collect()
    }

    fn lists(reverts: &[PlainStateReverts]) -> Vec<Vec<Address>> {
        reverts
            .par_iter()
            .map(|r| r.accounts.iter().flatten().map(|(address, _)| *address).collect())
            .collect()
    }

    fn ms(start: Instant) -> f64 {
        start.elapsed().as_secs_f64() * 1000.0
    }

    fn show(label: &str, mut values: Vec<f64>) {
        values.sort_by(f64::total_cmp);
        println!(
            "{label:<44} median {:>8.2}  min {:>8.2}  max {:>8.2}  ms a block, {} runs",
            values[values.len() / 2],
            values[0],
            values[values.len() - 1],
            values.len()
        );
    }

    #[test]
    #[ignore = "a timing at the bench's shape"]
    fn index_ways() {
        let root = std::env::var("TMPDIR").expect("TMPDIR on the disk the bench uses");
        let root = std::path::Path::new(&root);
        let rounds = env("N42_BENCH_ROUNDS", 3);
        let threads = env("N42_BENCH_THREADS", 8) as usize;
        let reverts = reverts();
        println!("{} entries a block", reverts[0].accounts[0].len());
        // As the node's storage pool.
        let storage = rayon::ThreadPoolBuilder::new().num_threads(16).build().expect("pool");
        let per_block = |v: f64| v / BLOCKS as f64;

        // Today: the same calls as `write_account_history`, phase by phase, and the commit.
        for every in [1usize, 17, 40] {
            let mut phases: [Vec<f64>; 5] = Default::default();
            for _ in 0..rounds {
                let (_dir, provider) = seeded(root);
                let mut sums = [0.0; 5];
                for (i, blocks) in reverts.chunks(every).enumerate() {
                    let first = BEFORE + 1 + (i * every) as u64;
                    let t = Instant::now();
                    let mut map: BTreeMap<Address, Vec<u64>> = BTreeMap::new();
                    for (i, reverts) in blocks.iter().enumerate() {
                        for (address, _) in reverts.accounts.iter().flatten() {
                            map.entry(*address).or_default().push(first + i as u64);
                        }
                    }
                    sums[0] += ms(t);
                    let t = Instant::now();
                    let puts = storage.install(|| {
                        map.into_par_iter()
                            .map(|(a, i)| provider.account_history_shards_to_put(a, i, true))
                            .collect::<ProviderResult<Vec<_>>>()
                            .expect("reads")
                    });
                    sums[1] += ms(t);
                    let t = Instant::now();
                    let mut batch = provider.batch();
                    for (key, shard) in puts.into_iter().flatten() {
                        batch.put::<tables::AccountsHistory>(key, &shard).expect("put");
                    }
                    let batch = batch.into_inner();
                    sums[2] += ms(t);
                    let t = Instant::now();
                    provider.commit_batches(vec![batch]).expect("commit");
                    sums[3] += ms(t);
                }
                sums[4] = sums[..4].iter().sum();
                for (phase, sum) in phases.iter_mut().zip(sums) {
                    phase.push(per_block(sum));
                }
            }
            for (name, values) in ["map", "reads", "batch", "commit", "ALL"].iter().zip(phases) {
                show(&format!("today, {every} blocks a batch: {name}"), values);
            }
        }

        // The whole of today's function, as a check on the split above.
        let mut whole = Vec::new();
        for _ in 0..rounds {
            let (_dir, provider) = seeded(root);
            let mut sum = 0.0;
            for (i, blocks) in reverts.chunks(17).enumerate() {
                let ctx = crate::providers::rocksdb::RocksDBWriteCtx {
                    first_block_number: BEFORE + 1 + i as u64 * 17,
                    prune_tx_lookup: None,
                    storage_settings: StorageSettings::v2(),
                    pending_batches: Default::default(),
                    write_account_history: true,
                    n42_hold_account_history: None,
                };
                let t = Instant::now();
                storage.install(|| provider.write_account_history(blocks, &ctx)).expect("write");
                sum += ms(t);
                let batches = std::mem::take(&mut *ctx.pending_batches.lock());
                provider.commit_batches(batches).expect("commit");
            }
            whole.push(per_block(sum));
        }
        show("today, 17 a batch: the function, no commit", whole);

        // The job beside the loop.
        for every in [10usize, 20, 40] {
            let (mut hold, mut sort, mut write, mut all) = (vec![], vec![], vec![], vec![]);
            for _ in 0..rounds {
                let (_dir, provider) = seeded(root);
                let mut sums = [0.0; 4];
                for (i, blocks) in reverts.chunks(every).enumerate() {
                    let first = BEFORE + 1 + (i * every) as u64;
                    let t = Instant::now();
                    let changed = storage.install(|| lists(blocks));
                    provider.n42_hold_history(first, changed, 1_000);
                    sums[0] += ms(t);
                    let t = Instant::now();
                    let stats = provider
                        .n42_index_history(
                            first..=first + blocks.len() as u64 - 1,
                            &|_| unreachable!("all blocks are held"),
                            true,
                            threads,
                        )
                        .expect("job");
                    sums[1] += stats.sort.as_secs_f64() * 1000.0;
                    sums[2] += stats.write.as_secs_f64() * 1000.0;
                    sums[3] += ms(t);
                }
                hold.push(per_block(sums[0]));
                sort.push(per_block(sums[1]));
                write.push(per_block(sums[2]));
                all.push(per_block(sums[3]));
            }
            show(&format!("job, {every} blocks, {threads} threads: in the batch"), hold);
            show(&format!("job, {every} blocks, {threads} threads: sort"), sort);
            show(&format!("job, {every} blocks, {threads} threads: shards"), write);
            show(&format!("job, {every} blocks, {threads} threads: whole job"), all);
        }

        // Append-only: a batch's run under a key of its own, nothing read. Writing only; the
        // reader's or a later merge's work comes on top.
        for every in [1usize, 17] {
            let mut all = Vec::new();
            for _ in 0..rounds {
                let (_dir, provider) = seeded(root);
                let mut sum = 0.0;
                for (i, blocks) in reverts.chunks(every).enumerate() {
                    let first = BEFORE + 1 + (i * every) as u64;
                    let changed = lists(blocks);
                    let t = Instant::now();
                    storage.install(|| {
                        let mut entries: Vec<(Address, u64)> = changed
                            .par_iter()
                            .enumerate()
                            .flat_map_iter(|(i, list)| {
                                list.iter().map(move |a| (*a, first + i as u64))
                            })
                            .collect();
                        entries.par_sort_unstable();
                        let mut batch: WriteBatchWithTransaction<true> = Default::default();
                        let cf = provider.get_cf_handle::<tables::AccountsHistory>().expect("cf");
                        for same in entries.chunk_by(|a, b| a.0 == b.0) {
                            use reth_db_api::table::{Compress, Encode};
                            let mut run =
                                BlockNumberList::new_pre_sorted(same.iter().map(|(_, n)| *n));
                            run.0.optimize();
                            let key = ShardedKey::new(same[0].0, first).encode();
                            batch.put_cf(cf, key, run.compress());
                        }
                        provider.commit_batches(vec![batch]).expect("commit");
                    });
                    sum += ms(t);
                }
                all.push(per_block(sum));
            }
            show(&format!("append only, {every} blocks a batch: ALL"), all);
        }
    }
}
