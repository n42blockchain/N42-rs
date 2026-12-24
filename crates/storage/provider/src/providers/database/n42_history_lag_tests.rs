//! N42: tests of `N42_ACCOUNT_HISTORY_LAG`: every historical read is the one the index written
//! with its batch gives, with the index behind, across a shard's limit, after a crash at each
//! step, across unwinds, and after the catch-up.

use super::*;
use crate::providers::n42_persist::{ACCOUNT_HISTORY_GAP_KEY, ACCOUNT_HISTORY_LAG_KEY};
use reth_db_api::table::Compress;
use reth_storage_errors::provider::ProviderResult;

const KEYS: u64 = 12;

/// A small deterministic generator, so a failure names its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % below
    }
}

/// Spread over the first byte, so that several partitions have work.
fn key(k: u64) -> Address {
    let mut address = Address::with_last_byte(k as u8 + 1);
    address[0] = (k as u8).wrapping_mul(37);
    address
}

/// A chain and, per block, each account after it.
#[derive(Clone, Default)]
struct Model {
    blocks: Vec<ExecutedBlock>,
    after: Vec<Vec<Option<Account>>>,
}

impl Model {
    fn tip(&self) -> u64 {
        self.blocks.len() as u64
    }

    /// Appends `n` blocks. Account 0 changes in each, the last one hardly ever, some blocks
    /// change nothing.
    fn extend(&mut self, rng: &mut Rng, n: u64) {
        for _ in 0..n {
            let number = self.tip() + 1;
            let mut accounts =
                self.after.last().cloned().unwrap_or_else(|| vec![None; KEYS as usize]);
            let mut builder = BundleState::builder(number..=number);
            let empty = rng.next(12) == 0;
            for k in 0..KEYS {
                if empty || (k != 0 && rng.next(k * k + 1) != 0) {
                    continue
                }
                let before = accounts[k as usize].map(|account| AccountInfo {
                    nonce: account.nonce,
                    balance: account.balance,
                    ..Default::default()
                });
                let new = AccountInfo {
                    nonce: number,
                    balance: U256::from(rng.next(1 << 40)),
                    ..Default::default()
                };
                let storage: HashMap<U256, (U256, U256), FbBuildHasher<32>> = Default::default();
                accounts[k as usize] = Some(Account::from(new.clone()));
                builder = builder
                    .state_present_account_info(key(k), new)
                    .revert_account_info(number, key(k), Some(before))
                    .state_storage(key(k), storage);
            }
            let bundle = builder.build();
            let hashed =
                HashedPostState::from_bundle_state::<KeccakKeyHasher>(bundle.state()).into_sorted();
            let header = Header {
                number,
                parent_hash: self.blocks.last().map_or(B256::ZERO, |b| b.recovered_block().hash()),
                difficulty: U256::from(1),
                // Two chains differ in their hashes too.
                gas_limit: rng.next(1 << 30),
                ..Default::default()
            };
            let block = SealedBlock::<reth_ethereum_primitives::Block>::seal_parts(
                header,
                Default::default(),
            );
            self.blocks.push(ExecutedBlock::new(
                Arc::new(block.try_recover().expect("block recovers")),
                empty_output(bundle),
                SortedTrieData::new(Arc::new(hashed), Default::default()),
            ));
            self.after.push(accounts);
        }
    }

    fn truncate(&mut self, tip: u64) {
        self.blocks.truncate(tip as usize);
        self.after.truncate(tip as usize);
    }

    /// Account `k` at the start of block `q`.
    fn at(&self, k: u64, q: u64) -> Option<Account> {
        (q > 1).then(|| self.after[q as usize - 2][k as usize]).flatten()
    }
}

/// Restores the thread's switches however the test ends.
struct Switches;

impl Switches {
    /// `lag` blocks a job; `0` is the mode unset.
    fn lag(lag: u64) -> Self {
        n42_persist::set_account_history_lag_override(Some(lag));
        n42_persist::set_no_light_batches(true);
        Self
    }
}

impl Drop for Switches {
    fn drop(&mut self) {
        n42_persist::set_account_history_lag_override(None);
        n42_persist::set_no_light_batches(false);
    }
}

fn save(factory: &TestFactory, model: &Model, from: u64, to: u64) {
    save_batch(factory, &model.blocks, from, to);
}

fn info_at(factory: &TestFactory, k: u64, q: u64) -> ProviderResult<HistoryInfo> {
    factory.provider()?.account_history_info(key(k), q, None)
}

fn read_at(factory: &TestFactory, k: u64, q: u64) -> Option<Account> {
    let provider = factory.provider().expect("provider");
    match provider.account_history_info(key(k), q, None).expect("history") {
        HistoryInfo::NotYetWritten => None,
        HistoryInfo::InChangeset(block) => {
            provider.get_account_before_block(block, key(k)).expect("read").expect("row").info
        }
        HistoryInfo::InPlainState | HistoryInfo::MaybeInPlainState => {
            provider.tx_ref().get::<tables::HashedAccounts>(keccak256(key(k))).expect("latest")
        }
    }
}

/// Every read at blocks `queries` is the model's, and `lagging` resolves it as `today` does.
fn assert_reads(
    lagging: &TestFactory,
    today: Option<&TestFactory>,
    model: &Model,
    tip: u64,
    queries: impl Iterator<Item = u64>,
    label: &str,
) {
    for q in queries.filter(|q| (1..=tip).contains(q)) {
        for k in 0..KEYS {
            // The latest state is `tip`'s; the model may be longer.
            assert_eq!(read_at(lagging, k, q), model.at(k, q), "{label}: account {k} at {q}");
            if let Some(today) = today {
                assert_eq!(read_at(today, k, q), model.at(k, q), "{label}: today, account {k} at {q}");
                // The changesets do not tell "not written yet" from "written later": the value,
                // no account, is the same. Everything else resolves to the same block.
                let expected = info_at(today, k, q).expect("today");
                if expected != HistoryInfo::NotYetWritten {
                    let info = info_at(lagging, k, q).expect("lagging");
                    assert_eq!(info, expected, "{label}: account {k} at {q}");
                }
            }
        }
    }
}

/// The table's rows, values as stored.
fn rows(factory: &TestFactory) -> Vec<(Address, u64, Vec<u8>)> {
    let rocksdb = factory.rocksdb_provider();
    (0..KEYS)
        .flat_map(|k| {
            rocksdb
                .account_history_shards(key(k))
                .expect("shards")
                .into_iter()
                .map(|(key, list)| (key.key, key.highest_block_number, list.compress()))
        })
        .collect()
}

fn marker(factory: &TestFactory) -> Option<u64> {
    gap_marker(&checkpoints(factory))
}

fn wait(factory: &TestFactory) {
    factory.rocksdb_provider().n42_wait_history_job();
}

/// A restart, as far as the index is concerned: nothing kept in memory survives.
fn forget(factory: &TestFactory) {
    factory.rocksdb_provider().n42_reset_history_lag();
}

/// Persists the empty-load end of a chain with the mode unset until the index has caught up.
fn drain(factory: &TestFactory, today: &TestFactory, model: &mut Model, rng: &mut Rng) {
    let _switches = Switches::lag(0);
    for _ in 0..1_000 {
        if marker(factory).is_none() {
            break
        }
        let tip = model.tip();
        model.extend(rng, 1);
        save(factory, model, tip, tip + 1);
        save(today, model, tip, tip + 1);
    }
    assert_eq!(rows(factory), rows(today), "the same rows, byte for byte");
    assert_eq!(checkpoints(factory), checkpoints(today), "and no marker left");
}

#[test]
fn a_lagging_index_answers_every_read_like_one_written_with_its_batch() {
    for seed in 0..12 {
        let mut rng = Rng(seed);
        let mut model = Model::default();
        let (lagging, today) = (factory_with_genesis(), factory_with_genesis());
        let every = 1 + rng.next(9);
        let mut behind = false;
        let mut indexed = false;
        while model.tip() < 60 {
            let from = model.tip();
            let blocks = 1 + rng.next(7);
            model.extend(&mut rng, blocks);
            save(&today, &model, from, model.tip());
            {
                let _switches = Switches::lag(every);
                save(&lagging, &model, from, model.tip());
            }
            // Reads while the job may be running, and after it.
            let label = format!("seed {seed}, {every} blocks a job, tip {}", model.tip());
            assert_reads(&lagging, Some(&today), &model, model.tip(), 1..=model.tip(), &label);
            if rng.next(2) == 0 {
                wait(&lagging);
                assert_reads(&lagging, Some(&today), &model, model.tip(), 1..=model.tip(), &label);
            }
            if rng.next(6) == 0 {
                forget(&lagging);
            }
            let marker = marker(&lagging).expect("the marker stands while the mode is on");
            assert!(marker <= model.tip());
            behind |= marker + 1 < model.tip();
            indexed |= marker > 1;
        }
        assert!(behind && indexed, "seed {seed}: the index was behind, and followed");
        drain(&lagging, &today, &mut model, &mut rng);
        assert_reads(&lagging, Some(&today), &model, model.tip(), 1..=model.tip(), "caught up");
    }
}

#[test]
fn a_lagging_index_crosses_the_shard_limit() {
    let mut rng = Rng(99);
    let mut model = Model::default();
    let (lagging, today) = (factory_with_genesis(), factory_with_genesis());
    while model.tip() < 2_300 {
        let from = model.tip();
        let blocks = 1 + rng.next(120);
        model.extend(&mut rng, blocks);
        save(&today, &model, from, model.tip());
        {
            let _switches = Switches::lag(70);
            save(&lagging, &model, from, model.tip());
        }
        if rng.next(3) == 0 {
            wait(&lagging);
        }
        let tip = model.tip();
        let near = [1, 2, tip / 2, tip.saturating_sub(150), tip.saturating_sub(1), tip];
        assert_reads(&lagging, Some(&today), &model, tip, near.into_iter(), "growing");
    }
    drain(&lagging, &today, &mut model, &mut rng);
    let shards = lagging.rocksdb_provider().account_history_shards(key(0)).expect("shards");
    assert_eq!(shards.len(), 2, "account 0 has a full shard and a last one");
    let edge = shards[0].0.highest_block_number;
    assert_reads(&lagging, Some(&today), &model, model.tip(), edge - 3..=edge + 3, "at the limit");
}

/// A light batch (no load) has the index follow at once, whatever the number of blocks a job.
#[test]
fn without_load_the_index_follows_at_once() {
    let mut rng = Rng(5);
    let mut model = Model::default();
    model.extend(&mut rng, 40);
    let factory = factory_with_genesis();
    {
        let _switches = Switches::lag(1_000);
        save(&factory, &model, 0, 30);
        save(&factory, &model, 30, 31);
        assert_eq!(factory.rocksdb_provider().n42_history_job_state().unwrap(), (None, false));
        n42_persist::set_no_light_batches(false);
        save(&factory, &model, 31, 32);
        wait(&factory);
        save(&factory, &model, 32, 33);
        wait(&factory);
    }
    assert_eq!(marker(&factory), Some(32), "all but the batch before last and the last");
    assert_eq!(factory.rocksdb_provider().n42_history_job_state().unwrap(), (Some(32), false));
}

/// SIGKILL at each step of a job: some shards written, all written but the marker not moved, and
/// the marker moved. What a restart finds answers every read, and the next job completes it.
#[test]
fn a_job_cut_short_is_done_again() {
    for written in [0, 1, KEYS / 2, KEYS] {
        for limit in [false, true] {
            let mut rng = Rng(written);
            let mut model = Model::default();
            let (lagging, today) = (factory_with_genesis(), factory_with_genesis());
            // Ten entries short of a shard's limit for account 0 (not every block changes it), so
            // that the job that is cut short splits its shard.
            let entries = if limit { 1_990 } else { 10 };
            let mut held = 0;
            while held < entries {
                let before = model.after.last().and_then(|accounts| accounts[0]);
                model.extend(&mut rng, 1);
                held += u64::from(model.after.last().expect("a block")[0] != before);
            }
            let first = model.tip();
            model.extend(&mut rng, 60);
            save(&lagging, &model, 0, first);
            save(&today, &model, 0, first);
            {
                let _switches = Switches::lag(1_000);
                save(&lagging, &model, first, first + 40);
            }
            save(&today, &model, first, first + 40);
            assert_eq!(marker(&lagging), Some(first + 1));

            // The job for blocks `first + 1..=first + 30`, stopped after `written` accounts.
            let sf = lagging.static_file_provider();
            forget(&lagging);
            lagging
                .rocksdb_provider()
                .n42_index_history(
                    first + 1..=first + 30,
                    &|block| {
                        let rows = sf.account_block_changeset(block)?;
                        let addresses = rows.into_iter().map(|row| row.address);
                        Ok(addresses.filter(|a| (0..written).any(|k| key(k) == *a)).collect())
                    },
                    false,
                    2,
                )
                .expect("job");
            forget(&lagging);

            let label = format!("{written} accounts written, limit {limit}");
            if limit && written > 0 {
                let shards = lagging.rocksdb_provider().account_history_shards(key(0)).unwrap();
                assert_eq!(shards.len(), 2, "{label}: the job that was cut short split the shard");
            }
            let tip = first + 40;
            assert_eq!(marker(&lagging), Some(first + 1), "{label}");
            let near = || (1..12).chain(first - 5..=tip);
            assert_reads(&lagging, Some(&today), &model, tip, near(), &label);
            let provider = lagging.database_provider_rw().expect("provider_rw");
            let healed = lagging.rocksdb_provider().check_consistency(&provider).expect("check");
            assert_eq!(healed, None, "{label}");
            provider.commit().expect("commit");

            // The restarted node goes on.
            for from in [tip, tip + 10] {
                {
                    let _switches = Switches::lag(5);
                    save(&lagging, &model, from, from + 10);
                }
                save(&today, &model, from, from + 10);
                wait(&lagging);
                assert_reads(&lagging, Some(&today), &model, from + 10, near(), &label);
            }
            assert!(marker(&lagging).expect("marker") > first + 30, "{label}");
            drain(&lagging, &today, &mut model, &mut rng);
        }
    }
}

/// The unwind's MDBX commit comes first, its RocksDB one second: a crash between them leaves
/// entries of blocks that are no more. The healer removes them although they lie in the gap.
#[test]
fn entries_of_unwound_blocks_do_not_survive_a_crash_in_the_unwind() {
    let mut rng = Rng(21);
    let mut model = Model::default();
    model.extend(&mut rng, 40);
    let factory = factory_with_genesis();
    let _switches = Switches::lag(5);
    save(&factory, &model, 0, 20);
    save(&factory, &model, 20, 39);
    wait(&factory);
    // Not recorded: the marker is at 1, the entries reach block 20.
    assert_eq!(marker(&factory), Some(1));
    let highest = |factory: &TestFactory| {
        account_rows(factory).into_iter().flat_map(|(_, blocks)| blocks).max()
    };
    assert_eq!(highest(&factory), Some(20));
    forget(&factory);

    // MDBX says block 12, RocksDB and the static files say more.
    let provider_rw = factory.provider_rw().expect("provider_rw");
    provider_rw
        .save_stage_checkpoint(StageId::IndexAccountHistory, StageCheckpoint::new(12))
        .expect("checkpoint");
    provider_rw.commit().expect("commit");
    let provider = factory.database_provider_rw().expect("provider_rw");
    assert_eq!(factory.rocksdb_provider().check_consistency(&provider).expect("check"), None);
    provider.commit().expect("commit");
    assert!(highest(&factory).expect("entries") <= 12, "{:?}", highest(&factory));
}

fn account_rows(factory: &TestFactory) -> Vec<(Address, Vec<u64>)> {
    (0..KEYS)
        .flat_map(|k| factory.rocksdb_provider().account_history_shards(key(k)).expect("shards"))
        .map(|(key, list)| (key.key, list.iter().collect()))
        .collect()
}

/// An unwind while a job runs or is done but not recorded, then other blocks at the same heights.
#[test]
fn an_unwind_leaves_nothing_of_the_old_blocks() {
    for seed in 0..10 {
        let mut rng = Rng(1_000 + seed);
        let mut model = Model::default();
        let factory = factory_with_genesis();
        for round in 0..6 {
            let _switches = Switches::lag(1 + rng.next(6));
            for _ in 0..1 + rng.next(4) {
                let from = model.tip();
                let blocks = 1 + rng.next(8);
                model.extend(&mut rng, blocks);
                save(&factory, &model, from, model.tip());
            }
            if rng.next(2) == 0 {
                wait(&factory);
            }
            let tip = model.tip();
            let to = tip - rng.next(tip.min(15));
            if to < tip {
                unwind_to(&factory, to);
                model.truncate(to);
            }
            let label = format!("seed {seed}, round {round}, unwound {tip} to {to}");
            assert_reads(&factory, None, &model, to, 1..=to, &label);
        }
        let today = factory_with_genesis();
        save(&today, &model, 0, model.tip());
        drain(&factory, &today, &mut model, &mut rng);
        assert_reads(&factory, Some(&today), &model, model.tip(), 1..=model.tip(), "drained");
    }
}

/// The pipeline stage goes on from its checkpoint, above the marker, and leaves a hole below its
/// entries: a read below the marker must not take them for the next change. The jobs fill the hole.
#[test]
fn entries_above_the_marker_are_not_trusted() {
    for seed in 0..8 {
        let mut rng = Rng(300 + seed);
        let mut model = Model::default();
        model.extend(&mut rng, 60);
        let (lagging, today) = (factory_with_genesis(), factory_with_genesis());
        save(&today, &model, 0, 60);
        save(&lagging, &model, 0, 20);
        {
            let _switches = Switches::lag(1_000);
            save(&lagging, &model, 20, 60);
        }
        assert_eq!(marker(&lagging), Some(21));
        let sf = lagging.static_file_provider();
        let mut entries: BTreeMap<Address, Vec<u64>> = BTreeMap::new();
        for block in 41..=60 {
            for address in super::n42_account_history::changed_accounts(&sf, block).expect("rows") {
                entries.entry(address).or_default().push(block);
            }
        }
        let rocksdb = lagging.rocksdb_provider();
        let mut batch = rocksdb.batch();
        for (address, blocks) in entries {
            batch.append_account_history_shard(address, blocks).expect("append");
        }
        batch.commit().expect("commit");
        assert_reads(&lagging, Some(&today), &model, 60, 1..=60, &format!("seed {seed}"));
        drain(&lagging, &today, &mut model, &mut rng);
        assert_reads(&lagging, Some(&today), &model, model.tip(), 1..=model.tip(), "filled");
    }
}

/// More blocks wait than are held in memory: the changesets give the rest.
#[test]
fn blocks_not_held_are_read_from_the_changesets() {
    let mut rng = Rng(77);
    let mut model = Model::default();
    model.extend(&mut rng, 30);
    let (held, unheld) = (factory_with_genesis(), factory_with_genesis());
    let _switches = Switches::lag(1_000);
    for factory in [&held, &unheld] {
        save(factory, &model, 0, 30);
        if std::ptr::eq(factory, &unheld) {
            forget(factory);
        }
        let sf = factory.static_file_provider();
        let stats = factory
            .rocksdb_provider()
            .n42_index_history(
                1..=30,
                &|block| {
                    let rows = sf.account_block_changeset(block)?;
                    Ok(rows.into_iter().map(|row| row.address).collect())
                },
                false,
                2,
            )
            .expect("job");
        assert_eq!(stats.from_changesets, if std::ptr::eq(factory, &unheld) { 30 } else { 0 });
    }
    assert_eq!(rows(&held), rows(&unheld));
    assert!(!rows(&held).is_empty());
}

/// Changesets that are not there fail the job, and the next batch with it, rather than pass for
/// blocks without changes.
#[test]
fn a_failed_job_fails_the_next_batch() {
    let factory = factory_with_genesis();
    let rocksdb = factory.rocksdb_provider();
    let started = rocksdb.n42_start_history_job(
        1..=2,
        |block| {
            Err(ProviderError::MissingStaticFileBlock(StaticFileSegment::AccountChangeSets, block))
        },
        false,
        1,
    );
    assert!(started);
    wait(&factory);
    let mut model = Model::default();
    model.extend(&mut Rng(1), 2);
    let _switches = Switches::lag(5);
    let provider_rw = factory.provider_rw().expect("provider_rw");
    let input = SaveBlocksInput::new(model.blocks.clone(), 0, 0, 2, 2);
    let err = provider_rw.save_blocks(&input).expect_err("the batch fails").to_string();
    assert!(err.contains("static file") || err.contains("Static"), "{err}");
    drop(provider_rw);

    let sf = factory.static_file_provider();
    let missing = super::super::n42_account_history::changed_accounts(&sf, 7);
    assert!(missing.is_err(), "a block above the static files is an error: {missing:?}");
}

/// Starts a job for block 1 that ends only when `open` is set, 200 ms from now, by a thread.
fn gated_job(factory: &TestFactory, open: &Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::Ordering;
    open.store(false, Ordering::SeqCst);
    let (opener, gate) = (open.clone(), open.clone());
    let sf = factory.static_file_provider();
    let started = factory.rocksdb_provider().n42_start_history_job(
        1..=1,
        move |block| {
            while !gate.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            super::n42_account_history::changed_accounts(&sf, block)
        },
        false,
        1,
    );
    assert!(started);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        opener.store(true, Ordering::SeqCst);
    });
}

/// A job that is too slow holds up the batch that would take the lag over its bound, and no batch
/// before that; from then on the lag does not grow.
#[test]
fn a_slow_job_holds_up_the_batch_at_the_bound() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut rng = Rng(6);
    let mut model = Model::default();
    model.extend(&mut rng, 600);
    let factory = factory_with_genesis();
    // One block a job: up to 64 blocks a job, at most 128 waiting.
    let _switches = Switches::lag(1);
    save(&factory, &model, 0, 100);
    forget(&factory);
    let open = Arc::new(AtomicBool::new(false));
    gated_job(&factory, &open);
    save(&factory, &model, 100, 120);
    assert!(!open.load(Ordering::SeqCst), "below the bound no batch waits");
    save(&factory, &model, 120, 140);
    assert!(open.load(Ordering::SeqCst), "at the bound the batch waited for the job");
    assert_eq!(marker(&factory), Some(2), "and recorded what it did");
    for from in (140..600).step_by(20) {
        save(&factory, &model, from, from + 20);
        let behind = from + 21 - marker(&factory).expect("marker");
        assert!(behind <= 140, "{behind} blocks behind at {from}");
    }
    assert_reads(&factory, None, &model, 600, (1..=600).step_by(13), "after the bound");
}

/// The mode unset on a database that never had it: no key, no lag.
#[test]
fn unset_leaves_no_trace() {
    let mut model = Model::default();
    model.extend(&mut Rng(3), 10);
    let factory = factory_with_genesis();
    let _switches = Switches::lag(0);
    save(&factory, &model, 0, 10);
    let keys: Vec<_> = checkpoints(&factory).into_iter().map(|(key, _)| key).collect();
    assert!(!keys.iter().any(|k| k == ACCOUNT_HISTORY_GAP_KEY || k == ACCOUNT_HISTORY_LAG_KEY));
    assert!(!rows(&factory).is_empty());
}

/// A gap that `N42_ACCOUNT_HISTORY=off` left is caught up too once the mode is on.
#[test]
fn the_gap_of_the_index_off_is_caught_up() {
    let mut rng = Rng(8);
    let mut model = Model::default();
    model.extend(&mut rng, 230);
    let (lagging, today) = (factory_with_genesis(), factory_with_genesis());
    n42_persist::set_account_history_off_override(Some(true));
    save(&lagging, &model, 0, 200);
    n42_persist::set_account_history_off_override(None);
    save(&today, &model, 0, 230);
    {
        let _switches = Switches::lag(10);
        for from in 200..230 {
            save(&lagging, &model, from, from + 1);
            wait(&lagging);
        }
    }
    assert!(marker(&lagging).expect("marker") > 200);
    assert_reads(&lagging, Some(&today), &model, 230, (1..=230).step_by(7), "caught up");
    drain(&lagging, &today, &mut model, &mut rng);
}

/// What a reader pays while the index is behind, and reading a block's addresses back from the
/// changesets: `cargo test --release -p reth-provider --lib gap_read_cost -- --ignored --nocapture`.
#[test]
#[ignore = "a timing at the bench's shape"]
fn gap_read_cost() {
    const ACCOUNTS: u64 = 281_000;
    const BLOCKS: u64 = 129;
    let address = |k: u64| {
        let mut address = Address::ZERO;
        address[..8].copy_from_slice(&Rng(k).next(u64::MAX).to_be_bytes());
        address
    };
    let factory = factory_with_genesis();
    let sf = factory.static_file_provider();
    {
        let mut writer = sf.latest_writer(StaticFileSegment::AccountChangeSets).expect("writer");
        let mut sorted: Vec<Address> = (0..ACCOUNTS).map(address).collect();
        sorted.sort();
        for block in 1..=BLOCKS {
            let rows = sorted
                .iter()
                .map(|address| reth_db_api::models::AccountBeforeTx {
                    address: *address,
                    info: Some(Account { nonce: block, balance: U256::from(block << 40), ..Default::default() }),
                })
                .collect();
            writer.append_account_changeset(rows, block).expect("append");
        }
        writer.commit().expect("commit");
    }
    let start = std::time::Instant::now();
    for block in 1..=8 {
        assert_eq!(
            super::super::n42_account_history::changed_accounts(&sf, block).expect("rows").len(),
            ACCOUNTS as usize
        );
    }
    println!("addresses from the changesets: {:.1} ms a block, one thread", start.elapsed().as_secs_f64() * 125.0);

    let provider_rw = factory.provider_rw().expect("provider_rw");
    provider_rw.save_stage_checkpoint(StageId::Finish, StageCheckpoint::new(BLOCKS)).expect("tip");
    provider_rw
        .tx_ref()
        .put::<tables::StageCheckpoints>(ACCOUNT_HISTORY_GAP_KEY.to_string(), StageCheckpoint::new(1))
        .expect("gap");
    provider_rw.commit().expect("commit");
    // The worst case: an account that does not change in the gap, so all of it is scanned.
    for gap in [1u64, 32, 64, 128] {
        let mut runs: Vec<f64> = (0..5)
            .map(|run| {
                let start = std::time::Instant::now();
                for k in 0..200 {
                    let provider = factory.provider().expect("provider");
                    let absent = address(1 << 40 | run << 20 | k);
                    let info = provider
                        .account_history_info(absent, BLOCKS + 1 - gap, None)
                        .expect("history");
                    assert_eq!(info, HistoryInfo::InPlainState);
                }
                start.elapsed().as_secs_f64() * 1e6 / 200.0
            })
            .collect();
        runs.sort_by(f64::total_cmp);
        println!("read above the marker, {gap} blocks to scan: median {:.0} us (min {:.0}, max {:.0})", runs[2], runs[0], runs[4]);
    }
}
