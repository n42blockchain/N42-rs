//! Offline check of the account- and storage-history index against the stored changesets.
//!
//! ```text
//! history_index_check check <copy> <through> [--seed <n>] [--contract <address>]
//! history_index_check light <copy> <through> [--seed <n>] [--contract <address>]
//! history_index_check reads <copy> --contract <address> [--seed <n>]
//! history_index_check answers <copy> <queries>
//! history_index_check spoil <copy> drop|add|stray|marker|slot <n>
//! ```
//!
//! `<copy>` is a private copy of a stopped node's datadir (`db`, `rocksdb`, `static_files`), never
//! the datadir itself: opening `RocksDB` and MDBX writes files beside or into them. It must hold a
//! file named `SCRATCH-COPY`, which whoever made the copy puts there.
//!
//! `check` reads which accounts every block changed from the static files and compares that with
//! the index rows in `RocksDB`: for EVERY account, below the gap marker, the block numbers must be
//! the same set. A sample drawn by the seed, the accounts changed most and those with more than
//! one shard are part of that and only counted apart. Accounts that no block changed must have no
//! row. The index must reach past `<through>` and past the last block that changed many accounts.
//! Entries at or above the marker are not trusted by the node: they are counted, not compared.
//! Exits 1 on any difference and on anything missing or unreadable.
//!
//! `light` does the same for a sample, on one thread and with little reading, so that it can run
//! beside other work: all accounts in some address ranges drawn by the seed (over 2,000 accounts;
//! addresses are hashes, so a range is a random draw) and the accounts that change in every block.
//! Rows are sorted by address within a block, so a range is one short read a block. Every block is
//! looked at for every sampled account, whether the index names it or not.
//!
//! Both also compare the storage-history index, for every slot and every block up to the tip: it
//! is written with its blocks, so the marker does not apply to it. With `--contract` that contract
//! must have a slot that changed in many blocks: a chain without such a load proves nothing here.
//!
//! `reads` asks the provider, as the node does, for accounts and slots at block starts just below
//! and at or above the marker, and compares each value with the changesets' own answer: what the
//! first change from that block on replaced, or the latest value. It needs a copy whose index is
//! behind (a killed node's, taken before its restart) and a contract that changed on both sides of
//! the marker, and fails without either.
//!
//! `answers` asks for the accounts a serial replay named (`serial_replay --queries`): what each was
//! at a block's start. The index must name the block the replay saw it change in next, below the
//! gap marker, and the value there must be the replay's own. Nothing is taken from the changesets
//! without the index.
//!
//! `spoil` puts one fault into a copy, to show that the check finds it (`slot`: the entry of block
//! `<n>` goes from one slot's row).

#![allow(missing_docs)]

use alloy_primitives::{keccak256, Address, BlockNumber, B256, U256};
use eyre::{bail, ensure, eyre, Result, WrapErr};
use parking_lot::Mutex;
use rand::{rngs::StdRng, seq::IteratorRandom, Rng, SeedableRng};
use rayon::prelude::*;
use reth_db::{
    mdbx::{open_db, open_db_read_only, DatabaseArguments},
    static_file::AccountChangesetMask,
    ClientVersion, Database,
};
use reth_db_api::{
    cursor::DbDupCursorRO,
    models::{
        sharded_key::NUM_OF_INDICES_IN_SHARD, storage_sharded_key::StorageShardedKey, ShardedKey,
    },
    tables,
    transaction::{DbTx, DbTxMut},
    BlockNumberList,
};
use reth_ethereum_primitives::EthPrimitives;
use reth_primitives_traits::Account;
use reth_provider::{
    providers::{
        ProviderFactoryBuilder, ReadOnlyConfig, RocksDBProvider, StaticFileProvider,
        StaticFileProviderBuilder,
    },
    test_utils::MockNodeTypes,
    StaticFileSegment,
};
use reth_stages_types::StageCheckpoint;
use reth_storage_api::{ChangeSetReader, HistoryInfo, HistoryReader, StorageChangeSetReader};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::File,
    os::unix::fs::FileExt,
    path::Path,
    process::ExitCode,
    time::Instant,
};

/// The gap marker's key in `StageCheckpoints` (`providers/n42_persist.rs`).
const GAP: &str = "N42AccountHistoryGap";
/// Present while the index is written beside the batches.
const LAG: &str = "N42AccountHistoryLag";
/// A block that changed at least this many accounts is a loaded one.
const LOADED: u64 = 100_000;
const SAMPLE: usize = 2_000;
const MOST_CHANGED: usize = 100;
const SHOWN: u64 = 20;
/// A contract's slot must have changed in this many blocks to count as a storage load.
const SLOT_CHANGES: u64 = 10;
/// Block starts read on each side of the marker.
const AROUND: u64 = 3;
/// Accounts created at most this many blocks below the marker are read too.
const CREATED: u64 = 20;
/// Address ranges of the light check.
const RANGES: u64 = 10;

/// A set of block numbers.
#[derive(Default, Clone, PartialEq, Eq)]
struct Blocks(Vec<u64>);

impl Blocks {
    /// Returns whether `block` is new.
    fn insert(&mut self, block: BlockNumber) -> bool {
        let (word, bit) = (block as usize / 64, 1 << (block % 64));
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        let new = self.0[word] & bit == 0;
        self.0[word] |= bit;
        new
    }

    fn len(&self) -> u64 {
        self.0.iter().map(|word| u64::from(word.count_ones())).sum()
    }

    fn contains(&self, block: BlockNumber) -> bool {
        self.0
            .get(block as usize / 64)
            .is_some_and(|word| word & (1 << (block % 64)) != 0)
    }

    fn iter(&self) -> impl Iterator<Item = BlockNumber> + '_ {
        (0..self.0.len() as u64 * 64).filter(|block| self.contains(*block))
    }

    /// The first few blocks of `self` that `other` lacks.
    fn missing_in(&self, other: &Self) -> Vec<BlockNumber> {
        self.iter()
            .filter(|block| !other.contains(*block))
            .take(5)
            .collect()
    }
}

/// How far the copy says its blocks and its index reach.
struct Reach {
    tip: BlockNumber,
    gap: Option<BlockNumber>,
    lagging: bool,
}

impl Reach {
    fn read(copy: &Path) -> Result<Self> {
        let db = open_db_read_only(
            copy.join("db"),
            DatabaseArguments::new(ClientVersion::default()),
        )?;
        let tx = db.tx()?;
        let block = |key: &str| -> Result<Option<BlockNumber>> {
            Ok(tx
                .get::<tables::StageCheckpoints>(key.to_string())?
                .map(|c| c.block_number))
        };
        Ok(Self {
            tip: block("Finish")?.ok_or_else(|| eyre!("no Finish checkpoint"))?,
            gap: block(GAP)?,
            lagging: block(LAG)?.is_some(),
        })
    }

    /// The first block whose entries are not to be trusted.
    fn marker(&self) -> BlockNumber {
        self.gap.unwrap_or(self.tip + 1)
    }
}

/// The accounts `block` changed.
fn changed(files: &StaticFileProvider<EthPrimitives>, block: BlockNumber) -> Result<Vec<Address>> {
    let jar =
        files.get_segment_provider_for_block(StaticFileSegment::AccountChangeSets, block, None)?;
    let offset = jar
        .read_changeset_offset(block)?
        .ok_or_else(|| eyre!("no changeset of block {block}"))?;
    let mut cursor = jar.cursor()?;
    offset
        .changeset_range()
        .map(|row| {
            cursor
                .get_one::<AccountChangesetMask>(row.into())?
                .map(|change| change.address)
                .ok_or_else(|| eyre!("changeset row {row} of block {block} is missing"))
        })
        .collect()
}

fn rocksdb(copy: &Path, read_only: bool) -> Result<RocksDBProvider> {
    Ok(RocksDBProvider::builder(copy.join("rocksdb"))
        .with_default_tables()
        .with_read_only(read_only)
        .build()?)
}

/// A slot of a contract.
type Slot = (Address, B256);

/// What every block up to the tip replaced in contract storage, from the static files.
fn slot_changes(
    files: &StaticFileProvider<EthPrimitives>,
    tip: BlockNumber,
) -> Result<HashMap<Slot, BTreeMap<BlockNumber, U256>>> {
    let highest = files.get_highest_static_file_block(StaticFileSegment::StorageChangeSets);
    ensure!(
        highest >= Some(tip),
        "storage changesets reach block {highest:?}, the tip is {tip}"
    );
    let blocks = (0..=tip)
        .into_par_iter()
        .map(|block| Ok(files.storage_changeset(block)?))
        .collect::<Result<Vec<_>>>()?;
    let mut slots: HashMap<Slot, BTreeMap<BlockNumber, U256>> = HashMap::new();
    for (block, rows) in (0..).zip(blocks) {
        for (at, entry) in rows {
            let slot = (at.address(), entry.key);
            ensure!(
                slots
                    .entry(slot)
                    .or_default()
                    .insert(block, entry.value)
                    .is_none(),
                "block {block} has two rows for {slot:?}"
            );
        }
    }
    Ok(slots)
}

/// Asks that `contract` changed one of its slots in many blocks.
fn storage_load(
    slots: &HashMap<Slot, BTreeMap<BlockNumber, U256>>,
    contract: Address,
) -> Result<()> {
    let most = slots
        .iter()
        .filter(|((address, _), _)| *address == contract)
        .map(|(_, changes)| changes.len() as u64)
        .max()
        .unwrap_or_default();
    ensure!(
        most >= SLOT_CHANGES,
        "no storage load: no slot of {contract} changed in more than {most} blocks"
    );
    Ok(())
}

/// Compares every row of the storage-history index with the changesets, through the tip. Returns
/// the number of differences.
fn check_storage(
    files: &StaticFileProvider<EthPrimitives>,
    index: &RocksDBProvider,
    tip: BlockNumber,
    contract: Option<Address>,
) -> Result<u64> {
    let slots = slot_changes(files, tip)?;
    if let Some(contract) = contract {
        storage_load(&slots, contract)?;
    }
    // Files that reach past the tip are those of a node killed between its commits: its next start
    // removes what lies above the tip from the files and from the index.
    let highest = files.get_highest_static_file_block(StaticFileSegment::StorageChangeSets);
    let unhealed = highest > Some(tip);

    let mut differences = 0u64;
    let mut differ = |what: String| {
        differences += 1;
        if differences <= SHOWN {
            println!("DIFFERENCE storage {what}");
        }
    };
    let mut found: HashMap<Slot, (BTreeSet<BlockNumber>, Option<u64>)> = HashMap::new();
    let mut above = 0u64;
    for row in index.iter::<tables::StoragesHistory>()? {
        let (key, shard) = row?;
        let slot = (key.address, key.sharded_key.key);
        let highest = key.sharded_key.highest_block_number;
        let (blocks, open) = found.entry(slot).or_default();
        // Rows of a slot follow each other; only the last one's key is open-ended.
        if *open == Some(u64::MAX) {
            differ(format!("{slot:?}: a row after the last one"));
        }
        *open = Some(highest);
        let len = shard.len();
        if len == 0 || len > NUM_OF_INDICES_IN_SHARD as u64 {
            differ(format!("{slot:?}: a shard of {len} entries"));
        }
        let mut last = blocks.last().copied();
        for block in shard.iter() {
            if last.is_some_and(|last| last >= block) {
                differ(format!("{slot:?}: block {block} after {last:?}"));
            }
            last = Some(block);
            if block > tip {
                above += 1;
            } else {
                blocks.insert(block);
            }
        }
        if highest != u64::MAX && Some(highest) != last {
            differ(format!(
                "{slot:?}: shard key {highest}, last entry {last:?}"
            ));
        }
    }
    if above > 0 && !unhealed {
        differ(format!("{above} entries above the tip {tip}"));
    }
    for (slot, (blocks, open)) in &found {
        if *open != Some(u64::MAX) {
            differ(format!("{slot:?}: no open-ended row"));
        }
        if !slots.contains_key(slot) && (!blocks.is_empty() || !unhealed) {
            differ(format!("{slot:?}: no block changed it, but it has a row"));
        }
    }
    let mut entries = 0;
    for (slot, changes) in &slots {
        entries += changes.len() as u64;
        let none = BTreeSet::new();
        let blocks = found.get(slot).map_or(&none, |(blocks, _)| blocks);
        let missing: Vec<_> = changes
            .keys()
            .filter(|block| !blocks.contains(*block))
            .take(5)
            .collect();
        let extra: Vec<_> = blocks
            .iter()
            .filter(|block| !changes.contains_key(*block))
            .take(5)
            .collect();
        if !missing.is_empty() || !extra.is_empty() {
            differ(format!(
                "{slot:?}: not in the index {missing:?}, only in the index {extra:?}"
            ));
        }
    }
    let contracts: HashSet<_> = slots.keys().map(|(address, _)| *address).collect();
    println!(
        "storage history: {} slots of {} contracts, {entries} entries, the busiest slot in {} blocks; {above} entries \
         above the tip; {differences} differences",
        slots.len(),
        contracts.len(),
        slots.values().map(BTreeMap::len).max().unwrap_or_default(),
    );
    Ok(differences)
}

/// The account rows of `block`, with what they replaced.
fn replaced(
    files: &StaticFileProvider<EthPrimitives>,
    block: BlockNumber,
) -> Result<Vec<(Address, Option<Account>)>> {
    Ok(files
        .account_block_changeset(block)?
        .into_iter()
        .map(|row| (row.address, row.info))
        .collect())
}

fn reads(copy: &Path, contract: Address, seed: u64) -> Result<bool> {
    let start = Instant::now();
    let reach = Reach::read(copy)?;
    let (tip, marker) = (reach.tip, reach.marker());
    ensure!(
        marker > AROUND + 1 && marker + AROUND <= tip,
        "the marker {marker} is too near an end of the chain, tip {tip}: nothing to read on one side"
    );
    let files = StaticFileProviderBuilder::read_only(copy.join("static_files"))
        .build::<EthPrimitives>()
        .wrap_err("static files")?;
    let highest = files.get_highest_static_file_block(StaticFileSegment::AccountChangeSets);
    ensure!(
        highest >= Some(tip),
        "changesets reach block {highest:?}, the tip is {tip}"
    );
    let queries: BTreeSet<BlockNumber> = (marker - AROUND..=marker + AROUND)
        .chain([1, marker / 2, tip - 1, tip])
        .collect();

    // Every slot, and the load that makes them worth reading.
    let slots = slot_changes(&files, tip)?;
    storage_load(&slots, contract)?;
    for (side, blocks) in [
        ("below", marker - AROUND..marker),
        ("at or above", marker..marker + AROUND),
    ] {
        ensure!(
            slots
                .iter()
                .any(|((address, _), changes)| *address == contract
                    && changes.range(blocks.clone()).next().is_some()),
            "no storage load: {contract} changed no slot just {side} the marker {marker}"
        );
    }

    // Accounts: drawn from the blocks beside the marker and the tip, those created late, the
    // contracts, and neighbours that nobody changed.
    let mut rng = StdRng::seed_from_u64(seed);
    let mut sample: BTreeSet<Address> = slots.keys().map(|(address, _)| *address).collect();
    for block in [marker - 1, marker, tip] {
        let mut changed = changed(&files, block)?;
        changed.sort_unstable();
        sample.extend(changed.into_iter().choose_multiple(&mut rng, SAMPLE / 3));
    }
    let mut created = Vec::new();
    for block in marker.saturating_sub(CREATED).max(1)..=tip {
        created.extend(
            replaced(&files, block)?
                .into_iter()
                .filter(|(_, before)| before.is_none())
                .map(|(address, _)| (block, address)),
        );
    }
    let created_above = created.iter().filter(|(block, _)| *block >= marker).count();
    let late: Vec<_> = created
        .iter()
        .map(|(_, address)| *address)
        .choose_multiple(&mut rng, SAMPLE / 4);
    sample.extend(late);
    let neighbours: Vec<_> = sample
        .iter()
        .take(SAMPLE / 10)
        .map(|address| {
            let mut address = *address;
            address[19] ^= 1;
            address
        })
        .collect();
    sample.extend(neighbours);

    let rows = (0..=tip)
        .into_par_iter()
        .map(|block| {
            let mut rows = replaced(&files, block)?;
            rows.retain(|(address, _)| sample.contains(address));
            Ok(rows)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut accounts: HashMap<Address, BTreeMap<BlockNumber, Option<Account>>> = HashMap::new();
    for (block, rows) in (0..).zip(rows) {
        for (address, before) in rows {
            accounts.entry(address).or_default().insert(block, before);
        }
    }
    println!(
        "tip {tip}; index marker {marker}; block starts {queries:?}; {} accounts ({} created from block {} on, \
         {created_above} of them at or above the marker), {} slots",
        sample.len(),
        created.len(),
        marker.saturating_sub(CREATED).max(1),
        slots.len()
    );

    let config = ReadOnlyConfig::from_datadir(copy)
        .no_watch()
        .disable_long_read_transaction_safety();
    // The chain specification is not consulted by a history read.
    let factory = ProviderFactoryBuilder::<MockNodeTypes>::default().open_read_only(
        reth_chainspec::MAINNET.clone(),
        config,
        reth_tasks::Runtime::test(),
    )?;
    let shown = Mutex::new(0u64);
    let differ = |what: String| {
        let mut shown = shown.lock();
        *shown += 1;
        if *shown <= SHOWN {
            println!("DIFFERENCE {what}");
        }
    };
    // Per block start: values read, and those that a changeset at or above the marker answered.
    let done = queries
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .into_par_iter()
        .map(|query| {
            let provider = factory.provider()?;
            let (mut read, mut from_gap) = ([0u64; 2], [0u64; 2]);
            for address in &sample {
                let latest = || {
                    Ok::<_, eyre::Report>(
                        provider
                            .tx_ref()
                            .get::<tables::HashedAccounts>(keccak256(address))?,
                    )
                };
                let expected = match accounts
                    .get(address)
                    .and_then(|changes| changes.range(query..).next())
                {
                    Some((_, before)) => before.clone(),
                    None => latest()?,
                };
                let info = provider.account_history_info(*address, query, None)?;
                let found = match &info {
                    HistoryInfo::NotYetWritten => None,
                    HistoryInfo::InChangeset(block) => {
                        from_gap[0] += u64::from(*block >= marker);
                        let row = provider.get_account_before_block(*block, *address)?;
                        if row.is_none() {
                            differ(format!("{address} at {query}: no row in block {block}"));
                        }
                        row.and_then(|row| row.info)
                    }
                    HistoryInfo::InPlainState | HistoryInfo::MaybeInPlainState => latest()?,
                };
                if found != expected {
                    differ(format!(
                        "{address} at the start of {query}: {found:?} by {info:?}, the changesets say {expected:?}"
                    ));
                }
                read[0] += 1;
            }
            let mut stored = provider
                .tx_ref()
                .cursor_dup_read::<tables::HashedStorages>()?;
            for ((address, key), changes) in &slots {
                let mut latest = || {
                    let hashed = keccak256(key);
                    Ok::<_, eyre::Report>(
                        stored
                            .seek_by_key_subkey(keccak256(address), hashed)?
                            .filter(|entry| entry.key == hashed)
                            .map_or(U256::ZERO, |entry| entry.value),
                    )
                };
                let expected = match changes.range(query..).next() {
                    Some((_, before)) => *before,
                    None => latest()?,
                };
                let info = provider.storage_history_info(*address, *key, query, None)?;
                let found = match &info {
                    HistoryInfo::NotYetWritten => U256::ZERO,
                    HistoryInfo::InChangeset(block) => {
                        from_gap[1] += u64::from(*block >= marker);
                        let row = provider.get_storage_before_block(*block, *address, *key)?;
                        if row.is_none() {
                            differ(format!("{address} slot {key} at {query}: no row in block {block}"));
                        }
                        row.map_or(U256::ZERO, |row| row.value)
                    }
                    HistoryInfo::InPlainState | HistoryInfo::MaybeInPlainState => latest()?,
                };
                if found != expected {
                    differ(format!(
                        "{address} slot {key} at the start of {query}: {found} by {info:?}, the changesets say {expected}"
                    ));
                }
                read[1] += 1;
            }
            Ok((query, read, from_gap))
        })
        .collect::<Result<Vec<_>>>()?;
    let sum = |above: bool, kind: usize| -> u64 {
        done.iter()
            .filter(|(query, ..)| (*query >= marker) == above)
            .map(|(_, read, _)| read[kind])
            .sum()
    };
    let gap = |kind: usize| -> u64 { done.iter().map(|(.., from_gap)| from_gap[kind]).sum() };
    ensure!(
        gap(0) > 0 && gap(1) > 0,
        "no read was answered by a changeset at or above the marker"
    );
    let differences = *shown.lock();
    println!(
        "HISTORY READS {} accounts {} below and {} at or above marker {marker}, slots {} and {}; answered by a \
         changeset at or above it: {} and {}; {differences} differences, {:.1} s",
        if differences == 0 { "PASS" } else { "FAIL" },
        sum(false, 0),
        sum(true, 0),
        sum(false, 1),
        sum(true, 1),
        gap(0),
        gap(1),
        start.elapsed().as_secs_f64()
    );
    Ok(differences == 0)
}

fn answers(copy: &Path, queries: &Path) -> Result<bool> {
    let start = Instant::now();
    let marker = Reach::read(copy)?.marker();
    let config = ReadOnlyConfig::from_datadir(copy)
        .no_watch()
        .disable_long_read_transaction_safety();
    // The chain specification is not consulted by a history read.
    let factory = ProviderFactoryBuilder::<MockNodeTypes>::default().open_read_only(
        reth_chainspec::MAINNET.clone(),
        config,
        reth_tasks::Runtime::test(),
    )?;
    let provider = factory.provider()?;
    let (mut asked, mut wrong, mut earlier) = (0u64, 0u64, 0u64);
    let mut last = 0;
    for line in std::fs::read_to_string(queries)?.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let [block, address, nonce, balance, changed_in] = fields[..] else {
            bail!("not a query: {line}")
        };
        let (block, changed_in): (BlockNumber, BlockNumber) = (block.parse()?, changed_in.parse()?);
        let address: Address = address.parse()?;
        let expected = match (nonce, balance) {
            ("-", "-") => None,
            _ => Some((nonce.parse::<u64>()?, balance.parse::<U256>()?)),
        };
        let info = provider.account_history_info(address, block, None)?;
        let found = match &info {
            HistoryInfo::InChangeset(named) if *named == changed_in && *named < marker => provider
                .get_account_before_block(*named, address)?
                .map(|row| row.info.map(|account| (account.nonce, account.balance))),
            _ => None,
        };
        if found != Some(expected) {
            wrong += 1;
            if wrong <= SHOWN {
                println!("DIFFERENCE {line}: {found:?} by {info:?}, marker {marker}");
            }
        }
        asked += 1;
        earlier += u64::from(block < changed_in);
        last = last.max(changed_in);
    }
    ensure!(asked > 0, "no query");
    println!(
        "HISTORY ANSWERS {} {asked} queries, {earlier} of them at a block that did not change the account, \
         the last change in block {last}, marker {marker}; {wrong} differences, {:.1} s",
        if wrong == 0 { "PASS" } else { "FAIL" },
        start.elapsed().as_secs_f64()
    );
    Ok(wrong == 0)
}

fn check(copy: &Path, through: BlockNumber, seed: u64, contract: Option<Address>) -> Result<bool> {
    let start = Instant::now();
    let reach = Reach::read(copy)?;
    let (tip, marker) = (reach.tip, reach.marker());
    println!(
        "tip {tip}; index marker {}{}",
        reach
            .gap
            .map_or("none (index written with its blocks)".to_string(), |gap| {
                gap.to_string()
            }),
        if reach.lagging {
            ", index written beside the batches"
        } else {
            ""
        }
    );
    ensure!(tip > 0, "no blocks");

    // What the blocks changed, from the static files.
    let files = StaticFileProviderBuilder::read_only(copy.join("static_files"))
        .build::<EthPrimitives>()
        .wrap_err("static files")?;
    let highest = files.get_highest_static_file_block(StaticFileSegment::AccountChangeSets);
    ensure!(
        highest >= Some(tip),
        "changesets reach block {highest:?}, the tip is {tip}"
    );
    let parts: Vec<Mutex<HashMap<Address, Blocks>>> = (0..256).map(|_| Mutex::default()).collect();
    let rows = (0..=tip)
        .into_par_iter()
        .map(|block| {
            let mut addresses = changed(&files, block)?;
            addresses.sort_unstable();
            for same in addresses.chunk_by(|a, b| a[0] == b[0]) {
                let mut part = parts[usize::from(same[0][0])].lock();
                for address in same {
                    part.entry(*address).or_default().insert(block);
                }
            }
            Ok(addresses.len() as u64)
        })
        .collect::<Result<Vec<_>>>()?;
    let truth: Vec<HashMap<Address, Blocks>> = parts.into_iter().map(Mutex::into_inner).collect();
    let last_loaded = rows
        .iter()
        .rposition(|rows| *rows >= LOADED)
        .unwrap_or_default() as u64;
    let mut accounts: Vec<Address> = truth.iter().flat_map(|part| part.keys().copied()).collect();
    accounts.sort_unstable();
    println!(
        "changesets: blocks 0..={tip}, {} rows, {} accounts; last block with {LOADED} or more: \
         {last_loaded} ({:.1} s)",
        rows.iter().sum::<u64>(),
        accounts.len(),
        start.elapsed().as_secs_f64()
    );
    ensure!(
        accounts.len() >= SAMPLE,
        "only {} changed accounts: no sample",
        accounts.len()
    );

    let mut differences = 0u64;
    let mut differ = |what: String| {
        differences += 1;
        if differences <= SHOWN {
            println!("DIFFERENCE {what}");
        }
    };
    let must_reach = through.max(last_loaded);
    if marker <= must_reach {
        differ(format!(
            "the index is complete below block {marker} only, not through {must_reach}"
        ));
    }
    if tip < must_reach || marker > tip + 1 {
        differ(format!(
            "marker {marker} and block {must_reach} against the tip {tip}"
        ));
    }

    // What the index says: every row, in key order.
    let index = rocksdb(copy, true)?;
    let mut rows = index.iter::<tables::AccountsHistory>()?.peekable();
    ensure!(rows.peek().is_some(), "the index is empty");
    let (mut checked, mut entries, mut untrusted, mut sharded) = (0u64, 0u64, 0u64, 0u64);
    let mut seen: HashMap<Address, u64> = HashMap::with_capacity(accounts.len());
    while let Some(row) = rows.next() {
        let (mut key, mut shard) = row?;
        let address = key.key;
        let (mut below, mut shards, mut last) = (Blocks::default(), 0u64, None);
        loop {
            shards += 1;
            let len = shard.len();
            if len == 0 || len > NUM_OF_INDICES_IN_SHARD as u64 {
                differ(format!("{address}: a shard of {len} entries"));
            }
            for block in shard.iter() {
                if last.is_some_and(|last| last >= block) {
                    differ(format!("{address}: block {block} after {last:?}"));
                }
                last = Some(block);
                if block > tip {
                    differ(format!("{address}: block {block} is above the tip {tip}"));
                } else if block < marker {
                    below.insert(block);
                } else {
                    untrusted += 1;
                }
            }
            let more = matches!(rows.peek(), Some(Ok((next, _))) if next.key == address);
            let highest = key.highest_block_number;
            if more && Some(highest) != last || !more && highest != u64::MAX {
                differ(format!(
                    "{address}: shard key {highest}, last entry {last:?}"
                ));
            }
            if !more {
                break;
            }
            (key, shard) = rows.next().ok_or_else(|| eyre!("a row vanished"))??;
        }
        sharded += u64::from(shards > 1);
        let Some(truth) = truth[usize::from(address[0])].get(&address) else {
            differ(format!(
                "{address}: no block changed it, but the index has {shards} rows"
            ));
            continue;
        };
        let mut expected = Blocks::default();
        truth
            .iter()
            .filter(|block| *block < marker)
            .for_each(|block| {
                expected.insert(block);
            });
        let (missing, extra) = (expected.missing_in(&below), below.missing_in(&expected));
        if !missing.is_empty() || !extra.is_empty() {
            differ(format!(
                "{address}: not in the index {missing:?}, only in the index {extra:?}"
            ));
        }
        checked += 1;
        entries += expected.len();
        seen.insert(address, expected.len());
    }
    for address in &accounts {
        let first = truth[usize::from(address[0])][address].iter().next();
        if !seen.contains_key(address) && first.is_some_and(|block| block < marker) {
            differ(format!(
                "{address}: changed in block {first:?}, but the index has no row"
            ));
        }
    }

    // The parts counted apart, read by key as the node reads them.
    let mut rng = StdRng::seed_from_u64(seed);
    let mut sample = accounts.iter().copied().choose_multiple(&mut rng, SAMPLE);
    let mut most: Vec<_> = seen.iter().map(|(address, len)| (*len, *address)).collect();
    most.sort_unstable_by(|a, b| b.cmp(a));
    most.truncate(MOST_CHANGED);
    sample.extend(most.iter().map(|(_, address)| *address));
    let mut sample_entries = 0;
    for address in &sample {
        let mut found = Blocks::default();
        for (_, shard) in index.account_history_shards(*address)? {
            shard
                .iter()
                .filter(|block| *block < marker)
                .for_each(|block| {
                    found.insert(block);
                });
        }
        let truth = &truth[usize::from(address[0])][address];
        if (0..marker).any(|block| truth.contains(block) != found.contains(block)) {
            differ(format!("{address}: differs when read by its key"));
        }
        sample_entries += found.len();
    }
    // Accounts nobody changed: random ones, and neighbours of changed ones in key order.
    let mut unchanged = 0;
    for i in 0..SAMPLE {
        let mut address = sample[i];
        address[19] ^= 1;
        for address in [Address::from(rng.random::<[u8; 20]>()), address] {
            if truth[usize::from(address[0])].contains_key(&address) {
                continue;
            }
            unchanged += 1;
            if !index.account_history_shards(address)?.is_empty() {
                differ(format!(
                    "{address}: no block changed it, but the index has a row"
                ));
            }
        }
    }
    ensure!(
        checked > 0 && entries > 0 && unchanged > 0,
        "nothing was compared"
    );

    println!(
        "sample (seed {seed}): {SAMPLE} drawn and the {} changed most ({} to {} times), \
         {sample_entries} entries; {unchanged} accounts never changed",
        most.len(),
        most.last().map_or(0, |(len, _)| *len),
        most.first().map_or(0, |(len, _)| *len),
    );
    println!("accounts with more than one shard: {sharded}; untrusted entries at or above the marker: {untrusted}");
    differences += check_storage(&files, &index, tip, contract)?;
    println!(
        "INDEX CHECK {} {checked} accounts, {entries} entries, {differences} differences, \
         index through block {}, {:.1} s",
        if differences == 0 { "PASS" } else { "FAIL" },
        marker - 1,
        start.elapsed().as_secs_f64()
    );
    Ok(differences == 0)
}

/// The stored account changesets read by position: the data file, `.off` (one byte, then a `u64` a
/// row and one more) and `.csoff` (first row and number of rows, `u64` each, a block).
struct Rows {
    data: File,
    offsets: File,
    blocks: Vec<(u64, u64)>,
}

impl Rows {
    fn open(copy: &Path, tip: BlockNumber) -> Result<Self> {
        ensure!(tip < 500_000, "more than one changeset file");
        let path = copy.join("static_files/static_file_account-change-sets_0_499999");
        let blocks: Vec<(u64, u64)> = std::fs::read(path.with_extension("csoff"))?
            .chunks_exact(16)
            .map(|b| (word(&b[..8]), word(&b[8..])))
            .take(tip as usize + 1)
            .collect();
        ensure!(
            blocks.len() as u64 == tip + 1,
            "changesets of {} blocks",
            blocks.len()
        );
        let offsets = File::open(path.with_extension("off"))?;
        let mut width = [0];
        offsets.read_exact_at(&mut width, 0)?;
        ensure!(width == [8], "offsets of {width:?} bytes");
        Ok(Self {
            data: File::open(&path)?,
            offsets,
            blocks,
        })
    }

    /// The addresses of the rows `from..to` of a block.
    fn read(&self, block: BlockNumber, from: u64, to: u64) -> Result<Vec<Address>> {
        let first = self.blocks[block as usize].0;
        let mut offsets = vec![0; (to - from + 1) as usize * 8];
        self.offsets
            .read_exact_at(&mut offsets, 1 + (first + from) * 8)?;
        let offsets: Vec<u64> = offsets.chunks_exact(8).map(word).collect();
        let (start, end) = (offsets[0], offsets[offsets.len() - 1]);
        ensure!(
            start <= end && end - start <= (to - from) * 200,
            "offsets of block {block}"
        );
        let mut data = vec![0; (end - start) as usize];
        self.data.read_exact_at(&mut data, start)?;
        let addresses = offsets
            .windows(2)
            .map(|row| {
                let at = row[0].wrapping_sub(start) as usize;
                data.get(at..at.saturating_add(20))
                    .map(Address::from_slice)
                    .ok_or_else(|| eyre!("a short row in block {block}"))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            addresses.is_sorted(),
            "rows of block {block} are not sorted by address"
        );
        Ok(addresses)
    }

    /// The addresses in `range` that `block` changed. `place` is where in a block, as a part of
    /// its rows, the range was last found.
    fn find(
        &self,
        block: BlockNumber,
        range: &(Address, Address),
        place: &mut f64,
    ) -> Result<Vec<Address>> {
        let len = self.blocks[block as usize].1;
        let mut margin = 250;
        loop {
            let guess = (*place * len as f64) as u64;
            let (from, to) = (
                guess.saturating_sub(margin).min(len),
                (guess + margin).min(len),
            );
            let rows = self.read(block, from, to)?;
            // Both ends must be seen, or be the block's own.
            let low = from == 0 || rows.first().is_some_and(|first| *first < range.0);
            let high = to == len || rows.last().is_some_and(|last| *last > range.1);
            if low && high {
                let a = rows.partition_point(|address| *address < range.0);
                let b = rows.partition_point(|address| *address <= range.1);
                if len > 1_000 {
                    *place = (from + (a + b) as u64 / 2) as f64 / len as f64;
                }
                return Ok(rows[a..b].to_vec());
            }
            margin *= 2;
        }
    }
}

/// A little-endian number.
fn word(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |word, byte| word << 8 | u64::from(*byte))
}

/// This process's processor time in seconds and its reads in MB: asked for, and from the disk.
fn cost() -> Result<(f64, f64, f64)> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let fields = stat
        .rsplit(')')
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let ticks: f64 = fields
        .skip(11)
        .take(2)
        .filter_map(|ticks| ticks.parse::<f64>().ok())
        .sum();
    let io = std::fs::read_to_string("/proc/self/io")?;
    let mb = |name: &str| {
        io.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<f64>().ok())
            .map(|bytes| bytes / 1e6)
            .ok_or_else(|| eyre!("no {name} in /proc/self/io"))
    };
    Ok((ticks / 100.0, mb("rchar:")?, mb("read_bytes:")?))
}

fn light(copy: &Path, through: BlockNumber, seed: u64, contract: Option<Address>) -> Result<bool> {
    let start = Instant::now();
    let reach = Reach::read(copy)?;
    let (tip, marker) = (reach.tip, reach.marker());
    println!(
        "tip {tip}; index marker {:?}; written beside the batches: {}",
        reach.gap, reach.lagging
    );
    let rows = Rows::open(copy, tip)?;
    let last_loaded = rows.blocks.iter().rposition(|(_, rows)| *rows >= LOADED);
    let last_loaded = last_loaded.ok_or_else(|| eyre!("no loaded block"))? as u64;
    let must_reach = through.max(last_loaded);
    let most = rows.blocks.iter().map(|(_, rows)| *rows).max().unwrap_or(1);

    // The ranges, and the accounts of the last, empty block: they change in every block.
    let mut rng = StdRng::seed_from_u64(seed);
    let width = u64::MAX / most * (SAMPLE as u64 * 5 / 4 / RANGES);
    let mut ranges: Vec<(Address, Address)> = Vec::new();
    for _ in 0..RANGES {
        let from = rng.random_range(0..u64::MAX - width);
        let (mut low, mut high) = (Address::ZERO, Address::repeat_byte(u8::MAX));
        low[..8].copy_from_slice(&from.to_be_bytes());
        high[..8].copy_from_slice(&(from + width).to_be_bytes());
        ranges.push((low, high));
    }
    let always = rows.blocks[tip as usize].1;
    ensure!(
        (1..=100).contains(&always),
        "the last block changed {always} accounts"
    );
    ranges.extend(
        rows.read(tip, 0, always)?
            .into_iter()
            .map(|address| (address, address)),
    );

    // Reading by position gives what the node's own reader gives, on the last loaded block too.
    let files = StaticFileProviderBuilder::read_only(copy.join("static_files"))
        .build::<EthPrimitives>()
        .wrap_err("static files")?;
    for block in [last_loaded, tip] {
        let own = rows.read(block, 0, rows.blocks[block as usize].1)?;
        ensure!(
            own == changed(&files, block)?,
            "the rows of block {block} are read wrongly"
        );
    }

    let index = rocksdb(copy, true)?;
    let (mut accounts, mut entries, mut pairs, mut untrusted) = (0u64, 0u64, 0u64, 0u64);
    let (mut sharded, mut differences) = (0u64, 0u64);
    let mut differ = |what: String| {
        differences += 1;
        if differences <= SHOWN {
            println!("DIFFERENCE {what}");
        }
    };
    if marker <= must_reach || tip < must_reach || marker > tip + 1 {
        differ(format!(
            "marker {marker}, block {must_reach} to be reached, tip {tip}"
        ));
    }
    for range in &ranges {
        let mut truth: BTreeMap<Address, Blocks> = BTreeMap::new();
        let mut high = [0; 8];
        high.copy_from_slice(&range.0[..8]);
        let mut place = u64::from_be_bytes(high) as f64 / u64::MAX as f64;
        for block in 0..=tip {
            for address in rows.find(block, range, &mut place)? {
                truth.entry(address).or_default().insert(block);
            }
        }
        let mut found: BTreeMap<Address, (Blocks, Option<BlockNumber>, u64)> = BTreeMap::new();
        for row in index.iter_from::<tables::AccountsHistory>(ShardedKey::new(range.0, 0))? {
            let (key, shard) = row?;
            if key.key > range.1 {
                break;
            }
            let (blocks, last, shards) = found.entry(key.key).or_default();
            *shards += 1;
            for block in shard.iter() {
                if last.is_some_and(|last| last >= block) || block > tip {
                    differ(format!(
                        "{}: entry {block} after {last:?}, tip {tip}",
                        key.key
                    ));
                } else {
                    blocks.insert(block);
                }
                *last = Some(block);
            }
            let highest = key.highest_block_number;
            if highest != u64::MAX && Some(highest) != *last {
                differ(format!(
                    "{}: shard key {highest}, last entry {last:?}",
                    key.key
                ));
            }
        }
        for address in truth.keys().chain(found.keys()).collect::<BTreeSet<_>>() {
            let none = Blocks::default();
            let changed = truth.get(address).unwrap_or(&none);
            let claimed = found.get(address).map_or(&none, |(blocks, ..)| blocks);
            for block in 0..marker.min(tip + 1) {
                if changed.contains(block) != claimed.contains(block) {
                    let which = if changed.contains(block) {
                        "not"
                    } else {
                        "only"
                    };
                    differ(format!("{address}: block {block} is {which} in the index"));
                }
            }
            accounts += 1;
            pairs += tip + 1;
            entries += changed.iter().filter(|block| *block < marker).count() as u64;
            untrusted += claimed.iter().filter(|block| *block >= marker).count() as u64;
            sharded += u64::from(found.get(address).is_some_and(|(.., shards)| *shards > 1));
        }
    }
    ensure!(
        accounts >= SAMPLE as u64 && entries > 0,
        "only {accounts} accounts: no sample"
    );
    differences += check_storage(&files, &index, tip, contract)?;
    let (cpu, asked, disk) = cost()?;
    println!(
        "sample (seed {seed}): all accounts in {RANGES} address ranges (the first from {}) and \
         {always} that change in every block; {pairs} pairs of account and block looked at; {sharded} accounts with more \
         than one shard; {untrusted} untrusted entries at or above the marker",
        ranges[0].0
    );
    println!("cost: {cpu:.2} s of processor, {asked:.0} MB read, {disk:.0} MB from the disk");
    println!(
        "INDEX CHECK {} {accounts} accounts, {entries} entries, {differences} differences, index \
         through block {}, {:.1} s, light",
        if differences == 0 { "PASS" } else { "FAIL" },
        marker - 1,
        start.elapsed().as_secs_f64()
    );
    Ok(differences == 0)
}

/// Puts one fault into a copy.
fn spoil(copy: &Path, fault: &str, n: u64) -> Result<()> {
    if fault == "marker" {
        let db = open_db(
            copy.join("db"),
            DatabaseArguments::new(ClientVersion::default()),
        )?;
        let tx = db.tx_mut()?;
        tx.put::<tables::StageCheckpoints>(GAP.to_string(), StageCheckpoint::new(n))?;
        tx.commit()?;
        println!("marker set to {n}");
        return Ok(());
    }
    let index = rocksdb(copy, false)?;
    if fault == "slot" {
        // A slot that changed in more blocks than this one, or its row would be empty.
        for row in index.iter::<tables::StoragesHistory>()? {
            let (key, shard) = row?;
            let mut blocks: Vec<BlockNumber> = shard.iter().collect();
            let Some(at) = blocks.iter().position(|block| *block == n) else {
                continue;
            };
            if blocks.len() < 3 || at + 1 == blocks.len() {
                continue;
            }
            blocks.remove(at);
            println!(
                "{} slot {}: entry {n} removed",
                key.address, key.sharded_key.key
            );
            let key = StorageShardedKey::new(
                key.address,
                key.sharded_key.key,
                key.sharded_key.highest_block_number,
            );
            index.put::<tables::StoragesHistory>(key, &BlockNumberList::new_pre_sorted(blocks))?;
            return Ok(());
        }
        bail!("no slot with a row that holds block {n} among others");
    }
    // The n-th row.
    let (key, shard) = index
        .iter::<tables::AccountsHistory>()?
        .nth(n as usize)
        .ok_or_else(|| eyre!("the index has no row {n}"))??;
    let mut blocks: Vec<BlockNumber> = shard.iter().collect();
    match fault {
        "drop" => {
            let gone = blocks.remove(blocks.len() / 2);
            println!("{}: entry {gone} removed", key.key);
        }
        "add" => {
            let new = (1..)
                .find(|block| !blocks.contains(block))
                .unwrap_or_default();
            blocks.push(new);
            blocks.sort_unstable();
            println!("{}: entry {new} added", key.key);
        }
        "stray" => {
            let mut address = key.key;
            address[19] ^= 1;
            index.put::<tables::AccountsHistory>(ShardedKey::new(address, u64::MAX), &shard)?;
            println!("{address}: a row added");
            return Ok(());
        }
        _ => bail!("unknown fault {fault}"),
    }
    index.put::<tables::AccountsHistory>(key, &BlockNumberList::new_pre_sorted(blocks))?;
    Ok(())
}

fn run() -> Result<bool> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [command, copy, rest @ ..] = args.as_slice() else {
        bail!("see the head of the source")
    };
    let copy = Path::new(copy);
    ensure!(
        copy.join("SCRATCH-COPY").is_file(),
        "{} is not a scratch copy",
        copy.display()
    );
    let (mut through, mut seed, mut contract) = (None, 20_261_224, None);
    if !matches!(*command, "spoil" | "answers") {
        let mut rest = rest.iter();
        while let Some(arg) = rest.next() {
            let mut value = || rest.next().ok_or_else(|| eyre!("{arg} needs a value"));
            match *arg {
                "--seed" => seed = value()?.parse()?,
                "--contract" => contract = Some(value()?.parse()?),
                block if through.is_none() => through = Some(block.parse()?),
                _ => bail!("see the head of the source"),
            }
        }
    }
    match (*command, rest) {
        ("check", _) if through.is_some() => {
            check(copy, through.unwrap_or_default(), seed, contract)
        }
        ("light", _) if through.is_some() => {
            light(copy, through.unwrap_or_default(), seed, contract)
        }
        ("reads", _) if through.is_none() => {
            let contract = contract.ok_or_else(|| eyre!("reads needs --contract"))?;
            reads(copy, contract, seed)
        }
        ("answers", [queries]) => answers(copy, Path::new(queries)),
        ("spoil", [fault, n]) => spoil(copy, fault, n.parse()?).map(|()| true),
        _ => bail!("see the head of the source"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            println!("INDEX CHECK FAIL could not be done: {err:#}");
            ExitCode::FAILURE
        }
    }
}
