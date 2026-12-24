//! Offline check of the account-history index against the stored account changesets.
//!
//! ```text
//! history_index_check check <copy> <through> [--seed <n>]
//! history_index_check spoil <copy> drop|add|stray|marker <n>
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
//! `spoil` puts one fault into a copy, to show that `check` finds it.

#![allow(missing_docs)]

use alloy_primitives::{Address, BlockNumber};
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
    models::{sharded_key::NUM_OF_INDICES_IN_SHARD, ShardedKey},
    tables,
    transaction::{DbTx, DbTxMut},
    BlockNumberList,
};
use reth_ethereum_primitives::EthPrimitives;
use reth_provider::{
    providers::{RocksDBProvider, StaticFileProvider, StaticFileProviderBuilder},
    StaticFileSegment,
};
use reth_stages_types::StageCheckpoint;
use std::{collections::HashMap, path::Path, process::ExitCode, time::Instant};

/// The gap marker's key in `StageCheckpoints` (`providers/n42_persist.rs`).
const GAP: &str = "N42AccountHistoryGap";
/// Present while the index is written beside the batches.
const LAG: &str = "N42AccountHistoryLag";
/// A block that changed at least this many accounts is a loaded one.
const LOADED: u64 = 100_000;
const SAMPLE: usize = 2_000;
const MOST_CHANGED: usize = 100;
const SHOWN: u64 = 20;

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
        self.0.get(block as usize / 64).is_some_and(|word| word & (1 << (block % 64)) != 0)
    }

    fn iter(&self) -> impl Iterator<Item = BlockNumber> + '_ {
        (0..self.0.len() as u64 * 64).filter(|block| self.contains(*block))
    }

    /// The first few blocks of `self` that `other` lacks.
    fn missing_in(&self, other: &Self) -> Vec<BlockNumber> {
        self.iter().filter(|block| !other.contains(*block)).take(5).collect()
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
            Ok(tx.get::<tables::StageCheckpoints>(key.to_string())?.map(|c| c.block_number))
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
    let offset =
        jar.read_changeset_offset(block)?.ok_or_else(|| eyre!("no changeset of block {block}"))?;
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

fn check(copy: &Path, through: BlockNumber, seed: u64) -> Result<bool> {
    let start = Instant::now();
    let reach = Reach::read(copy)?;
    let (tip, marker) = (reach.tip, reach.marker());
    println!(
        "tip {tip}; index marker {}{}",
        reach.gap.map_or("none (index written with its blocks)".to_string(), |gap| gap.to_string()),
        if reach.lagging { ", index written beside the batches" } else { "" }
    );
    ensure!(tip > 0, "no blocks");

    // What the blocks changed, from the static files.
    let files = StaticFileProviderBuilder::read_only(copy.join("static_files"))
        .build::<EthPrimitives>()
        .wrap_err("static files")?;
    let highest = files.get_highest_static_file_block(StaticFileSegment::AccountChangeSets);
    ensure!(highest >= Some(tip), "changesets reach block {highest:?}, the tip is {tip}");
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
    let last_loaded = rows.iter().rposition(|rows| *rows >= LOADED).unwrap_or_default() as u64;
    let mut accounts: Vec<Address> = truth.iter().flat_map(|part| part.keys().copied()).collect();
    accounts.sort_unstable();
    println!(
        "changesets: blocks 0..={tip}, {} rows, {} accounts; last block with {LOADED} or more: \
         {last_loaded} ({:.1} s)",
        rows.iter().sum::<u64>(),
        accounts.len(),
        start.elapsed().as_secs_f64()
    );
    ensure!(accounts.len() >= SAMPLE, "only {} changed accounts: no sample", accounts.len());

    let mut differences = 0u64;
    let mut differ = |what: String| {
        differences += 1;
        if differences <= SHOWN {
            println!("DIFFERENCE {what}");
        }
    };
    let must_reach = through.max(last_loaded);
    if marker <= must_reach {
        differ(format!("the index is complete below block {marker} only, not through {must_reach}"));
    }
    if tip < must_reach || marker > tip + 1 {
        differ(format!("marker {marker} and block {must_reach} against the tip {tip}"));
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
                differ(format!("{address}: shard key {highest}, last entry {last:?}"));
            }
            if !more {
                break;
            }
            (key, shard) = rows.next().ok_or_else(|| eyre!("a row vanished"))??;
        }
        sharded += u64::from(shards > 1);
        let Some(truth) = truth[usize::from(address[0])].get(&address) else {
            differ(format!("{address}: no block changed it, but the index has {shards} rows"));
            continue;
        };
        let mut expected = Blocks::default();
        truth.iter().filter(|block| *block < marker).for_each(|block| {
            expected.insert(block);
        });
        let (missing, extra) = (expected.missing_in(&below), below.missing_in(&expected));
        if !missing.is_empty() || !extra.is_empty() {
            differ(format!("{address}: not in the index {missing:?}, only in the index {extra:?}"));
        }
        checked += 1;
        entries += expected.len();
        seen.insert(address, expected.len());
    }
    for address in &accounts {
        let first = truth[usize::from(address[0])][address].iter().next();
        if !seen.contains_key(address) && first.is_some_and(|block| block < marker) {
            differ(format!("{address}: changed in block {first:?}, but the index has no row"));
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
            shard.iter().filter(|block| *block < marker).for_each(|block| {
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
                differ(format!("{address}: no block changed it, but the index has a row"));
            }
        }
    }
    ensure!(checked > 0 && entries > 0 && unchanged > 0, "nothing was compared");

    println!(
        "sample (seed {seed}): {SAMPLE} drawn and the {} changed most ({} to {} times), \
         {sample_entries} entries; {unchanged} accounts never changed",
        most.len(),
        most.last().map_or(0, |(len, _)| *len),
        most.first().map_or(0, |(len, _)| *len),
    );
    println!("accounts with more than one shard: {sharded}; untrusted entries at or above the marker: {untrusted}");
    println!(
        "INDEX CHECK {} {checked} accounts, {entries} entries, {differences} differences, \
         index through block {}, {:.1} s",
        if differences == 0 { "PASS" } else { "FAIL" },
        marker - 1,
        start.elapsed().as_secs_f64()
    );
    Ok(differences == 0)
}

/// Puts one fault into a copy.
fn spoil(copy: &Path, fault: &str, n: u64) -> Result<()> {
    if fault == "marker" {
        let db = open_db(copy.join("db"), DatabaseArguments::new(ClientVersion::default()))?;
        let tx = db.tx_mut()?;
        tx.put::<tables::StageCheckpoints>(GAP.to_string(), StageCheckpoint::new(n))?;
        tx.commit()?;
        println!("marker set to {n}");
        return Ok(())
    }
    let index = rocksdb(copy, false)?;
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
            let new = (1..).find(|block| !blocks.contains(block)).unwrap_or_default();
            blocks.push(new);
            blocks.sort_unstable();
            println!("{}: entry {new} added", key.key);
        }
        "stray" => {
            let mut address = key.key;
            address[19] ^= 1;
            index.put::<tables::AccountsHistory>(ShardedKey::new(address, u64::MAX), &shard)?;
            println!("{address}: a row added");
            return Ok(())
        }
        _ => bail!("unknown fault {fault}"),
    }
    index.put::<tables::AccountsHistory>(key, &BlockNumberList::new_pre_sorted(blocks))?;
    Ok(())
}

fn run() -> Result<bool> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [command, copy, rest @ ..] = args.as_slice() else { bail!("see the head of the source") };
    let copy = Path::new(copy);
    ensure!(copy.join("SCRATCH-COPY").is_file(), "{} is not a scratch copy", copy.display());
    match (*command, rest) {
        ("check", [through]) => check(copy, through.parse()?, 20_261_224),
        ("check", [through, "--seed", seed]) => check(copy, through.parse()?, seed.parse()?),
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
