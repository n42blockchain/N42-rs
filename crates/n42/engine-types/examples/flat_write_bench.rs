// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The flat account table's writer pass, alone: a table of 2^22 ways on 2 MB
//! pages (`MADV_HUGEPAGE`), blocks of 190,000 random accounts (half of them
//! the previous block's, the rest new), written by 16 tasks.
//!
//! Two passes are timed per block on fresh accounts each time:
//! - `puts`: the stage-0 pass as first shipped -- `Pass::put` per account
//!   from 2048-account chunks on the pool, one shared counter, no prefetch;
//! - `parts`: `Pass::write_parts` -- 16 source parts binned by table part,
//!   then one task a table part with the buckets prefetched ahead.
//!
//! ```text
//! cargo run --release -p n42-engine-types --example flat_write_bench -- [accounts] [threads] [blocks]
//! cargo run --release -p n42-engine-types --example flat_write_bench -- capacity [live] [accounts]
//! ```
//!
//! `capacity`: the overflow at 2^22, 2^23 and 2^24 ways. A pool of `live`
//! accounts (default 2,030,000, the fleet7 bench's), blocks of `accounts`
//! (default 190,000) drawn from it at random and written; after a warm-up,
//! each block's accounts are looked up at the tip before it is written, and
//! the share the table lost to a full bucket is reported.
#![allow(missing_docs)]

use alloy_primitives::{Address, U256};
use evm2::evm::AccountInfo;
use n42_engine_types::flat_table::{BlockId, FlatTable};
use rayon::prelude::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn hash(i: u64) -> alloy_primitives::B256 {
    alloy_primitives::B256::left_padding_from(&i.to_be_bytes())
}

fn block(n: u64) -> BlockId {
    BlockId { number: n, hash: hash(n), parent: hash(n - 1) }
}

fn stats(name: &str, mut us: Vec<u64>, accounts: usize) {
    us.sort_unstable();
    let med = us[us.len() / 2];
    let p90 = us[us.len() * 9 / 10];
    println!(
        "{name:>6}: median {med:>6} us  p90 {p90:>6} us  min {:>6} us  ({:.1} ns/account at the median)",
        us[0],
        med as f64 * 1000.0 / accounts as f64
    );
}

fn capacity(live: usize, accounts: usize) {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let pool: Vec<Address> = (0..live)
        .map(|_| {
            let mut bytes = [0u8; 20];
            bytes[..8].copy_from_slice(&rng.next().to_le_bytes());
            bytes[8..16].copy_from_slice(&rng.next().to_le_bytes());
            bytes[16..].copy_from_slice(&rng.next().to_le_bytes()[..4]);
            Address::from(bytes)
        })
        .collect();
    println!("capacity: {live} live accounts, {accounts} a block, 40 warm-up blocks, 20 measured");
    for log2 in [22u32, 23, 24] {
        let table = FlatTable::new(1 << log2);
        let (mut looked, mut found, mut full) = (0u64, 0u64, 0u64);
        for n in 1..=60u64 {
            let block_keys: Vec<Address> = (0..accounts).map(|_| pool[(rng.next() % live as u64) as usize]).collect();
            if n > 40 {
                let reader = table.open(n - 1, hash(n - 1)).expect("the tip");
                for key in &block_keys {
                    looked += 1;
                    match table.lookup(&reader, key) {
                        Ok(_) => found += 1,
                        Err((n42_engine_types::flat_table::Reason::BucketFull, _)) => full += 1,
                        Err(_) => {}
                    }
                }
            }
            let pass = table.begin(block(n)).expect("contiguous");
            let info = AccountInfo { nonce: 1, balance: U256::from(n), ..Default::default() };
            for key in &block_keys {
                pass.put(key, Some(&info));
            }
            pass.finish();
        }
        println!(
            "  2^{log2} ways (load {:.2} a bucket): found {:.2}%, bucket_full {:.2}%, other {:.2}%",
            live as f64 / (1u64 << (log2 - 1)) as f64,
            100.0 * found as f64 / looked as f64,
            100.0 * full as f64 / looked as f64,
            100.0 * (looked - found - full) as f64 / looked as f64
        );
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("capacity") {
        let args: Vec<usize> = std::env::args().skip(2).filter_map(|a| a.parse().ok()).collect();
        capacity(args.first().copied().unwrap_or(2_030_000), args.get(1).copied().unwrap_or(190_000));
        return;
    }
    let args: Vec<usize> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let accounts = args.first().copied().unwrap_or(190_000);
    let threads = args.get(1).copied().unwrap_or(16);
    let blocks = args.get(2).copied().unwrap_or(40);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("pool");
    let table = FlatTable::new(1 << 22);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut previous: Vec<Address> = Vec::new();
    let next_block = |rng: &mut Rng, previous: &mut Vec<Address>| -> Vec<(Address, AccountInfo)> {
        let mut out: Vec<Address> = previous.iter().take(accounts / 2).copied().collect();
        while out.len() < accounts {
            let mut bytes = [0u8; 20];
            bytes[..8].copy_from_slice(&rng.next().to_le_bytes());
            bytes[8..16].copy_from_slice(&rng.next().to_le_bytes());
            bytes[16..].copy_from_slice(&rng.next().to_le_bytes()[..4]);
            out.push(Address::from(bytes));
        }
        // Shuffle so the reused half is not first.
        for i in (1..out.len()).rev() {
            out.swap(i, (rng.next() % (i as u64 + 1)) as usize);
        }
        previous.clone_from(&out);
        out.into_iter()
            .map(|a| (a, AccountInfo { nonce: rng.next() % 1000, balance: U256::from(rng.next()), ..Default::default() }))
            .collect()
    };
    // Fill the table to its steady state (every way taken) first.
    let warm = (1usize << 22) / accounts + 4;
    let mut n = 0u64;
    for _ in 0..warm {
        n += 1;
        let items = next_block(&mut rng, &mut previous);
        let pass = table.begin(block(n)).expect("contiguous");
        pool.install(|| items.par_chunks(2048).for_each(|c| c.iter().for_each(|(a, i)| pass.put(a, Some(i)))));
        pass.finish();
    }
    println!("table 2^22 ways, {accounts} accounts a block, {threads} tasks, {blocks} blocks each, warmed {warm} blocks");
    let (mut puts, mut parts, mut bin, mut put) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for round in 0..blocks * 2 {
        n += 1;
        let items = next_block(&mut rng, &mut previous);
        let pass = table.begin(block(n)).expect("contiguous");
        let at = std::time::Instant::now();
        if round % 2 == 0 {
            pool.install(|| items.par_chunks(2048).for_each(|c| c.iter().for_each(|(a, i)| pass.put(a, Some(i)))));
            puts.push(at.elapsed().as_micros() as u64);
        } else {
            let per = items.len().div_ceil(16);
            let source = |part: usize, f: &mut dyn FnMut(&Address, Option<&AccountInfo>)| {
                for (a, i) in items.iter().skip(part * per).take(per) {
                    f(a, Some(i));
                }
            };
            let times = pool.install(|| pass.write_parts(16, &source));
            parts.push(at.elapsed().as_micros() as u64);
            bin.push(times.bin_us);
            put.push(times.put_us);
        }
        pass.finish();
    }
    stats("puts", puts, accounts);
    stats("parts", parts, accounts);
    stats("  bin", bin, accounts);
    stats("  put", put, accounts);
}
