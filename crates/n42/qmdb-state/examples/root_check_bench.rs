// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! What the pre-persist mislabel check costs: one read of the tree's root
//! right after a block was applied (`QmdbForest::check_before_persisting`,
//! gated today to blocks of at most `FOREST_TRACE_SMALL_OPS` operations).
//!
//! Builds a tree of `--accounts` gov5 account leaves, then for each block
//! size in `--ops` (comma-separated) applies `--blocks` blocks of that many
//! account updates and times, after each, the first `root()` read (what the
//! check pays) and `--reads` further reads (the steady state), in ns.
//!
//! ```text
//! cargo run --release -p n42-qmdb-state --example root_check_bench -- \
//!     --accounts 4000000 --ops 1000,5000,20000 --blocks 8
//! ```

#![allow(missing_docs, clippy::print_stdout, clippy::print_stderr)]

use std::time::Instant;

use n42_twig_core::qmdb_compat::{encode_gov5_account_value, gov5_account_key, QmdbCompatTree, QmdbOps};

fn address(n: u64) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[..8].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
    a[12..].copy_from_slice(&n.to_be_bytes());
    a
}

fn ops_for(accounts: impl Iterator<Item = u64>, round: u64) -> QmdbOps {
    let mut ops = QmdbOps::new();
    for n in accounts {
        ops.push_with(gov5_account_key(&address(n)), |out| {
            let mut balance = [0u8; 32];
            balance[16..24].copy_from_slice(&(n ^ round).to_be_bytes());
            out.extend_from_slice(&encode_gov5_account_value(round, &balance, &[0u8; 32]));
        });
    }
    ops
}

fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values.get(values.len() / 2).copied().unwrap_or(0)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut accounts = 4_000_000u64;
    let mut sizes = vec![1_000u64, 5_000, 20_000];
    let mut blocks = 8u64;
    let mut reads = 200u64;
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--accounts" => accounts = value.replace('_', "").parse()?,
            "--ops" => sizes = value.split(',').map(|v| v.replace('_', "").parse()).collect::<Result<_, _>>()?,
            "--blocks" => blocks = value.parse()?,
            "--reads" => reads = value.parse()?,
            other => return Err(format!("unknown flag {other}").into()),
        }
    }
    let built_at = Instant::now();
    let mut tree = QmdbCompatTree::new();
    let mut next = 0u64;
    while next < accounts {
        let end = (next + 250_000).min(accounts);
        let mut ops = ops_for(next..end, 0);
        ops.sort();
        tree.apply_ops_phased(&ops)?;
        next = end;
    }
    println!(
        "accounts {accounts} slots {} twigs ~{} built in {} ms rayon {}",
        tree.next_slot(),
        tree.next_slot().div_ceil(2048),
        built_at.elapsed().as_millis(),
        rayon::current_num_threads()
    );
    let mut round = 1u64;
    let mut cursor = 0u64;
    for &size in &sizes {
        let (mut applies, mut firsts, mut steadies) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..blocks {
            // A stride through the accounts, so a block touches many twigs.
            let stride = (accounts / size).max(1);
            let start = cursor;
            let picked = (0..size).map(move |i| (start + i * stride) % accounts);
            cursor += 1;
            let mut ops = ops_for(picked, round);
            round += 1;
            ops.sort();
            let at = Instant::now();
            let (root, _undo) = tree.apply_ops_recorded(&ops)?;
            applies.push(at.elapsed().as_micros() as u64);
            let at = Instant::now();
            let again = tree.root();
            firsts.push(at.elapsed().as_nanos() as u64);
            assert_eq!(again, root);
            let at = Instant::now();
            for _ in 0..reads {
                std::hint::black_box(tree.root());
            }
            steadies.push((at.elapsed().as_nanos() / u128::from(reads.max(1))) as u64);
        }
        println!(
            "ops {size}: apply median {} us; root() after the apply median {} ns (min {} max {}); steady {} ns",
            median(&mut applies),
            median(&mut firsts.clone()),
            firsts.iter().min().copied().unwrap_or(0),
            firsts.iter().max().copied().unwrap_or(0),
            median(&mut steadies),
        );
    }
    Ok(())
}
