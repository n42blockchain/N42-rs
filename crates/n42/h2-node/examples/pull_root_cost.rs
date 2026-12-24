// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the transactions root of one pulled block costs.
//!
//! ```text
//! cargo run --release -p n42-h2-node --example pull_root_cost
//! ```
//!
//! The shapes are full blocks at 30M and at 480M gas (plain transfers, and
//! calldata of zeros, the longest there is) and one of 163,000 transfers of 160
//! bytes. The transactions are bytes of the right length and number.

use std::time::Instant;

use alloy_primitives::Bytes;

fn main() {
    let shapes = [
        ("30M, transfers", 1_428, 110),
        ("30M, zero calldata", 2, 1_498_200),
        ("480M, transfers", 22_857, 110),
        ("480M, zero calldata", 32, 1_497_900),
        ("163,000 transfers", 163_000, 160),
    ];
    for (name, count, len) in shapes {
        let transactions: Vec<Bytes> = (0..count)
            .map(|n: u32| {
                let mut tx = vec![0u8; len];
                tx[..4].copy_from_slice(&n.to_le_bytes());
                tx.into()
            })
            .collect();
        let mut times: Vec<_> = (0..9)
            .map(|_| {
                let at = Instant::now();
                std::hint::black_box(alloy_consensus::proofs::ordered_trie_root_encoded(&transactions));
                at.elapsed()
            })
            .collect();
        times.sort_unstable();
        println!("{name:22} {:>10} bytes  median {:?}  worst {:?}", count as usize * len, times[4], times[8]);
    }
}
