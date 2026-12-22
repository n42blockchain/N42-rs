// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spins `threads` registered threads for `secs` seconds under
//! `N42_EXEC_SAMPLER` and writes one file: a check of the sampler, its
//! handler cost and `scripts/exec-sampler-reduce.py` without a node.
//! `N42_EXEC_SAMPLER=499 N42_EXEC_SAMPLER_DIR=/tmp/x cargo run --release -p n42-exec-sampler --example spin -- 4 3`

use std::{hint::black_box, time::{Duration, Instant}};

#[inline(never)]
fn inner(x: u64) -> u64 {
    (0..2000u64).fold(x, |a, i| black_box(a.wrapping_mul(6364136223846793005).wrapping_add(i)))
}

#[inline(never)]
fn outer(until: Instant) -> u64 {
    let mut x = 1;
    while Instant::now() < until {
        x = inner(x);
    }
    x
}

fn main() {
    let mut args = std::env::args().skip(1);
    let threads: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(4);
    let secs: u64 = args.next().and_then(|v| v.parse().ok()).unwrap_or(3);
    assert!(n42_exec_sampler::enabled(), "set N42_EXEC_SAMPLER=<hz>");
    let until = Instant::now() + Duration::from_secs(secs);
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            std::thread::spawn(move || {
                n42_exec_sampler::register_current_thread();
                outer(until)
            })
        })
        .collect();
    for h in handles {
        black_box(h.join().expect("a spinner"));
    }
    println!("{}", n42_exec_sampler::flush_now().expect("a file").display());
}
