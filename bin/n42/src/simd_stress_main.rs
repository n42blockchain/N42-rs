// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-simd-stress <threads> <seconds> [yield-every] [churn-bytes]`: the node's
//! `eth_sendRawTransaction` pure functions looped against known answers with
//! no node in the process (see `n42::simd_stress`). Exits 1 on any mismatch.

use n42::simd_stress::{compute, stress_loop, Counts, FIXTURE};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<u64> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let threads = args.first().copied().unwrap_or(64);
    let seconds = args.get(1).copied().unwrap_or(300);
    let yield_every = args.get(2).copied().unwrap_or(64);
    let churn = args.get(3).copied().unwrap_or(0) as usize;
    let Ok(want) = compute(FIXTURE) else {
        eprintln!("fixture failed at start");
        std::process::exit(2);
    };
    let (counts, stop) = (Counts::default(), AtomicBool::new(false));
    let started = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                stress_loop(&want, yield_every, churn, &counts, &stop, &|step, got| {
                    println!("MISMATCH {step:?} at {:.1}s: {got:?}", started.elapsed().as_secs_f64())
                })
            });
        }
        let mut last = 0;
        while started.elapsed() < Duration::from_secs(seconds) {
            std::thread::sleep(Duration::from_secs(10));
            let runs = counts.runs.load(Ordering::Relaxed);
            println!(
                "simd +{:4.0}s: runs {runs} ({:.0}/s), mismatches {}",
                started.elapsed().as_secs_f64(),
                (runs - last) as f64 / 10.0,
                counts.mismatches.load(Ordering::Relaxed)
            );
            last = runs;
        }
        stop.store(true, Ordering::Relaxed);
    });
    let (runs, bad) = (counts.runs.load(Ordering::Relaxed), counts.mismatches.load(Ordering::Relaxed));
    println!("simd done: {threads} threads, yield every {yield_every}, churn {churn}, {runs} runs, {bad} mismatches");
    if bad > 0 {
        std::process::exit(1);
    }
}
