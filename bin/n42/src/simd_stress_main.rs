// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-simd-stress <threads> <seconds> [yield-every] [churn-bytes]`: the node's
//! `eth_sendRawTransaction` pure functions looped against known answers with
//! no node in the process (see `n42::simd_stress`). Exits 1 on any mismatch.
//!
//! `n42-simd-stress random <cpu,cpu,...> <seconds>`: one thread pinned to
//! each listed CPU decodes fresh pseudo-random 147-byte inputs with
//! const-hex and compares with a byte-at-a-time decode -- the data varies as
//! a request's does, which the fixed-fixture loops above do not.
//!
//! `n42-simd-stress canary <threads> <seconds> [yield 0|1]`: the ymm canary
//! (`n42::ymm_canary`) on that many threads.
//!
//! `n42-simd-stress cores <seconds-per-cpu> [first] [last]`: one thread pinned
//! to each CPU in turn with the rest of the box idle, so that CPU runs at its
//! highest boost; prints the mismatches per CPU. Finds a core that computes
//! wrong (single bit flips) only when it boosts alone.
//!
//! `n42-simd-stress net <connections> <seconds>`: the same check on the far
//! side of loopback TCP, as the node meets a request: client threads write
//! the fixture as lines, a tokio runtime's tasks read them and run every step
//! on what arrived. Splits "the box corrupts vector work on threads doing
//! network I/O" from "something in the node's process".

use n42::simd_stress::{compute, stress_loop, Counts, FIXTURE};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("random") {
        random_mode();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("canary") {
        canary_mode();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("cores") {
        cores_mode();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("net") {
        net_mode();
        return;
    }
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

fn net_mode() {
    use std::io::Write;
    use tokio::io::AsyncBufReadExt;
    let args: Vec<u64> = std::env::args().skip(2).filter_map(|a| a.parse().ok()).collect();
    let connections = args.first().copied().unwrap_or(16);
    let seconds = args.get(1).copied().unwrap_or(300);
    let Ok(want) = compute(FIXTURE) else {
        eprintln!("fixture failed at start");
        std::process::exit(2);
    };
    let want: &'static n42::simd_stress::Answers = Box::leak(Box::new(want));
    let counts: &'static Counts = Box::leak(Box::default());
    let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let started = Instant::now();
    runtime.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(stream).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let got = compute(&line);
                    if let Some(step) = n42::simd_stress::first_difference(want, &got) {
                        counts.mismatches.fetch_add(1, Ordering::Relaxed);
                        let held = got.as_ref().map(|a| a.sender);
                        println!(
                            "MISMATCH {step:?} at {:.1}s: line intact {} sender {held:?}",
                            started.elapsed().as_secs_f64(),
                            line == FIXTURE
                        );
                    }
                    counts.runs.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let batch: String = std::iter::repeat_n(format!("{FIXTURE}\n"), 500).collect();
    let clients: Vec<_> = (0..connections)
        .map(|_| {
            let batch = batch.clone();
            std::thread::spawn(move || {
                let Ok(mut stream) = std::net::TcpStream::connect(addr) else { return };
                while !stop.load(Ordering::Relaxed) {
                    if stream.write_all(batch.as_bytes()).is_err() {
                        return;
                    }
                }
            })
        })
        .collect();
    let mut last = 0;
    while started.elapsed() < Duration::from_secs(seconds) {
        std::thread::sleep(Duration::from_secs(10));
        let runs = counts.runs.load(Ordering::Relaxed);
        println!(
            "net +{:4.0}s: runs {runs} ({:.0}/s), mismatches {}",
            started.elapsed().as_secs_f64(),
            (runs - last) as f64 / 10.0,
            counts.mismatches.load(Ordering::Relaxed)
        );
        last = runs;
    }
    stop.store(true, Ordering::Relaxed);
    for client in clients {
        let _ = client.join();
    }
    let (runs, bad) = (counts.runs.load(Ordering::Relaxed), counts.mismatches.load(Ordering::Relaxed));
    println!("net done: {connections} connections, {runs} runs, {bad} mismatches");
    runtime.shutdown_background();
    if bad > 0 {
        std::process::exit(1);
    }
}

fn cores_mode() {
    let args: Vec<usize> = std::env::args().skip(2).filter_map(|a| a.parse().ok()).collect();
    let seconds = args.first().copied().unwrap_or(5) as u64;
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let first = args.get(1).copied().unwrap_or(0);
    let last = args.get(2).copied().unwrap_or(cpus - 1);
    let Ok(want) = compute(FIXTURE) else {
        eprintln!("fixture failed at start");
        std::process::exit(2);
    };
    let mut total_bad = 0;
    for cpu in first..=last {
        let (counts, stop) = (Counts::default(), AtomicBool::new(false));
        std::thread::scope(|s| {
            s.spawn(|| {
                if n42_core_layout::pin_current_thread_to(&[cpu]).is_err() {
                    println!("cpu {cpu}: cannot pin");
                    return;
                }
                stress_loop(&want, 0, 4096, &counts, &stop, &|step, got| {
                    println!("MISMATCH cpu {cpu} {step:?}: {:?}", got.as_ref().map(|a| a.sender))
                });
            });
            std::thread::sleep(Duration::from_secs(seconds));
            stop.store(true, Ordering::Relaxed);
        });
        let (runs, bad) = (counts.runs.load(Ordering::Relaxed), counts.mismatches.load(Ordering::Relaxed));
        total_bad += bad;
        println!("cpu {cpu:3}: runs {runs}, mismatches {bad}");
    }
    println!("cores done: cpus {first}..={last}, {seconds} s each, {total_bad} mismatches");
    if total_bad > 0 {
        std::process::exit(1);
    }
}

fn canary_mode() {
    use n42::ymm_canary::{canary_loop, CanaryCounts};
    let args: Vec<u64> = std::env::args().skip(2).filter_map(|a| a.parse().ok()).collect();
    let threads = args.first().copied().unwrap_or(64);
    let seconds = args.get(1).copied().unwrap_or(300);
    let syscall_between = args.get(2).copied().unwrap_or(1) != 0;
    let (counts, stop) = (CanaryCounts::default(), AtomicBool::new(false));
    let started = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                canary_loop(1 << 16, syscall_between, &counts, &stop, &|lanes, changed| {
                    println!("FLIP at {:.1}s lanes {lanes:#010x} {changed:?}", started.elapsed().as_secs_f64())
                })
            });
        }
        while started.elapsed() < Duration::from_secs(seconds) {
            std::thread::sleep(Duration::from_secs(10));
            println!(
                "canary +{:4.0}s: holds {}, flips {}",
                started.elapsed().as_secs_f64(),
                counts.holds.load(Ordering::Relaxed),
                counts.flips.load(Ordering::Relaxed)
            );
        }
        stop.store(true, Ordering::Relaxed);
    });
    let flips = counts.flips.load(Ordering::Relaxed);
    println!("canary done: {threads} threads, {} holds, {flips} flips", counts.holds.load(Ordering::Relaxed));
    if flips > 0 {
        std::process::exit(1);
    }
}

fn random_mode() {
    let mut args = std::env::args().skip(2);
    let cpus: Vec<usize> = args.next().unwrap_or_default().split(',').filter_map(|c| c.parse().ok()).collect();
    let seconds: u64 = args.next().and_then(|s| s.parse().ok()).unwrap_or(300);
    let stop = AtomicBool::new(false);
    let started = Instant::now();
    let results: Vec<(usize, u64, u64)> = std::thread::scope(|s| {
        let handles: Vec<_> = cpus
            .iter()
            .map(|&cpu| {
                let stop = &stop;
                s.spawn(move || {
                    if n42_core_layout::pin_current_thread_to(&[cpu]).is_err() {
                        return (cpu, 0, 0);
                    }
                    let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ cpu as u64;
                    let (mut runs, mut bad) = (0u64, 0u64);
                    let mut bytes = [0u8; 147];
                    while !stop.load(Ordering::Relaxed) {
                        for b in &mut bytes {
                            state ^= state << 13;
                            state ^= state >> 7;
                            state ^= state << 17;
                            *b = state as u8;
                        }
                        let text = format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
                        match alloy_primitives::hex::decode(&text) {
                            Ok(got) if got == bytes => {}
                            Ok(got) => {
                                bad += 1;
                                let at: Vec<String> = got
                                    .iter()
                                    .zip(&bytes)
                                    .enumerate()
                                    .filter(|(_, (g, w))| g != w)
                                    .map(|(i, (g, w))| format!("{i}:{w:02x}->{g:02x}"))
                                    .collect();
                                println!("MISMATCH cpu {cpu} at {:.1}s {at:?}", started.elapsed().as_secs_f64());
                            }
                            Err(err) => {
                                bad += 1;
                                println!("REFUSED cpu {cpu} at {:.1}s {err}", started.elapsed().as_secs_f64());
                            }
                        }
                        runs += 1;
                    }
                    (cpu, runs, bad)
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(seconds));
        stop.store(true, Ordering::Relaxed);
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    let mut total = 0;
    for (cpu, runs, bad) in results {
        total += bad;
        println!("cpu {cpu:3}: runs {runs}, mismatches {bad}");
    }
    println!("random done: {seconds} s, {total} mismatches");
    if total > 0 {
        std::process::exit(1);
    }
}
