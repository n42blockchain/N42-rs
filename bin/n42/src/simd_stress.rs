// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A self-check of the pure functions `eth_sendRawTransaction` runs, against
//! answers computed once at start.
//!
//! The rawtx hammer (hm1) saw a valid transaction refused about once in three
//! million requests -- the hex decode failing on valid hex, or the funds check
//! reading `have 0` for a funded sender -- and the same bytes accepted again.
//! Every step on that path is a pure function: hex decode, keccak, EIP-2718
//! decode, secp256k1 recovery, and (for the state read) hashing a key. This
//! loops them on several threads, yielding often so the threads migrate and
//! are switched in and out, and counts every result that differs from the
//! first one. A nonzero count with no node in the process says the box (CPU,
//! kernel context switching of vector state); zero standalone but nonzero
//! inside the node says something in the node's process.
//!
//! Run standalone as `n42-simd-stress <threads> <seconds> [yield-every] [churn-bytes]`, or
//! inside the node with `N42_SIMD_STRESS=<threads>` (runs forever, a warn line
//! per mismatch and an info line every 60 s).

use alloy_consensus::transaction::SignerRecoverable;
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{keccak256, Address, B256};
use n42_tx_types::N42PooledTxEnvelope;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A faucet transfer the hm1 hammer saw refused as `have 0` (nonce 4477507).
pub const FIXTURE: &str = "0x02f88f820477834452438405f5e100843b9aca00825208940000000000000000000000000000000000000042a011111111ffffffffffffffffffffffffffffffffffffffffffffffffffffffff80c001a0589bf086c46a4fc9a59bc6fbb324e0be24f7311461c76c44eaf431c04382d6fca0546d12a46530500d29a6577b00a5791675b12e5890435a77a4007bbed5b05e83";

/// What every step must produce for [`FIXTURE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answers {
    bytes: Vec<u8>,
    hash: B256,
    /// The recovered sender.
    pub sender: Address,
    sender_keccak: B256,
    sender_blake3: [u8; 32],
}

/// Which step gave a different answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `hex::decode` failed or gave other bytes.
    Hex,
    /// keccak of the bytes.
    Keccak,
    /// EIP-2718 decode.
    Decode,
    /// secp256k1 recovery.
    Recover,
    /// keccak of the sender (the hashed-state key).
    SenderKeccak,
    /// blake3 of the sender.
    Blake3,
}

/// Runs every step once.
pub fn compute(raw: &str) -> Result<Answers, Step> {
    let bytes = alloy_primitives::hex::decode(raw).map_err(|_| Step::Hex)?;
    let hash = keccak256(&bytes);
    let mut buf = bytes.as_slice();
    let tx = N42PooledTxEnvelope::decode_2718(&mut buf).map_err(|_| Step::Decode)?;
    let sender = tx.recover_signer().map_err(|_| Step::Recover)?;
    let sender_keccak = keccak256(sender);
    let sender_blake3 = *blake3::hash(sender.as_slice()).as_bytes();
    Ok(Answers { bytes, hash, sender, sender_keccak, sender_blake3 })
}

/// The first step at which `got` differs from `want`.
pub fn first_difference(want: &Answers, got: &Result<Answers, Step>) -> Option<Step> {
    match got {
        Err(step) => Some(*step),
        Ok(got) if got.bytes != want.bytes => Some(Step::Hex),
        Ok(got) if got.hash != want.hash => Some(Step::Keccak),
        Ok(got) if got.sender != want.sender => Some(Step::Recover),
        Ok(got) if got.sender_keccak != want.sender_keccak => Some(Step::SenderKeccak),
        Ok(got) if got.sender_blake3 != want.sender_blake3 => Some(Step::Blake3),
        Ok(_) => None,
    }
}

/// Counters shared by the stress threads.
#[derive(Debug, Default)]
pub struct Counts {
    /// Iterations run.
    pub runs: AtomicU64,
    /// Iterations whose answer differed.
    pub mismatches: AtomicU64,
}

/// Loops [`compute`] until `stop`, yielding every `yield_every` iterations
/// (with `churn` > 0 the input is first copied into a fresh allocation of up
/// to `churn` bytes);
/// `report` is called on every mismatch.
pub fn stress_loop(
    want: &Answers,
    yield_every: u64,
    churn: usize,
    counts: &Counts,
    stop: &AtomicBool,
    report: &(dyn Fn(Step, &Result<Answers, Step>) + Sync),
) {
    let mut i = 0u64;
    while !stop.load(Ordering::Relaxed) {
        // Churn: the input in fresh memory of a varying size each time, as a
        // request body is, so pages are allocated, purged and refaulted
        // under the loop instead of one hot buffer staying in cache.
        let got = if churn > 0 {
            let pad = (i as usize).wrapping_mul(4099) % churn;
            let mut fresh = String::with_capacity(pad + FIXTURE.len());
            fresh.extend(std::iter::repeat_n(' ', pad));
            fresh.push_str(FIXTURE);
            compute(&fresh[pad..])
        } else {
            compute(FIXTURE)
        };
        if let Some(step) = first_difference(want, &got) {
            counts.mismatches.fetch_add(1, Ordering::Relaxed);
            report(step, &got);
        }
        i += 1;
        if yield_every > 0 && i.is_multiple_of(yield_every) {
            std::thread::yield_now();
        }
        if i.is_multiple_of(1024) {
            counts.runs.fetch_add(1024, Ordering::Relaxed);
        }
    }
}

/// `N42_SIMD_STRESS=<threads>` in the node: that many threads loop the
/// self-check for the life of the process.
pub fn spawn_in_node() {
    let threads = n42_env::parse::<usize>("N42_SIMD_STRESS", 0);
    if threads == 0 {
        return;
    }
    let want = match compute(FIXTURE) {
        Ok(want) => &*Box::leak(Box::new(want)),
        Err(step) => return tracing::warn!(target: "n42::simd", ?step, "self-check fixture failed at start"),
    };
    let counts: &'static Counts = Box::leak(Box::default());
    let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    for t in 0..threads {
        let _ = std::thread::Builder::new().name(format!("n42-simd-{t}")).spawn(move || {
            stress_loop(want, 64, 1 << 20, counts, stop, &|step, got| {
                tracing::warn!(target: "n42::simd", ?step, got = ?got.as_ref().map(|a| a.sender), "self-check mismatch")
            })
        });
    }
    let _ = std::thread::Builder::new().name("n42-simd-report".into()).spawn(move || {
        let started = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(60));
            tracing::info!(
                target: "n42::simd",
                threads,
                runs = counts.runs.load(Ordering::Relaxed),
                mismatches = counts.mismatches.load(Ordering::Relaxed),
                secs = started.elapsed().as_secs(),
                "self-check",
            );
        }
    });
    tracing::info!(target: "n42::simd", threads, "self-check threads running (N42_SIMD_STRESS)");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixture_recovers_the_faucet_and_repeats() {
        let want = compute(FIXTURE).expect("fixture computes");
        let faucet: Address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".parse().expect("address");
        assert_eq!(want.sender, faucet);
        for _ in 0..100 {
            assert_eq!(first_difference(&want, &compute(FIXTURE)), None);
        }
    }

    #[test]
    fn a_short_stress_finds_nothing() {
        let want = compute(FIXTURE).expect("fixture computes");
        let (counts, stop) = (Counts::default(), AtomicBool::new(false));
        std::thread::scope(|s| {
            s.spawn(|| stress_loop(&want, 8, 4096, &counts, &stop, &|_, _| {}));
            std::thread::sleep(Duration::from_millis(200));
            stop.store(true, Ordering::Relaxed);
        });
        assert_eq!(counts.mismatches.load(Ordering::Relaxed), 0);
    }
}
