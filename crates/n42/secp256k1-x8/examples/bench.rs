// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-core recovery cost, x8 kernel against the fallback (libsecp256k1),
//! at batch 8 and 64. Single thread; pin it to one CPU (never core 99,
//! CPUs 99/227 on this host):
//!
//! ```text
//! cargo build --release -p n42-secp256k1-x8 --example bench
//! taskset -c 8 $CARGO_TARGET_DIR/release/examples/bench
//! ```

use n42_secp256k1_x8::{
    RecoverInput, recover_pubkeys, recover_pubkeys_fallback, x8_supported,
};
use secp256k1_030 as secp;
use std::time::Instant;

const SIGS: usize = 64 * 128;
const ROUNDS: usize = 5;

fn signatures() -> Vec<RecoverInput> {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut b32 = || {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&next().to_le_bytes());
        }
        b
    };
    (0..SIGS)
        .map(|_| {
            let key = loop {
                if let Ok(k) = secp::SecretKey::from_slice(&b32()) {
                    break k;
                }
            };
            let msg = b32();
            let (id, c) = secp::SECP256K1
                .sign_ecdsa_recoverable(&secp::Message::from_digest(msg), &key)
                .serialize_compact();
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            r.copy_from_slice(&c[..32]);
            s.copy_from_slice(&c[32..]);
            RecoverInput::new(msg, r, s, i32::from(id) as u8)
        })
        .collect()
}

type Recover = fn(&[RecoverInput]) -> Vec<Result<[u8; 64], n42_secp256k1_x8::RecoverError>>;

/// Best of `ROUNDS` passes over every signature, in microseconds per signature.
fn time(items: &[RecoverInput], batch: usize, f: Recover) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..ROUNDS {
        let t = Instant::now();
        let mut ok = 0usize;
        for chunk in items.chunks(batch) {
            ok += f(chunk).iter().filter(|r| r.is_ok()).count();
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / items.len() as f64;
        assert_eq!(ok, items.len());
        best = best.min(us);
    }
    best
}

fn main() {
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    if cpus != 1 {
        eprintln!("warning: {cpus} CPUs available; pin with taskset -c <cpu> for a per-core number");
    }
    let items = signatures();
    assert_eq!(recover_pubkeys(&items), recover_pubkeys_fallback(&items));
    println!("x8 supported: {}  signatures: {}  best of {ROUNDS}", x8_supported(), items.len());
    for batch in [8, 64] {
        let x8 = time(&items, batch, recover_pubkeys);
        let fb = time(&items, batch, recover_pubkeys_fallback);
        println!("batch {batch:>2}: x8 {x8:6.2} us/sig  fallback {fb:6.2} us/sig  speedup {:.2}x", fb / x8);
    }
}
