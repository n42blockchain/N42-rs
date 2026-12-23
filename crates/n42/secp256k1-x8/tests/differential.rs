// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random differential test: the batch API (kernel + fallback) against the
//! node's current recovery, item by item.
//!
//! Default run: 100,000 inputs. The full run (10,000,000; `N42_SECP_X8_DIFF_N`
//! overrides, `N42_SECP_X8_SEED` replays):
//!
//! ```text
//! taskset -c 0-98,100-226,228-255 cargo test --release -p n42-secp256k1-x8 \
//!     --test differential -- --ignored --nocapture
//! ```

#![allow(missing_docs)]

mod common;

fn run(default_total: u64) {
    let total = std::env::var("N42_SECP_X8_DIFF_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default_total);
    let seed = common::seed();
    let started = std::time::Instant::now();
    let c = common::differential(total, seed);
    eprintln!(
        "x8 supported {} | items {} equal {} ok-equal {} rejected-equal {} kernel-handled {} alloy-checked {} | {:.1}s",
        n42_secp256k1_x8::x8_supported(),
        c.items,
        c.equal,
        c.ok_equal,
        c.rejected_equal,
        c.kernel_handled,
        c.alloy_checked,
        started.elapsed().as_secs_f64()
    );
    assert_eq!(c.items, total);
    assert_eq!(c.equal, c.items);
    assert!(c.rejected_equal > 0 && c.ok_equal > 0);
    if n42_secp256k1_x8::x8_supported() {
        // Most real signatures must go through the kernel, or the run
        // compares the fallback with itself.
        assert!(c.kernel_handled * 2 > c.ok_equal, "kernel handled too few: {c:?}");
    } else {
        eprintln!("WARNING: AVX-512 IFMA not available; only the fallback was compared");
    }
}

#[test]
fn differential_100k() {
    run(100_000);
}

#[test]
#[ignore = "10M signatures; run explicitly (see the file comment)"]
fn differential_10m() {
    run(10_000_000);
}
