// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compiles gov5's `recover_x8.c` (byte-exact copy, see the README).
//!
//! No `-m` target flags are passed: the file enables
//! `avx512f,avx512ifma,avx512dq,avx512vl,avx512bw,bmi2` itself with a
//! `#pragma GCC target` / `#pragma clang attribute` region around the vector
//! code, and keeps its scalar mod-n code on the baseline target on purpose
//! (the file's comment: under the AVX-512 target GCC keeps those 64-bit
//! temporaries in vector registers and they run three times slower). The
//! Rust side only calls in after runtime feature detection.

fn main() {
    println!("cargo:rerun-if-changed=csrc/recover_x8.c");
    println!("cargo:rerun-if-changed=csrc/recover_x8.h");
    println!("cargo::rustc-check-cfg=cfg(n42_x8_kernel)");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if arch != "x86_64" {
        return;
    }
    println!("cargo:rustc-cfg=n42_x8_kernel");
    cc::Build::new()
        .file("csrc/recover_x8.c")
        .include("csrc")
        // gov5 builds it with cgo `-O3`.
        .opt_level(3)
        .warnings(false)
        .compile("n42_secp256k1_x8");
}
