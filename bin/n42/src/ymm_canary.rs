// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A canary for vector register state: known patterns held in `ymm8`..`ymm15`
//! inside one asm block for millions of compares, so every interrupt,
//! softirq and preemption that lands on the thread happens while they are
//! live. A bit that changes names the kernel's (or the core's) handling of
//! saved vector state rather than any computation: the asm only compares.
//!
//! The hm8/hm9 hammer rounds caught single bits set (XOR 0x08 in the top byte
//! of a 128-bit lane) in const-hex's AVX2 decode output on the node's request
//! path. The patterns keep that bit clear in every lane's top byte so a set
//! one shows.
//!
//! `N42_YMM_CANARY=<threads>` runs canary threads in the node; standalone it
//! is `n42-simd-stress canary <threads> <seconds> [syscall]`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Eight 32-byte patterns, one per held register: varied bytes, bit 3 of
/// each 128-bit lane's top byte clear.
pub fn patterns() -> [[u8; 32]; 8] {
    let mut out = [[0u8; 32]; 8];
    for (r, reg) in out.iter_mut().enumerate() {
        for (i, byte) in reg.iter_mut().enumerate() {
            *byte = (r as u8).wrapping_mul(37) ^ (i as u8).wrapping_mul(91) ^ 0x5a;
        }
        reg[15] &= !0x08;
        reg[31] &= !0x08;
    }
    out
}

/// Holds the patterns in `ymm8`..`ymm15` for `spins` compare rounds. Returns
/// the OR of the byte lanes that differed (0: none) and the registers as they
/// were at the end.
///
/// # Safety
///
/// The CPU must support AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn hold(patterns: &[[u8; 32]; 8], spins: u64, out: &mut [[u8; 32]; 8]) -> u32 {
    let bad: u64;
    // SAFETY: reads 256 bytes at `p`, writes 256 bytes at `o`; the clobbered
    // vector registers are declared.
    unsafe {
        std::arch::asm!(
            "vmovdqu ymm8, [{p}]",
            "vmovdqu ymm9, [{p} + 32]",
            "vmovdqu ymm10, [{p} + 64]",
            "vmovdqu ymm11, [{p} + 96]",
            "vmovdqu ymm12, [{p} + 128]",
            "vmovdqu ymm13, [{p} + 160]",
            "vmovdqu ymm14, [{p} + 192]",
            "vmovdqu ymm15, [{p} + 224]",
            "xor {bad:e}, {bad:e}",
            "2:",
            "vpcmpeqb ymm0, ymm8, [{p}]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm9, [{p} + 32]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm10, [{p} + 64]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm11, [{p} + 96]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm12, [{p} + 128]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm13, [{p} + 160]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm14, [{p} + 192]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "vpcmpeqb ymm0, ymm15, [{p} + 224]",
            "vpmovmskb {t:e}, ymm0",
            "not {t:e}",
            "or {bad:e}, {t:e}",
            "dec {n}",
            "jnz 2b",
            "vmovdqu [{o}], ymm8",
            "vmovdqu [{o} + 32], ymm9",
            "vmovdqu [{o} + 64], ymm10",
            "vmovdqu [{o} + 96], ymm11",
            "vmovdqu [{o} + 128], ymm12",
            "vmovdqu [{o} + 160], ymm13",
            "vmovdqu [{o} + 192], ymm14",
            "vmovdqu [{o} + 224], ymm15",
            "vzeroupper",
            p = in(reg) patterns.as_ptr(),
            o = in(reg) out.as_mut_ptr(),
            n = inout(reg) spins.max(1) => _,
            bad = out(reg) bad,
            t = out(reg) _,
            out("ymm0") _, out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
            options(nostack),
        );
    }
    bad as u32
}

/// A changed byte: (register, byte, expected, found).
pub type Changed = (usize, usize, u8, u8);

/// Called on a flip with the differing lanes and the changed bytes.
pub type Report<'a> = &'a (dyn Fn(u32, Vec<Changed>) + Sync);

/// Counters of the canary threads.
#[derive(Debug, Default)]
pub struct CanaryCounts {
    /// Hold calls made.
    pub holds: AtomicU64,
    /// Hold calls in which some byte changed.
    pub flips: AtomicU64,
}

/// Holds and checks until `stop`; between holds a `sched_yield` when
/// `syscall_between`. `report(lanes, (reg, byte, want, got))` on a flip.
#[cfg(target_arch = "x86_64")]
pub fn canary_loop(
    spins: u64,
    syscall_between: bool,
    counts: &CanaryCounts,
    stop: &AtomicBool,
    report: Report<'_>,
) {
    if !std::arch::is_x86_feature_detected!("avx2") {
        return;
    }
    let want = patterns();
    let mut got = [[0u8; 32]; 8];
    while !stop.load(Ordering::Relaxed) {
        // SAFETY: AVX2 checked above.
        let lanes = unsafe { hold(&want, spins, &mut got) };
        counts.holds.fetch_add(1, Ordering::Relaxed);
        let mut changed = Vec::new();
        for (r, (w, g)) in want.iter().zip(&got).enumerate() {
            for (i, (a, b)) in w.iter().zip(g).enumerate() {
                if a != b {
                    changed.push((r + 8, i, *a, *b));
                }
            }
        }
        if lanes != 0 || !changed.is_empty() {
            counts.flips.fetch_add(1, Ordering::Relaxed);
            report(lanes, changed);
        }
        if syscall_between {
            std::thread::yield_now();
        }
    }
}

/// `N42_YMM_CANARY=<threads>` in the node.
pub fn spawn_in_node() {
    let threads = n42_env::parse::<usize>("N42_YMM_CANARY", 0);
    if threads == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let counts: &'static CanaryCounts = Box::leak(Box::default());
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        for t in 0..threads {
            let _ = std::thread::Builder::new().name(format!("n42-ymm-{t}")).spawn(move || {
                canary_loop(1 << 16, true, counts, stop, &|lanes, changed| {
                    tracing::warn!(target: "n42::ymm", lanes = format!("{lanes:#010x}"), ?changed, "ymm canary changed")
                })
            });
        }
        let _ = std::thread::Builder::new().name("n42-ymm-report".into()).spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                tracing::info!(
                    target: "n42::ymm",
                    threads,
                    holds = counts.holds.load(Ordering::Relaxed),
                    flips = counts.flips.load(Ordering::Relaxed),
                    "ymm canary",
                );
            }
        });
        tracing::info!(target: "n42::ymm", threads, "ymm canary threads running (N42_YMM_CANARY)");
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn a_held_pattern_comes_back_unchanged() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return;
        }
        let want = patterns();
        let mut got = [[0u8; 32]; 8];
        // SAFETY: AVX2 checked above.
        let lanes = unsafe { hold(&want, 1000, &mut got) };
        assert_eq!(lanes, 0);
        assert_eq!(got, want);
        assert!(want.iter().all(|r| r[15] & 0x08 == 0 && r[31] & 0x08 == 0));
    }
}
