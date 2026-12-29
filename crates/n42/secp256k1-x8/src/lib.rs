// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Batched secp256k1 public-key recovery with AVX-512 IFMA.
//!
//! This crate links gov5's eight-lane recovery kernel (`csrc/recover_x8.c`, a
//! byte-exact copy; provenance and hashes in the README) and wraps it in a
//! safe batch API. The kernel never guesses: a lane it does not handle
//! (recovery id 2 or 3, `r` or `s` out of `[1, n)`, `r` not an x-coordinate
//! on the curve, a degenerate point addition, a result at infinity) is
//! reported as not handled and recovered here with [`recover_pubkey_reference`],
//! which is the libsecp256k1 call alloy-consensus makes for a transaction
//! sender (`alloy_consensus::crypto::secp256k1::recover_signer_unchecked`,
//! secp256k1 0.30). The result is therefore that of the reference for every
//! input, including which inputs are rejected.
//!
//! The kernel runs only when the CPU reports `avx512f`, `avx512ifma`,
//! `avx512dq`, `avx512vl`, `avx512bw` and `bmi2` at runtime
//! ([`x8_supported`]); otherwise every call goes to the reference path.
//!
//! The batch functions recover "unchecked" (high `s` accepted), like
//! `recover_signer_unchecked`; [`recover_addresses_eip2`] adds the EIP-2
//! low-`s` rule of `recover_signer`.
//!
//! Nothing in the node calls this crate yet. A caller wiring it in is
//! expected to gate it on [`knob_enabled`] (`N42_SECP_X8`, default off).

pub mod keccak;

use alloy_primitives::{Address, keccak256};
use secp256k1_030 as secp;
use std::sync::OnceLock;

/// Signatures per kernel call: the kernel shares one mod-n batch inversion,
/// the square-root chains and one mod-p batch inversion across a call of up
/// to 64 lanes.
pub const KERNEL_BATCH: usize = 64;

/// `secp256k1n / 2`, big-endian: the EIP-2 bound on `s`.
pub const SECP256K1N_HALF: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

/// The environment knob a caller gates the batch path on: `N42_SECP_X8=1`
/// turns it on, anything else (or unset) leaves it off.
pub const KNOB_ENV: &str = "N42_SECP_X8";

/// An uncompressed public key without its `0x04` tag: `X || Y`, big-endian.
pub type Pubkey = [u8; 64];

/// One signature to recover.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecoverInput {
    /// The 32-byte message digest that was signed.
    pub msg_hash: [u8; 32],
    /// Signature `r`, big-endian.
    pub r: [u8; 32],
    /// Signature `s`, big-endian.
    pub s: [u8; 32],
    /// Recovery id (y parity, plus 2 when `r` overflowed `n`).
    pub recid: u8,
}

impl RecoverInput {
    /// Builds an input from its parts.
    pub const fn new(msg_hash: [u8; 32], r: [u8; 32], s: [u8; 32], recid: u8) -> Self {
        Self { msg_hash, r, s, recid }
    }

    /// The 65-byte `[r || s || recid]` form the kernel reads.
    fn sig65(&self) -> [u8; 65] {
        let mut sig = [0u8; 65];
        sig[..32].copy_from_slice(&self.r);
        sig[32..64].copy_from_slice(&self.s);
        sig[64] = self.recid;
        sig
    }

    /// Whether `s` is above `secp256k1n / 2` (EIP-2).
    pub fn is_high_s(&self) -> bool {
        self.s > SECP256K1N_HALF
    }
}

/// Why a signature did not recover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoverError {
    /// The reference (libsecp256k1) rejects the signature.
    Invalid,
    /// `s` is above `secp256k1n / 2` ([`recover_addresses_eip2`] only).
    HighS,
}

impl std::fmt::Display for RecoverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid secp256k1 signature"),
            Self::HighS => f.write_str("signature s above secp256k1n/2"),
        }
    }
}

impl std::error::Error for RecoverError {}

#[cfg(n42_x8_kernel)]
mod ffi {
    unsafe extern "C" {
        pub(crate) fn n42_x8_init();
        pub(crate) fn n42_x8_recover(
            n: usize,
            msgs: *const u8,
            sigs: *const u8,
            pubs: *mut u8,
            ok: *mut u8,
        );
    }
}

/// Whether the kernel can run here: an `x86_64` build on a CPU (and OS)
/// with AVX-512 F/IFMA/DQ/VL/BW and BMI2. Detected once.
pub fn x8_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(detect)
}

#[cfg(n42_x8_kernel)]
fn detect() -> bool {
    std::arch::is_x86_feature_detected!("avx512f") &&
        std::arch::is_x86_feature_detected!("avx512ifma") &&
        std::arch::is_x86_feature_detected!("avx512dq") &&
        std::arch::is_x86_feature_detected!("avx512vl") &&
        std::arch::is_x86_feature_detected!("avx512bw") &&
        std::arch::is_x86_feature_detected!("bmi2")
}

#[cfg(not(n42_x8_kernel))]
const fn detect() -> bool {
    false
}

/// Whether `N42_SECP_X8=1` is set (read once). Off by default. Nothing in
/// this crate consults it; it is the gate for a caller that wires the batch
/// path in.
pub fn knob_enabled() -> bool {
    static KNOB: OnceLock<bool> = OnceLock::new();
    *KNOB.get_or_init(|| std::env::var(KNOB_ENV).is_ok_and(|v| v == "1"))
}

/// Builds the kernel's fixed-base table once. Returns whether the kernel can
/// run; the table is complete before any caller sees `true`.
fn kernel_ready() -> bool {
    #[cfg(n42_x8_kernel)]
    {
        static INIT: OnceLock<bool> = OnceLock::new();
        *INIT.get_or_init(|| {
            if !x8_supported() {
                return false;
            }
            // SAFETY: the CPU supports every target feature the kernel was
            // compiled for (checked above); `n42_x8_init` takes no arguments
            // and writes only its own static table, and `OnceLock` runs it
            // exactly once, to completion, before any `n42_x8_recover`.
            unsafe { ffi::n42_x8_init() };
            true
        })
    }
    #[cfg(not(n42_x8_kernel))]
    {
        false
    }
}

/// Runs the kernel on raw buffers: `ok.len()` = n signatures, `msgs` n
/// 32-byte digests, `sigs` n 65-byte `[r || s || recid]`, `pubs` n 65-byte
/// outputs (`0x04 || X || Y`). Sets `ok[i]` to 1 for a lane it recovered and
/// to 0 for one it did not (that lane's `pubs` bytes are left untouched).
/// Buffers may have any alignment and any length n.
///
/// Returns `false`, touching nothing, when the kernel cannot run here.
/// Exposed for the FFI-boundary tests and the fuzz target; callers want
/// [`recover_pubkeys`].
///
/// # Panics
///
/// When the buffer lengths do not agree with `ok.len()`.
#[doc(hidden)]
pub fn kernel_raw(msgs: &[u8], sigs: &[u8], pubs: &mut [u8], ok: &mut [u8]) -> bool {
    let n = ok.len();
    assert_eq!(msgs.len(), n * 32, "msgs must hold 32 bytes per signature");
    assert_eq!(sigs.len(), n * 65, "sigs must hold 65 bytes per signature");
    assert_eq!(pubs.len(), n * 65, "pubs must hold 65 bytes per signature");
    if !kernel_ready() {
        return false;
    }
    if n == 0 {
        return true;
    }
    #[cfg(n42_x8_kernel)]
    // SAFETY: `kernel_ready` confirmed the CPU features and completed
    // `n42_x8_init`. The kernel reads exactly 32n bytes from `msgs` and 65n
    // from `sigs`, writes at most 65n bytes to `pubs` and exactly n to `ok`
    // (lengths asserted above), uses byte loads/stores (`memcpy`) on these
    // buffers so their alignment does not matter, keeps no pointer after it
    // returns and is thread-safe (its only shared state is the read-only
    // table built by `n42_x8_init`).
    unsafe {
        ffi::n42_x8_recover(n, msgs.as_ptr(), sigs.as_ptr(), pubs.as_mut_ptr(), ok.as_mut_ptr());
    }
    true
}

/// Recovers one signature the way the node does today: the body of
/// alloy-consensus's `impl_secp256k1::recover_signer_unchecked` (libsecp256k1
/// through secp256k1 0.30, the same crate instance), returning the public key
/// instead of hashing it. Recovery ids 2 and 3 go to libsecp256k1 as such;
/// 4 and above are rejected. High `s` is accepted.
pub fn recover_pubkey_reference(item: &RecoverInput) -> Result<Pubkey, RecoverError> {
    let id = secp::ecdsa::RecoveryId::try_from(i32::from(item.recid))
        .map_err(|_| RecoverError::Invalid)?;
    let mut compact = [0u8; 64];
    compact[..32].copy_from_slice(&item.r);
    compact[32..].copy_from_slice(&item.s);
    let sig = secp::ecdsa::RecoverableSignature::from_compact(&compact, id)
        .map_err(|_| RecoverError::Invalid)?;
    let public = secp::SECP256K1
        .recover_ecdsa(&secp::Message::from_digest(item.msg_hash), &sig)
        .map_err(|_| RecoverError::Invalid)?;
    let ser = public.serialize_uncompressed();
    let mut out = [0u8; 64];
    out.copy_from_slice(&ser[1..]);
    Ok(out)
}

/// Recovers every input with [`recover_pubkey_reference`] (no kernel).
pub fn recover_pubkeys_fallback(items: &[RecoverInput]) -> Vec<Result<Pubkey, RecoverError>> {
    items.iter().map(recover_pubkey_reference).collect()
}

/// Recovers the public keys of `items`, in order: with the kernel in calls of
/// up to [`KERNEL_BATCH`] when [`x8_supported`], the lanes it does not handle
/// (and every input when it cannot run) with [`recover_pubkey_reference`].
/// Any length is accepted. High `s` is accepted.
pub fn recover_pubkeys(items: &[RecoverInput]) -> Vec<Result<Pubkey, RecoverError>> {
    recover_pubkeys_with_stats(items, &mut BatchStats::default())
}

/// What a batch recovery did, added to by the `*_with_stats` functions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchStats {
    /// Kernel calls (each up to [`KERNEL_BATCH`] inputs).
    pub kernel_calls: u64,
    /// Inputs recovered.
    pub items: u64,
    /// Inputs that took the reference path: the lanes the kernel did not
    /// handle, and every input when it cannot run.
    pub fallback_items: u64,
}

/// [`recover_pubkeys`], adding what it did to `stats`.
pub fn recover_pubkeys_with_stats(
    items: &[RecoverInput],
    stats: &mut BatchStats,
) -> Vec<Result<Pubkey, RecoverError>> {
    let mut out = Vec::with_capacity(items.len());
    stats.items += items.len() as u64;
    if !kernel_ready() {
        out.extend(items.iter().map(recover_pubkey_reference));
        stats.fallback_items += items.len() as u64;
        return out;
    }
    for chunk in items.chunks(KERNEL_BATCH) {
        stats.kernel_calls += 1;
        stats.fallback_items += recover_chunk(chunk, &mut out);
    }
    out
}

/// One kernel call over up to [`KERNEL_BATCH`] inputs, results appended.
/// Returns how many inputs took the reference path.
fn recover_chunk(chunk: &[RecoverInput], out: &mut Vec<Result<Pubkey, RecoverError>>) -> u64 {
    let n = chunk.len();
    debug_assert!(n <= KERNEL_BATCH);
    let mut msgs = [0u8; KERNEL_BATCH * 32];
    let mut sigs = [0u8; KERNEL_BATCH * 65];
    let mut pubs = [0u8; KERNEL_BATCH * 65];
    let mut ok = [0u8; KERNEL_BATCH];
    for (i, item) in chunk.iter().enumerate() {
        msgs[32 * i..32 * i + 32].copy_from_slice(&item.msg_hash);
        sigs[65 * i..65 * i + 65].copy_from_slice(&item.sig65());
    }
    let ran = kernel_raw(&msgs[..32 * n], &sigs[..65 * n], &mut pubs[..65 * n], &mut ok[..n]);
    let mut fallback = 0;
    for (i, item) in chunk.iter().enumerate() {
        let lane = &pubs[65 * i..65 * i + 65];
        if ran && ok[i] == 1 && lane[0] == 4 {
            let mut key = [0u8; 64];
            key.copy_from_slice(&lane[1..]);
            out.push(Ok(key));
        } else {
            out.push(recover_pubkey_reference(item));
            fallback += 1;
        }
    }
    fallback
}

/// The Ethereum address of a public key: the last 20 bytes of its Keccak-256.
pub fn pubkey_to_address(key: &Pubkey) -> Address {
    Address::from_slice(&keccak256(key)[12..])
}

/// [`recover_pubkeys`], hashed to addresses. Matches
/// `alloy_consensus::crypto::secp256k1::recover_signer_unchecked` item by
/// item (high `s` accepted).
pub fn recover_addresses(items: &[RecoverInput]) -> Vec<Result<Address, RecoverError>> {
    recover_pubkeys(items).into_iter().map(|r| r.map(|key| pubkey_to_address(&key))).collect()
}

/// [`recover_addresses`] with the EIP-2 rule of
/// `alloy_consensus::crypto::secp256k1::recover_signer`: an input whose `s`
/// is above `secp256k1n / 2` is [`RecoverError::HighS`], whether or not it
/// would recover.
pub fn recover_addresses_eip2(items: &[RecoverInput]) -> Vec<Result<Address, RecoverError>> {
    recover_addresses_eip2_with_stats(items, keccak::Lanes::One, &mut BatchStats::default())
}

/// [`recover_addresses_eip2`], adding what it did to `stats`, with the keys
/// hashed `lanes` at a time.
pub fn recover_addresses_eip2_with_stats(
    items: &[RecoverInput],
    lanes: keccak::Lanes,
    stats: &mut BatchStats,
) -> Vec<Result<Address, RecoverError>> {
    let keys = recover_pubkeys_with_stats(items, stats);
    // One hash an input, so that they stay in step; that of no key is unused.
    let messages: Vec<&[u8]> = keys.iter().map(|key| key.as_ref().map_or(&[][..], <[u8; 64]>::as_slice)).collect();
    let hashes = keccak::keccak256_each(&messages, lanes);
    keys.iter()
        .zip(hashes)
        .zip(items)
        .map(|((key, hash), item)| match key {
            _ if item.is_high_s() => Err(RecoverError::HighS),
            Ok(_) => Ok(Address::from_slice(&hash[12..])),
            Err(error) => Err(*error),
        })
        .collect()
}
