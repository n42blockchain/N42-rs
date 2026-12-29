// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The FFI boundary under proptest: arbitrary lengths, buffers at arbitrary
//! (mis)alignments with canaries around them, arbitrary bytes. The kernel
//! must write only inside `pubs[..65n]` and `ok[..n]`, only set flags 0 or 1,
//! leave an unhandled lane's output untouched, and agree with the reference
//! on every lane it handles. The fuzz target under `fuzz/` does the same
//! with coverage guidance.

#![allow(missing_docs)]

mod common;

use common::{Rng, random_input};
use n42_secp256k1_x8::{
    RecoverInput, kernel_raw, recover_pubkey_reference, recover_pubkeys, recover_pubkeys_fallback,
    x8_supported,
};
use proptest::prelude::*;

const CANARY: u8 = 0xA5;
const GUARD: usize = 96;

/// A buffer of `len` bytes at `offset` inside a canary-filled allocation.
struct Placed {
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl Placed {
    fn new(offset: usize, len: usize) -> Self {
        Self { buf: vec![CANARY; GUARD + offset + len + GUARD], at: GUARD + offset, len }
    }
    fn get(&self) -> &[u8] {
        &self.buf[self.at..self.at + self.len]
    }
    fn get_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.at..self.at + self.len]
    }
    fn guards_intact(&self) -> bool {
        self.buf[..self.at].iter().all(|&b| b == CANARY) &&
            self.buf[self.at + self.len..].iter().all(|&b| b == CANARY)
    }
}

/// Runs the kernel on `msgs` / `sigs` (`n = msgs.len() / 32`) placed at the
/// given offsets and checks every boundary property.
fn check_raw(msgs_bytes: &[u8], sigs_bytes: &[u8], offs: [usize; 4]) -> Result<(), TestCaseError> {
    let n = msgs_bytes.len() / 32;
    let mut msgs = Placed::new(offs[0], 32 * n);
    msgs.get_mut().copy_from_slice(msgs_bytes);
    let mut sigs = Placed::new(offs[1], 65 * n);
    sigs.get_mut().copy_from_slice(sigs_bytes);
    let mut pubs = Placed::new(offs[2], 65 * n);
    let mut ok = Placed::new(offs[3], n);
    let msgs_before = msgs.buf.clone();
    let sigs_before = sigs.buf.clone();
    let ran = kernel_raw(msgs.get(), sigs.get(), pubs.get_mut(), ok.get_mut());
    prop_assert_eq!(ran, x8_supported());
    prop_assert!(msgs.buf == msgs_before, "kernel wrote to msgs");
    prop_assert!(sigs.buf == sigs_before, "kernel wrote to sigs");
    prop_assert!(pubs.guards_intact(), "kernel wrote outside pubs");
    prop_assert!(ok.guards_intact(), "kernel wrote outside ok");
    if !ran {
        return Ok(());
    }
    for i in 0..n {
        let s = &sigs_bytes[65 * i..65 * i + 65];
        let mut it = RecoverInput::default();
        it.msg_hash.copy_from_slice(&msgs_bytes[32 * i..32 * i + 32]);
        it.r.copy_from_slice(&s[..32]);
        it.s.copy_from_slice(&s[32..64]);
        it.recid = s[64];
        let want = recover_pubkey_reference(&it);
        let flag = ok.get()[i];
        let lane = &pubs.get()[65 * i..65 * i + 65];
        prop_assert!(flag <= 1, "ok flag {}", flag);
        if flag == 1 {
            let w = want.map_err(|_| TestCaseError::fail(format!("handled a rejected input {it:?}")))?;
            prop_assert_eq!(lane[0], 4);
            prop_assert!(lane[1..] == w, "key mismatch for {:?}", it);
        } else {
            prop_assert!(lane.iter().all(|&b| b == CANARY), "unhandled lane written");
        }
    }
    Ok(())
}

fn encode(items: &[RecoverInput]) -> (Vec<u8>, Vec<u8>) {
    let mut m = Vec::with_capacity(32 * items.len());
    let mut s = Vec::with_capacity(65 * items.len());
    for it in items {
        m.extend_from_slice(&it.msg_hash);
        s.extend_from_slice(&it.r);
        s.extend_from_slice(&it.s);
        s.push(it.recid);
    }
    (m, s)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Generated inputs (real, mutated and garbage signatures).
    #[test]
    fn raw_kernel_generated(n in 0usize..200, seed in any::<u64>(), offs in prop::array::uniform4(0usize..64)) {
        let mut rng = Rng(seed);
        let items: Vec<_> = (0..n).map(|_| random_input(&mut rng)).collect();
        let (m, s) = encode(&items);
        check_raw(&m, &s, offs)?;
        prop_assert_eq!(recover_pubkeys(&items), recover_pubkeys_fallback(&items));
    }

    /// Arbitrary bytes as digests and signatures.
    #[test]
    fn raw_kernel_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..(97 * 140)),
        offs in prop::array::uniform4(0usize..64),
    ) {
        let n = raw.len() / 97;
        check_raw(&raw[..32 * n], &raw[32 * n..97 * n], offs)?;
    }
}

#[test]
#[should_panic(expected = "sigs must hold 65 bytes per signature")]
fn raw_kernel_rejects_short_sigs() {
    let mut pubs = [0u8; 65];
    let mut ok = [0u8; 1];
    kernel_raw(&[0u8; 32], &[0u8; 64], &mut pubs, &mut ok);
}

#[test]
#[should_panic(expected = "pubs must hold 65 bytes per signature")]
fn raw_kernel_rejects_short_pubs() {
    let mut pubs = [0u8; 64];
    let mut ok = [0u8; 1];
    kernel_raw(&[0u8; 32], &[0u8; 65], &mut pubs, &mut ok);
}

#[test]
fn empty_batches() {
    assert!(recover_pubkeys(&[]).is_empty());
    let ran = kernel_raw(&[], &[], &mut [], &mut []);
    assert_eq!(ran, x8_supported());
}

#[test]
fn batch_stats_count_calls_items_and_fallbacks() {
    use n42_secp256k1_x8::{BatchStats, RecoverError, keccak::Lanes, pubkey_to_address, recover_addresses_eip2, recover_addresses_eip2_with_stats};
    let mut rng = Rng(0x5EED_0009);
    let mut items: Vec<_> = (0..130).map(|_| common::sign(&common::random_key(&mut rng), rng.b32())).collect();
    // Two inputs the kernel never handles: recovery id 2, and s = 0.
    items[3].recid = 2;
    items[70].s = [0u8; 32];
    // And one refused for its high s among those that recover.
    items[9].s = [0xff; 32];
    let want = recover_addresses_eip2(&items);
    let one_by_one: Vec<_> = items
        .iter()
        .map(|item| if item.is_high_s() { Err(RecoverError::HighS) } else { recover_pubkey_reference(item).map(|key| pubkey_to_address(&key)) })
        .collect();
    assert_eq!(want, one_by_one);
    for lanes in [Lanes::Four, Lanes::Eight] {
        assert_eq!(recover_addresses_eip2_with_stats(&items, lanes, &mut BatchStats::default()), want, "{lanes:?}");
    }
    let mut stats = BatchStats::default();
    let got = recover_addresses_eip2_with_stats(&items, Lanes::One, &mut stats);
    assert_eq!(got, want);
    assert_eq!(stats.items, 130);
    if x8_supported() {
        assert_eq!(stats.kernel_calls, 3);
        assert!(stats.fallback_items >= 2 && stats.fallback_items < 10, "{stats:?}");
    } else {
        assert_eq!((stats.kernel_calls, stats.fallback_items), (0, 130));
    }
}
