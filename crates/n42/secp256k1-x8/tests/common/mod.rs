// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared generators and the differential check.

#![allow(dead_code, unreachable_pub, missing_docs, clippy::missing_const_for_fn)]

use alloy_primitives::{Address, B256, Signature, U256};
use n42_secp256k1_x8::{
    RecoverError, RecoverInput, kernel_raw, recover_addresses, recover_addresses_eip2,
    recover_pubkey_reference, recover_pubkeys, recover_pubkeys_fallback, x8_supported,
};
use secp256k1_030 as secp;

/// The group order n, big-endian.
pub const N: [u8; 32] = hex32("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
/// The field prime p, big-endian.
pub const P: [u8; 32] = hex32("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
/// x(G), big-endian.
pub const GX: [u8; 32] = hex32("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");

pub const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex"),
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// a + b mod 2^256, big-endian.
pub fn add_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let t = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = t as u8;
        carry = t >> 8;
    }
    out
}

/// a - b mod 2^256, big-endian.
pub fn sub_be(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut t = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if t < 0 {
            t += 256;
            borrow = 1;
        }
        out[i] = t as u8;
    }
    out
}

pub fn small(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

/// Interesting 256-bit values for r, s and the digest.
pub fn special_values() -> Vec<[u8; 32]> {
    let one = small(1);
    let half = hex32("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0");
    let p_minus_n = sub_be(&P, &N);
    vec![
        [0u8; 32],
        one,
        small(2),
        small(7),
        sub_be(&N, &one),
        N,
        add_be(&N, &one),
        sub_be(&P, &one),
        P,
        add_be(&P, &one),
        [0xFF; 32],
        GX,
        half,
        add_be(&half, &one),
        p_minus_n,
        sub_be(&p_minus_n, &one),
    ]
}

/// splitmix64.
#[derive(Debug, Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            c.copy_from_slice(&w[..c.len()]);
        }
    }

    pub fn b32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        self.fill(&mut b);
        b
    }
}

pub fn random_key(rng: &mut Rng) -> secp::SecretKey {
    loop {
        if let Ok(k) = secp::SecretKey::from_slice(&rng.b32()) {
            return k;
        }
    }
}

/// A real recoverable signature of `msg` by `key` (libsecp256k1, low s).
pub fn sign(key: &secp::SecretKey, msg: [u8; 32]) -> RecoverInput {
    let sig = secp::SECP256K1.sign_ecdsa_recoverable(&secp::Message::from_digest(msg), key);
    let (id, compact) = sig.serialize_compact();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&compact[..32]);
    s.copy_from_slice(&compact[32..]);
    RecoverInput::new(msg, r, s, i32::from(id) as u8)
}

/// The same signature with s replaced by n - s and the parity flipped: a
/// valid high-s signature of the same key.
pub fn flip_high_s(item: &RecoverInput) -> RecoverInput {
    RecoverInput { s: sub_be(&N, &item.s), recid: item.recid ^ 1, ..*item }
}

pub fn pubkey_of(key: &secp::SecretKey) -> [u8; 64] {
    let pk = secp::PublicKey::from_secret_key(secp::SECP256K1, key);
    let mut out = [0u8; 64];
    out.copy_from_slice(&pk.serialize_uncompressed()[1..]);
    out
}

/// One random input from a mix of real, mutated and garbage signatures.
pub fn random_input(rng: &mut Rng) -> RecoverInput {
    let msg = rng.b32();
    match rng.below(16) {
        0..=8 => sign(&random_key(rng), msg),
        9 => flip_high_s(&sign(&random_key(rng), msg)),
        10 => {
            let mut it = sign(&random_key(rng), msg);
            it.recid ^= 1;
            it
        }
        11 => {
            let mut it = sign(&random_key(rng), msg);
            let bit = rng.below(3 * 256) as usize;
            let (field, at) = (bit / 256, bit % 256);
            let target = match field {
                0 => &mut it.r,
                1 => &mut it.s,
                _ => &mut it.msg_hash,
            };
            target[at / 8] ^= 1 << (at % 8);
            it
        }
        12 => RecoverInput::new(msg, rng.b32(), rng.b32(), rng.below(2) as u8),
        13 => RecoverInput::new(msg, rng.b32(), rng.b32(), rng.next_u64() as u8),
        14 => {
            let mut it = sign(&random_key(rng), msg);
            it.r = rng.b32();
            it
        }
        _ => {
            let sv = special_values();
            let mut it = sign(&random_key(rng), msg);
            match rng.below(4) {
                0 => it.r = sv[rng.below(sv.len() as u64) as usize],
                1 => it.s = sv[rng.below(sv.len() as u64) as usize],
                2 => it.msg_hash = sv[rng.below(sv.len() as u64) as usize],
                _ => it.recid = rng.below(5) as u8,
            }
            it
        }
    }
}

/// Counts of one differential run.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counts {
    pub items: u64,
    pub equal: u64,
    pub ok_equal: u64,
    pub rejected_equal: u64,
    pub kernel_handled: u64,
    pub alloy_checked: u64,
}

impl Counts {
    pub fn add(&mut self, o: &Self) {
        self.items += o.items;
        self.equal += o.equal;
        self.ok_equal += o.ok_equal;
        self.rejected_equal += o.rejected_equal;
        self.kernel_handled += o.kernel_handled;
        self.alloy_checked += o.alloy_checked;
    }
}

fn alloy_sig(it: &RecoverInput) -> Signature {
    Signature::new(U256::from_be_bytes(it.r), U256::from_be_bytes(it.s), it.recid == 1)
}

fn describe(it: &RecoverInput) -> String {
    format!(
        "msg {} r {} s {} recid {}",
        hex(&it.msg_hash),
        hex(&it.r),
        hex(&it.s),
        it.recid
    )
}

/// Checks a batch every way: the batch API against the reference, item by
/// item (including which are rejected); the raw kernel's handled lanes
/// against the reference; addresses against alloy-consensus's
/// `recover_signer_unchecked` / `recover_signer` (recovery ids 0 and 1, the
/// only ones an alloy `Signature` can carry). Panics with the input on any
/// difference.
pub fn check_batch(batch: &[RecoverInput]) -> Counts {
    let mut c = Counts { items: batch.len() as u64, ..Counts::default() };
    let want = recover_pubkeys_fallback(batch);
    let got = recover_pubkeys(batch);
    assert_eq!(want.len(), batch.len());
    assert_eq!(got.len(), batch.len());
    for (i, it) in batch.iter().enumerate() {
        assert_eq!(want[i], recover_pubkey_reference(it));
        assert!(
            got[i] == want[i],
            "MISMATCH lane {i} of {}: {}\n got  {:?}\n want {:?}",
            batch.len(),
            describe(it),
            got[i].map(|k| hex(&k)),
            want[i].map(|k| hex(&k)),
        );
        c.equal += 1;
        if want[i].is_ok() {
            c.ok_equal += 1;
        } else {
            c.rejected_equal += 1;
        }
    }

    // The raw kernel: a lane it reports handled must be one the reference
    // recovers, with the same key.
    if x8_supported() {
        let n = batch.len();
        let mut msgs = vec![0u8; 32 * n];
        let mut sigs = vec![0u8; 65 * n];
        for (i, it) in batch.iter().enumerate() {
            msgs[32 * i..32 * i + 32].copy_from_slice(&it.msg_hash);
            sigs[65 * i..65 * i + 32].copy_from_slice(&it.r);
            sigs[65 * i + 32..65 * i + 64].copy_from_slice(&it.s);
            sigs[65 * i + 64] = it.recid;
        }
        for chunk_start in (0..n).step_by(64) {
            let m = (n - chunk_start).min(64);
            let mut pubs = vec![0u8; 65 * m];
            let mut ok = vec![0u8; m];
            assert!(kernel_raw(
                &msgs[32 * chunk_start..32 * (chunk_start + m)],
                &sigs[65 * chunk_start..65 * (chunk_start + m)],
                &mut pubs,
                &mut ok
            ));
            for k in 0..m {
                let i = chunk_start + k;
                assert!(ok[k] <= 1, "ok flag {} for {}", ok[k], describe(&batch[i]));
                if ok[k] == 1 {
                    c.kernel_handled += 1;
                    let w = want[i].unwrap_or_else(|_| {
                        panic!("MISMATCH kernel handled a lane the reference rejects: {}", describe(&batch[i]))
                    });
                    assert!(
                        pubs[65 * k] == 4 && pubs[65 * k + 1..65 * k + 65] == w,
                        "MISMATCH kernel key differs: {}\n got  {}\n want {}",
                        describe(&batch[i]),
                        hex(&pubs[65 * k..65 * k + 65]),
                        hex(&w)
                    );
                }
            }
        }
    }

    // alloy-consensus, the path the node recovers senders with today.
    let addrs = recover_addresses(batch);
    let addrs2 = recover_addresses_eip2(batch);
    for (i, it) in batch.iter().enumerate() {
        if it.recid > 1 {
            assert_eq!(addrs[i].is_ok(), want[i].is_ok());
            continue;
        }
        let sig = alloy_sig(it);
        let hash = B256::from(it.msg_hash);
        let a: Result<Address, _> =
            alloy_consensus::crypto::secp256k1::recover_signer_unchecked(&sig, hash);
        assert!(
            a.as_ref().ok() == addrs[i].as_ref().ok() && a.is_ok() == addrs[i].is_ok(),
            "MISMATCH vs alloy recover_signer_unchecked: {}\n got {:?}\n alloy {:?}",
            describe(it),
            addrs[i],
            a
        );
        let b = alloy_consensus::crypto::secp256k1::recover_signer(&sig, hash);
        assert!(
            b.as_ref().ok() == addrs2[i].as_ref().ok() && b.is_ok() == addrs2[i].is_ok(),
            "MISMATCH vs alloy recover_signer: {}\n got {:?}\n alloy {:?}",
            describe(it),
            addrs2[i],
            b
        );
        if b.is_err() && it.is_high_s() {
            assert_eq!(addrs2[i], Err(RecoverError::HighS));
        }
        c.alloy_checked += 1;
    }
    c
}

/// A seed from `N42_SECP_X8_SEED` or the clock, printed for replay.
pub fn seed() -> u64 {
    let s = std::env::var("N42_SECP_X8_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
    });
    eprintln!("seed {s} (replay with N42_SECP_X8_SEED={s})");
    s
}

/// Runs `total` random inputs over all available threads in batches of
/// random length; returns the summed counts.
pub fn differential(total: u64, seed: u64) -> Counts {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as u64;
    let per = total.div_ceil(threads);
    let mut sum = Counts::default();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                scope.spawn(move || {
                    let mut rng = Rng(seed ^ t.wrapping_mul(0xD1B5_4A32_D192_ED03));
                    let mut c = Counts::default();
                    let mut left = per.min(total.saturating_sub(t * per));
                    while left > 0 {
                        let len = match rng.below(8) {
                            0 => 1000,
                            1 => 64,
                            _ => 1 + rng.below(130),
                        }
                        .min(left);
                        let batch: Vec<_> = (0..len).map(|_| random_input(&mut rng)).collect();
                        c.add(&check_batch(&batch));
                        left -= len;
                    }
                    c
                })
            })
            .collect();
        for h in handles {
            sum.add(&h.join().expect("a differential thread panicked"));
        }
    });
    sum
}
