// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Edge cases: every result must equal the node's current recovery,
//! including which inputs are rejected (`common::check_batch`).

#![allow(missing_docs)]

mod common;

use common::{
    GX, N, Rng, check_batch, flip_high_s, pubkey_of, random_input, random_key, sign,
    special_values, sub_be,
};
use k256::{
    FieldBytes, ProjectivePoint, Scalar,
    elliptic_curve::{ops::Reduce, sec1::ToEncodedPoint},
};
use n42_secp256k1_x8::{
    RecoverInput, kernel_raw, recover_pubkey_reference, recover_pubkeys, x8_supported,
};

const BATCH_LENGTHS: [usize; 8] = [1, 7, 8, 9, 63, 64, 65, 1000];

fn check_all(items: &[RecoverInput]) -> common::Counts {
    let mut c = common::Counts::default();
    for chunk in items.chunks(64) {
        c.add(&check_batch(chunk));
    }
    // The same items as one long batch (chunk boundaries move).
    c.add(&check_batch(items));
    c
}

/// Lanes the raw kernel handles out of `items`.
#[allow(clippy::naive_bytecount)]
fn kernel_handled(items: &[RecoverInput]) -> usize {
    if !x8_supported() {
        return 0;
    }
    let n = items.len();
    let mut msgs = vec![0u8; 32 * n];
    let mut sigs = vec![0u8; 65 * n];
    for (i, it) in items.iter().enumerate() {
        msgs[32 * i..32 * i + 32].copy_from_slice(&it.msg_hash);
        sigs[65 * i..65 * i + 32].copy_from_slice(&it.r);
        sigs[65 * i + 32..65 * i + 64].copy_from_slice(&it.s);
        sigs[65 * i + 64] = it.recid;
    }
    let mut pubs = vec![0u8; 65 * n];
    let mut ok = vec![0u8; n];
    assert!(kernel_raw(&msgs, &sigs, &mut pubs, &mut ok));
    ok.iter().filter(|&&f| f == 1).count()
}

fn scalar(b: [u8; 32]) -> Scalar {
    <Scalar as Reduce<k256::U256>>::reduce_bytes(&FieldBytes::from(b))
}

fn bytes(s: &Scalar) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&s.to_bytes());
    out
}

/// R = kG as (x, y parity), when x < n.
fn point_of(k: &Scalar) -> Option<([u8; 32], u8)> {
    let enc = (ProjectivePoint::GENERATOR * k).to_affine().to_encoded_point(false);
    let mut x = [0u8; 32];
    x.copy_from_slice(enc.x()?);
    let y = enc.y()?;
    (x < N).then_some((x, y[31] & 1))
}

/// The r × s × recid × digest grid over special values.
fn grid(rng: &mut Rng) -> Vec<RecoverInput> {
    let sv = special_values();
    let mut msgs = vec![[0u8; 32], common::small(1), sub_be(&N, &common::small(1)), N, [0xFF; 32]];
    msgs.push(rng.b32());
    let mut out = Vec::new();
    for r in &sv {
        for s in &sv {
            for recid in 0..=4u8 {
                for m in &msgs {
                    out.push(RecoverInput::new(*m, *r, *s, recid));
                }
            }
        }
    }
    out
}

#[test]
fn special_value_grid() {
    let mut rng = Rng(0x5EED_0001);
    let items = grid(&mut rng);
    let c = check_all(&items);
    eprintln!("grid: {c:?}");
}

#[test]
fn real_signature_variants() {
    let mut rng = Rng(0x5EED_0002);
    let mut low = Vec::new();
    let mut items = Vec::new();
    let digests = [[0u8; 32], N, sub_be(&N, &common::small(1)), [0xFF; 32], common::small(1)];
    for i in 0..600 {
        let key = random_key(&mut rng);
        let msg = if i < 50 { digests[i % digests.len()] } else { rng.b32() };
        let it = sign(&key, msg);
        // The reference itself returns the signer's key.
        assert_eq!(recover_pubkey_reference(&it), Ok(pubkey_of(&key)));
        let high = flip_high_s(&it);
        assert_eq!(recover_pubkey_reference(&high), Ok(pubkey_of(&key)));
        low.push(it);
        items.push(it);
        items.push(high);
        // Wrong parity: recovers another key (or fails).
        items.push(RecoverInput { recid: it.recid ^ 1, ..it });
        // Recovery ids 2 and 3 on a real r.
        items.push(RecoverInput { recid: it.recid | 2, ..it });
        items.push(RecoverInput { recid: (it.recid ^ 1) | 2, ..high });
        // Recovery id out of range.
        items.push(RecoverInput { recid: 4 + (i as u8 % 250), ..it });
    }
    let c = check_all(&items);
    eprintln!("real variants: {c:?}");
    if x8_supported() {
        let h = kernel_handled(&low);
        assert!(h * 100 >= low.len() * 99, "kernel handled {h} of {} real signatures", low.len());
        let highs: Vec<_> = low.iter().map(flip_high_s).collect();
        let h = kernel_handled(&highs);
        assert!(h * 100 >= highs.len() * 99, "kernel handled {h} of {} high-s signatures", highs.len());
    }
}

#[test]
fn r_not_on_curve() {
    let mut rng = Rng(0x5EED_0003);
    let mut off = Vec::new();
    while off.len() < 300 {
        let it = sign(&random_key(&mut rng), rng.b32());
        let mut r = rng.b32();
        r[0] &= 0x7F; // below n
        let cand = RecoverInput { r, ..it };
        if recover_pubkey_reference(&RecoverInput { recid: 0, ..cand }).is_err() &&
            recover_pubkey_reference(&RecoverInput { recid: 1, ..cand }).is_err()
        {
            for recid in 0..4 {
                off.push(RecoverInput { recid, ..cand });
            }
        }
    }
    let c = check_all(&off);
    assert_eq!(c.ok_equal, 0, "an off-curve r recovered");
    assert_eq!(kernel_handled(&off), 0);
    eprintln!("off curve: {c:?}");
}

#[test]
fn recovery_ids_two_and_three() {
    let mut rng = Rng(0x5EED_0004);
    let p_minus_n = sub_be(&common::P, &N);
    let mut items = Vec::new();
    let mut recovered = 0;
    for _ in 0..800 {
        // r + n < p: r below p - n (about 2^128); half of them are on the
        // curve with r + n as x.
        let mut r = [0u8; 32];
        rng.fill(&mut r[16..]);
        if r >= p_minus_n {
            continue;
        }
        let mut s = rng.b32();
        s[0] &= 0x7F;
        for recid in 0..4 {
            let it = RecoverInput::new(rng.b32(), r, s, recid);
            if recid >= 2 && recover_pubkey_reference(&it).is_ok() {
                recovered += 1;
            }
            items.push(it);
        }
    }
    assert!(recovered > 100, "too few recid 2/3 inputs recover: {recovered}");
    let c = check_all(&items);
    eprintln!("recid 2/3: {c:?}");
}

#[test]
fn same_message_many_keys() {
    let mut rng = Rng(0x5EED_0005);
    let msg = rng.b32();
    let mut items = Vec::new();
    let mut keys = Vec::new();
    for _ in 0..1000 {
        let key = random_key(&mut rng);
        items.push(sign(&key, msg));
        keys.push(pubkey_of(&key));
    }
    let got = recover_pubkeys(&items);
    for (g, k) in got.iter().zip(&keys) {
        assert_eq!(g, &Ok(*k));
    }
    let c = check_all(&items);
    eprintln!("same message: {c:?}");
    // One key, many messages.
    let key = random_key(&mut rng);
    let items: Vec<_> = (0..200).map(|_| sign(&key, rng.b32())).collect();
    assert!(recover_pubkeys(&items).iter().all(|r| r == &Ok(pubkey_of(&key))));
    check_all(&items);
}

/// Q = (s R - z G) / r with R = kG: z = s k gives Q = infinity (u2 R and u1 G
/// opposite); z = -s k gives u2 R = u1 G (a doubling inside the addition).
#[test]
fn degenerate_additions() {
    let mut rng = Rng(0x5EED_0006);
    let mut items = Vec::new();
    let mut infinity = 0;
    for i in 0..400 {
        let k = if i == 0 { Scalar::ONE } else { scalar(rng.b32()) };
        let Some((r, parity)) = point_of(&k) else { continue };
        if i == 0 {
            assert_eq!(r, GX);
        }
        let s = if i % 7 == 0 { Scalar::ONE } else { scalar(rng.b32()) };
        let sk = s * k;
        for (z, recid) in [
            (sk, parity),
            (-sk, parity),
            (sk, parity ^ 1),
            (-sk, parity ^ 1),
            (Scalar::ZERO, parity),
        ] {
            let it = RecoverInput::new(bytes(&z), r, bytes(&s), recid);
            if z == sk && recid == parity {
                assert!(recover_pubkey_reference(&it).is_err(), "Q = infinity must fail");
                infinity += 1;
            }
            items.push(it);
            // The digest as z + n where that still fits 256 bits.
            let zn = common::add_be(&bytes(&z), &N);
            if zn > N {
                items.push(RecoverInput { msg_hash: zn, ..it });
            }
        }
    }
    assert!(infinity > 300);
    let c = check_all(&items);
    eprintln!("degenerate: {c:?}");
}

fn edge_pool(rng: &mut Rng) -> Vec<RecoverInput> {
    let mut pool = grid(rng);
    for _ in 0..2000 {
        pool.push(random_input(rng));
    }
    pool
}

#[test]
fn batch_lengths() {
    let mut rng = Rng(0x5EED_0007);
    let pool = edge_pool(&mut rng);
    let valid: Vec<_> = (0..1000).map(|_| sign(&random_key(&mut rng), rng.b32())).collect();
    let invalid = RecoverInput::new(rng.b32(), [0u8; 32], [0x11; 32], 0);
    for &len in &BATCH_LENGTHS {
        // A mix.
        let mixed: Vec<_> =
            (0..len).map(|_| pool[rng.below(pool.len() as u64) as usize]).collect();
        check_batch(&mixed);
        // All valid; all invalid.
        check_batch(&valid[..len]);
        check_batch(&vec![invalid; len]);
        // One invalid lane at each position (and one valid lane among invalid).
        if len <= 65 {
            for at in 0..len {
                let mut b = valid[..len].to_vec();
                b[at] = invalid;
                check_batch(&b);
                let mut b = vec![invalid; len];
                b[at] = valid[at];
                check_batch(&b);
            }
        }
    }
    // Every length up to 200 once.
    for len in 0..=200 {
        let b: Vec<_> = (0..len).map(|_| pool[rng.below(pool.len() as u64) as usize]).collect();
        check_batch(&b);
    }
}
