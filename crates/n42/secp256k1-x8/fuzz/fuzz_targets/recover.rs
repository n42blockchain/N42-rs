// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fuzzes the kernel's FFI boundary: arbitrary lengths, buffers at arbitrary
//! offsets (misaligned) with canaries around them, arbitrary bytes, and
//! real signatures with fuzzer-chosen mutations. Every lane the kernel
//! handles must equal libsecp256k1's key; it must write nowhere else.
//!
//! ```text
//! cd crates/n42/secp256k1-x8/fuzz
//! taskset -c 0-98,100-226,228-255 cargo +nightly fuzz run recover -- -max_total_time=1800
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use n42_secp256k1_x8::{
    RecoverInput, kernel_raw, recover_pubkey_reference, recover_pubkeys, recover_pubkeys_fallback,
};
use secp256k1 as secp;

const CANARY: u8 = 0x5A;

fn place(offset: usize, bytes: &[u8]) -> (Vec<u8>, usize) {
    let mut v = vec![CANARY; 64 + offset + bytes.len() + 64];
    v[64 + offset..64 + offset + bytes.len()].copy_from_slice(bytes);
    (v, 64 + offset)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let (head, rest) = data.split_at(5);
    let offs = [head[0] as usize % 64, head[1] as usize % 64, head[2] as usize % 64, head[3] as usize % 64];
    let mode = head[4];

    // Build n inputs: raw 97-byte records, or (mode odd) real signatures
    // from a 32-byte key + 32-byte digest seed, then a fuzzer-chosen mutation.
    let mut items = Vec::new();
    if mode & 1 == 0 {
        for rec in rest.chunks_exact(97) {
            let mut it = RecoverInput::default();
            it.msg_hash.copy_from_slice(&rec[..32]);
            it.r.copy_from_slice(&rec[32..64]);
            it.s.copy_from_slice(&rec[64..96]);
            it.recid = rec[96];
            items.push(it);
        }
    } else {
        for rec in rest.chunks_exact(67) {
            let Ok(key) = secp::SecretKey::from_slice(&rec[..32]) else { continue };
            let mut msg = [0u8; 32];
            msg.copy_from_slice(&rec[32..64]);
            let (id, c) = secp::SECP256K1
                .sign_ecdsa_recoverable(&secp::Message::from_digest(msg), &key)
                .serialize_compact();
            let mut it = RecoverInput::default();
            it.msg_hash = msg;
            it.r.copy_from_slice(&c[..32]);
            it.s.copy_from_slice(&c[32..]);
            it.recid = i32::from(id) as u8;
            // rec[64]: which byte to flip (of r, s, msg, recid), rec[65]: the
            // xor mask, rec[66]: 0 = no mutation.
            if rec[66] != 0 {
                let at = rec[64] as usize % 97;
                match at {
                    0..=31 => it.msg_hash[at] ^= rec[65],
                    32..=63 => it.r[at - 32] ^= rec[65],
                    64..=95 => it.s[at - 64] ^= rec[65],
                    _ => it.recid ^= rec[65],
                }
            }
            items.push(it);
        }
    }
    let n = items.len();
    let mut msgs = Vec::with_capacity(32 * n);
    let mut sigs = Vec::with_capacity(65 * n);
    for it in &items {
        msgs.extend_from_slice(&it.msg_hash);
        sigs.extend_from_slice(&it.r);
        sigs.extend_from_slice(&it.s);
        sigs.push(it.recid);
    }
    let (mb, ma) = place(offs[0], &msgs);
    let (sb, sa) = place(offs[1], &sigs);
    let (mut pb, pa) = place(offs[2], &vec![CANARY; 65 * n]);
    let (mut ob, oa) = place(offs[3], &vec![CANARY; n]);
    let (mb0, sb0) = (mb.clone(), sb.clone());
    let ran = kernel_raw(&mb[ma..ma + 32 * n], &sb[sa..sa + 65 * n], &mut pb[pa..pa + 65 * n], &mut ob[oa..oa + n]);
    assert!(mb == mb0 && sb == sb0, "inputs modified");
    assert!(pb[..pa].iter().chain(&pb[pa + 65 * n..]).all(|&b| b == CANARY), "write outside pubs");
    assert!(ob[..oa].iter().chain(&ob[oa + n..]).all(|&b| b == CANARY), "write outside ok");
    if ran {
        for (i, it) in items.iter().enumerate() {
            let flag = ob[oa + i];
            let lane = &pb[pa + 65 * i..pa + 65 * i + 65];
            assert!(flag <= 1, "flag {flag}");
            let want = recover_pubkey_reference(it);
            if flag == 1 {
                let w = want.unwrap_or_else(|_| panic!("handled a rejected input {it:?}"));
                assert!(lane[0] == 4 && lane[1..] == w, "key mismatch {it:?}");
            } else {
                assert!(lane.iter().all(|&b| b == CANARY), "unhandled lane written");
            }
        }
    }
    assert_eq!(recover_pubkeys(&items), recover_pubkeys_fallback(&items));
});
