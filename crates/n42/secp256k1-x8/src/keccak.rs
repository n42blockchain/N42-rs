// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Keccak-256 of several short messages side by side, one message per 64-bit
//! lane: eight with AVX-512 F, four with AVX-512 F+VL. Only messages of at
//! most [`MAX_LEN`] bytes, which fill one block, are taken by the lanes; any
//! other, and every message on a processor without the instructions, is
//! hashed by [`keccak256`], so the results are always its results.

use alloy_primitives::{B256, keccak256};

/// The longest message that fits one block with its padding.
pub const MAX_LEN: usize = 135;

/// How many messages are hashed at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lanes {
    /// One at a time, by [`keccak256`].
    One,
    /// Four in 256-bit registers.
    Four,
    /// Eight in 512-bit registers.
    Eight,
}

impl Lanes {
    /// Whether this processor can do it.
    pub fn supported(self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            match self {
                Self::One => true,
                Self::Four => std::arch::is_x86_feature_detected!("avx512f") && std::arch::is_x86_feature_detected!("avx512vl"),
                Self::Eight => std::arch::is_x86_feature_detected!("avx512f"),
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            self == Self::One
        }
    }
}

/// The Keccak-256 of each of `messages`, in order, `lanes` at a time where
/// the processor can.
pub fn keccak256_each(messages: &[&[u8]], lanes: Lanes) -> Vec<B256> {
    let mut out = vec![B256::ZERO; messages.len()];
    #[cfg(target_arch = "x86_64")]
    if lanes != Lanes::One && lanes.supported() {
        match lanes {
            Lanes::Eight => in_lanes::<8>(messages, &mut out, |block, digest| {
                // SAFETY: `supported` found AVX-512 F.
                unsafe { x86::permute_eight(block, digest) }
            }),
            _ => in_lanes::<4>(messages, &mut out, |block, digest| {
                // SAFETY: `supported` found AVX-512 F and VL.
                unsafe { x86::permute_four(block, digest) }
            }),
        }
        return out;
    }
    let _ = lanes;
    for (message, hash) in messages.iter().zip(&mut out) {
        *hash = keccak256(message);
    }
    out
}

/// Words of a block: the rate of Keccak-256.
const RATE: usize = 17;

/// Lays `N` messages at a time into a block, one a column, and spreads the
/// digests. A group with a long message, or a last group not half full, is
/// hashed one by one.
#[cfg(target_arch = "x86_64")]
fn in_lanes<const N: usize>(
    messages: &[&[u8]],
    out: &mut [B256],
    permute: impl Fn(&[[u64; N]; RATE], &mut [[u64; N]; 4]),
) {
    for (some, hashes) in messages.chunks(N).zip(out.chunks_mut(N)) {
        if some.len() * 2 < N || some.iter().any(|message| message.len() > MAX_LEN) {
            for (message, hash) in some.iter().zip(hashes) {
                *hash = keccak256(message);
            }
            continue;
        }
        let mut block = [[0u64; N]; RATE];
        for (lane, message) in some.iter().enumerate() {
            let mut bytes = [0u8; RATE * 8];
            bytes[..message.len()].copy_from_slice(message);
            bytes[message.len()] = 0x01;
            bytes[RATE * 8 - 1] |= 0x80;
            for (row, word) in block.iter_mut().zip(bytes.as_chunks::<8>().0) {
                row[lane] = u64::from_le_bytes(*word);
            }
        }
        let mut digest = [[0u64; N]; 4];
        permute(&block, &mut digest);
        for (lane, hash) in hashes.iter_mut().enumerate() {
            for (row, bytes) in digest.iter().zip(hash.0.as_chunks_mut::<8>().0) {
                *bytes = row[lane].to_le_bytes();
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::RATE;
    use std::arch::x86_64::*;

    const ROUNDS: [u64; 24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ];

    /// One permutation of Keccak-f[1600] over the block and an empty
    /// capacity, a message a lane; `digest` gets the first four words.
    macro_rules! permutation {
        ($name:ident, $features:literal, $lanes:literal, $v:ty, $zero:ident, $all:ident, $load:ident, $store:ident,
         $xor:ident, $rotate:ident, $ternary:ident) => {
            #[target_feature(enable = $features)]
            pub(super) fn $name(block: &[[u64; $lanes]; RATE], digest: &mut [[u64; $lanes]; 4]) {
                let mut a: [$v; 25] = [$zero(); 25];
                for (word, row) in a.iter_mut().zip(block) {
                    // SAFETY: `row` is as long as the register; the load asks for no alignment.
                    *word = unsafe { $load(row.as_ptr().cast()) };
                }
                for constant in ROUNDS {
                    // Theta: 0x96 is the exclusive or of three.
                    let c: [$v; 5] = std::array::from_fn(|x| {
                        $ternary::<0x96>($ternary::<0x96>(a[x], a[x + 5], a[x + 10]), a[x + 15], a[x + 20])
                    });
                    let d = [
                        $xor(c[4], $rotate::<1>(c[1])),
                        $xor(c[0], $rotate::<1>(c[2])),
                        $xor(c[1], $rotate::<1>(c[3])),
                        $xor(c[2], $rotate::<1>(c[4])),
                        $xor(c[3], $rotate::<1>(c[0])),
                    ];
                    // Rho and pi: where each word of `b` comes from, and its turn.
                    let b = [
                        $xor(a[0], d[0]),
                        $rotate::<44>($xor(a[6], d[1])),
                        $rotate::<43>($xor(a[12], d[2])),
                        $rotate::<21>($xor(a[18], d[3])),
                        $rotate::<14>($xor(a[24], d[4])),
                        $rotate::<28>($xor(a[3], d[3])),
                        $rotate::<20>($xor(a[9], d[4])),
                        $rotate::<3>($xor(a[10], d[0])),
                        $rotate::<45>($xor(a[16], d[1])),
                        $rotate::<61>($xor(a[22], d[2])),
                        $rotate::<1>($xor(a[1], d[1])),
                        $rotate::<6>($xor(a[7], d[2])),
                        $rotate::<25>($xor(a[13], d[3])),
                        $rotate::<8>($xor(a[19], d[4])),
                        $rotate::<18>($xor(a[20], d[0])),
                        $rotate::<27>($xor(a[4], d[4])),
                        $rotate::<36>($xor(a[5], d[0])),
                        $rotate::<10>($xor(a[11], d[1])),
                        $rotate::<15>($xor(a[17], d[2])),
                        $rotate::<56>($xor(a[23], d[3])),
                        $rotate::<62>($xor(a[2], d[2])),
                        $rotate::<55>($xor(a[8], d[3])),
                        $rotate::<39>($xor(a[14], d[4])),
                        $rotate::<41>($xor(a[15], d[0])),
                        $rotate::<2>($xor(a[21], d[1])),
                    ];
                    // Chi: 0xd2 is a ^ (!b & c).
                    for y in [0, 5, 10, 15, 20] {
                        a[y] = $ternary::<0xd2>(b[y], b[y + 1], b[y + 2]);
                        a[y + 1] = $ternary::<0xd2>(b[y + 1], b[y + 2], b[y + 3]);
                        a[y + 2] = $ternary::<0xd2>(b[y + 2], b[y + 3], b[y + 4]);
                        a[y + 3] = $ternary::<0xd2>(b[y + 3], b[y + 4], b[y]);
                        a[y + 4] = $ternary::<0xd2>(b[y + 4], b[y], b[y + 1]);
                    }
                    a[0] = $xor(a[0], $all(constant.cast_signed()));
                }
                for (row, word) in digest.iter_mut().zip(a) {
                    // SAFETY: `row` is as long as the register; the store asks for no alignment.
                    unsafe { $store(row.as_mut_ptr().cast(), word) };
                }
            }
        };
    }

    permutation!(
        permute_eight, "avx512f", 8, __m512i, _mm512_setzero_si512, _mm512_set1_epi64, _mm512_loadu_si512,
        _mm512_storeu_si512, _mm512_xor_si512, _mm512_rol_epi64, _mm512_ternarylogic_epi64
    );
    permutation!(
        permute_four, "avx512f,avx512vl", 4, __m256i, _mm256_setzero_si256, _mm256_set1_epi64x, _mm256_loadu_si256,
        _mm256_storeu_si256, _mm256_xor_si256, _mm256_rol_epi64, _mm256_ternarylogic_epi64
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every length around the block's, group sizes full and not, and long
    /// messages among short ones: always the digest of `keccak256`.
    #[test]
    fn lanes_hash_as_one_at_a_time() {
        let bytes: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for lanes in [Lanes::One, Lanes::Four, Lanes::Eight] {
            println!("{lanes:?} supported: {}", lanes.supported());
            for count in 0..40usize {
                for step in [1usize, 3, 7] {
                    let messages: Vec<&[u8]> =
                        (0..count).map(|i| &bytes[i * 31..i * 31 + (i * step + count * 5) % 150]).collect();
                    let expect: Vec<B256> = messages.iter().map(keccak256).collect();
                    assert_eq!(keccak256_each(&messages, lanes), expect, "{lanes:?} count {count} step {step}");
                }
            }
            for len in 0..=MAX_LEN + 1 {
                let messages: Vec<&[u8]> = (0..8).map(|i| &bytes[i * 200..i * 200 + len]).collect();
                let expect: Vec<B256> = messages.iter().map(keccak256).collect();
                assert_eq!(keccak256_each(&messages, lanes), expect, "{lanes:?} length {len}");
            }
        }
    }
}
