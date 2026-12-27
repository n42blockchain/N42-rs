// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One-core comparison of recovery routines over the clients' common corpus.
//!
//! ```text
//! corpus_bench export <corpus-0.bin> <count> <out>   the signatures, with libsecp256k1's answers
//! taskset -c 8 corpus_bench run <file>               this crate's kernel over them
//! taskset -c 8 corpus_bench hashes <corpus-0.bin> <count>   the ingest's hashes, one, four and eight at once
//! ```
//!
//! File, little endian: `"N42SIGS1" | good u64 | edge u64 | record*`, a record being
//! `digest [32] | r [32] | s [32] | y parity u8 | recovers u8 | key [64]` (x then y, zero if
//! it does not recover). The `good` ones come first, in the corpus's order; the `edge` ones
//! are special values, high `s`, flipped parity and damaged bytes. Another client's program
//! reads the same file and compares with the same answers.

#[path = "../tests/common/mod.rs"]
mod common;

use alloy_consensus::{SignableTransaction, TxEnvelope, transaction::SignerRecoverable};
use alloy_eips::Decodable2718;
use alloy_primitives::{B256, hex, keccak256};
use n42_secp256k1_x8::keccak::{Lanes, keccak256_each};
use n42_secp256k1_x8::{RecoverInput, pubkey_to_address, recover_pubkey_reference, recover_pubkeys, x8_supported};
use std::{error::Error, hint::black_box, io::Read, time::Instant};

const MAGIC: &[u8; 8] = b"N42SIGS1";
const RECORD: usize = 162;
const ROUNDS: usize = 9;

/// The first `count` transactions of a `TXFC0002` file (format: `h2-node`'s `tx_flood`).
fn transactions(path: &str, count: usize) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let mut file = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut header = [0u8; 61];
    file.read_exact(&mut header)?;
    if &header[..8] != b"TXFC0002" {
        return Err("not a TXFC0002 file".into());
    }
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let mut record = [0u8; 8];
        file.read_exact(&mut record)?;
        let len = u32::from_le_bytes(record[..4].try_into()?) as usize;
        let mut raw = vec![0u8; len];
        file.read_exact(&mut raw)?;
        let payload = u32::from_le_bytes(raw.get(32..36).ok_or("short frame")?.try_into()?) as usize;
        let mut rest = raw.get(36..36 + payload).ok_or("short payload")?;
        while let Some((size, tail)) = rest.split_first_chunk::<2>() {
            let (tx, tail) = tail.split_at_checked(u16::from_le_bytes(*size) as usize).ok_or("short transaction")?;
            rest = tail;
            out.push(tx.to_vec());
        }
    }
    out.truncate(count);
    Ok(out)
}

/// Decoded as the ingest does.
fn decoded(raw: &[u8]) -> Result<TxEnvelope, Box<dyn Error>> {
    TxEnvelope::decode_2718_exact(raw).map_err(|e| format!("{e}: {}", hex::encode(raw)).into())
}

/// The first `count` signatures of the file.
fn corpus(path: &str, count: usize) -> Result<Vec<RecoverInput>, Box<dyn Error>> {
    let mut out = Vec::with_capacity(count);
    for raw in transactions(path, count)? {
        let tx = decoded(&raw)?;
        let sig = tx.signature();
        let item = RecoverInput::new(
            tx.signature_hash().0,
            sig.r().to_be_bytes::<32>(),
            sig.s().to_be_bytes::<32>(),
            u8::from(sig.v()),
        );
        if pubkey_to_address(&recover_pubkey_reference(&item)?) != tx.recover_signer()? {
            return Err("the reference and the transaction name different senders".into());
        }
        out.push(item);
    }
    Ok(out)
}

/// Unusual inputs, all with a y parity of 0 or 1 (what an Ethereum transaction can say).
fn edge(good: &[RecoverInput]) -> Vec<RecoverInput> {
    let mut rng = common::Rng(0x5EED_0010);
    let values = common::special_values();
    let mut out = Vec::new();
    for r in &values {
        for s in &values {
            for parity in 0..2 {
                for digest in [[0u8; 32], common::N, [0xFF; 32], rng.b32()] {
                    out.push(RecoverInput::new(digest, *r, *s, parity));
                }
            }
        }
    }
    for (i, item) in good.iter().take(2_000).enumerate() {
        out.push(common::flip_high_s(item));
        out.push(RecoverInput { recid: item.recid ^ 1, ..*item });
        let (mut r, mut s) = (*item, *item);
        r.r[i % 32] ^= 1 << (i % 8);
        s.s[i % 32] ^= 1 << (i % 8);
        out.extend([r, s]);
    }
    out
}

fn export(path: &str, count: usize, to: &str) -> Result<(), Box<dyn Error>> {
    let good = corpus(path, count)?;
    let edge = edge(&good);
    let mut out = Vec::with_capacity(24 + RECORD * (good.len() + edge.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(good.len() as u64).to_le_bytes());
    out.extend_from_slice(&(edge.len() as u64).to_le_bytes());
    let mut recovers = 0usize;
    for item in good.iter().chain(&edge) {
        let key = recover_pubkey_reference(item).ok();
        recovers += usize::from(key.is_some());
        out.extend_from_slice(&item.msg_hash);
        out.extend_from_slice(&item.r);
        out.extend_from_slice(&item.s);
        out.extend_from_slice(&[item.recid, u8::from(key.is_some())]);
        out.extend_from_slice(&key.unwrap_or([0u8; 64]));
    }
    std::fs::write(to, out)?;
    println!("{} good, {} edge, {recovers} of them all recover", good.len(), edge.len());
    Ok(())
}

/// Keeps the compiler from leaving out what made `value`.
fn used<T>(value: T) {
    black_box(value);
}

fn run(path: &str) -> Result<(), Box<dyn Error>> {
    let raw = std::fs::read(path)?;
    if raw.get(..8) != Some(MAGIC.as_slice()) || !(raw.len() - 24).is_multiple_of(RECORD) {
        return Err("not a signature file".into());
    }
    let good = u64::from_le_bytes(raw[8..16].try_into()?) as usize;
    let mut items = Vec::new();
    let mut answers = Vec::new();
    for one in raw[24..].as_chunks::<RECORD>().0 {
        items.push(RecoverInput::new(one[..32].try_into()?, one[32..64].try_into()?, one[64..96].try_into()?, one[96]));
        answers.push((one[97] == 1).then(|| <[u8; 64]>::try_from(&one[98..])).transpose()?);
    }
    let differ = recover_pubkeys(&items).into_iter().zip(&answers).filter(|(got, want)| got.ok() != **want).count();
    println!("kernel in use: {}, {good} good and {} edge signatures, {differ} differ", x8_supported(), items.len() - good);
    if differ != 0 {
        return Err("results differ".into());
    }
    let time = |name: &str, batch: usize, f: &dyn Fn(&[RecoverInput])| {
        let mut us: Vec<f64> = (0..ROUNDS)
            .map(|_| {
                let at = Instant::now();
                items[..good].chunks(batch).for_each(f);
                at.elapsed().as_secs_f64() * 1e6 / good as f64
            })
            .collect();
        us.sort_by(f64::total_cmp);
        println!("{name}, {batch} a call: best {:.3}, median {:.3} us a signature", us[0], us[ROUNDS / 2]);
    };
    for batch in [8, 64, 500] {
        time("keys", batch, &|some| used(recover_pubkeys(some)));
    }
    time("libsecp256k1", 500, &|some| some.iter().for_each(|one| used(recover_pubkey_reference(one))));
    let keys: Vec<_> = answers[..good].iter().flatten().collect();
    let at = Instant::now();
    for key in &keys {
        used(pubkey_to_address(key));
    }
    println!("one hash of a key to its address: {:.3} us", at.elapsed().as_secs_f64() * 1e6 / keys.len() as f64);
    Ok(())
}

/// The median over `ROUNDS` of `f` over every frame, in us a transaction; `fresh` makes what
/// `f` consumes, outside the clock.
fn per_tx<T>(frames: &[Vec<Vec<u8>>], count: usize, fresh: impl Fn(&[Vec<u8>]) -> T, f: impl Fn(T)) -> f64 {
    let mut us: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let made: Vec<T> = frames.iter().map(|frame| fresh(frame)).collect();
            let at = Instant::now();
            made.into_iter().for_each(&f);
            at.elapsed().as_secs_f64() * 1e6 / count as f64
        })
        .collect();
    us.sort_by(f64::total_cmp);
    us[ROUNDS / 2]
}

/// The payloads the signers signed, end to end in one buffer, and where each ends.
fn signing_payloads(txs: &[TxEnvelope]) -> Result<(Vec<u8>, Vec<usize>), Box<dyn Error>> {
    let (mut bytes, mut ends) = (Vec::with_capacity(txs.len() * 128), Vec::with_capacity(txs.len()));
    for tx in txs {
        let TxEnvelope::Legacy(tx) = tx else { return Err("the corpus has a transaction that is not legacy".into()) };
        tx.tx().encode_for_signing(&mut bytes);
        ends.push(bytes.len());
    }
    Ok((bytes, ends))
}

fn slices<'a>(bytes: &'a [u8], ends: &[usize]) -> Vec<&'a [u8]> {
    let mut from = 0;
    ends.iter().map(|end| &bytes[std::mem::replace(&mut from, *end)..*end]).collect()
}

/// `n42_tx_types::binary_merkle_root` with a level's hashes made `lanes` at once.
fn tree_root(leaves: &[B256], lanes: Lanes) -> B256 {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(level[level.len() - 1]);
        }
        let bytes: Vec<u8> = level.iter().flat_map(|hash| hash.0).collect();
        let pairs: Vec<&[u8]> = bytes.as_chunks::<64>().0.iter().map(<[u8; 64]>::as_slice).collect();
        level = keccak256_each(&pairs, lanes);
    }
    level[0]
}

fn hashes(path: &str, count: usize) -> Result<(), Box<dyn Error>> {
    let raws = transactions(path, count)?;
    let frames: Vec<Vec<Vec<u8>>> = raws.chunks(500).map(<[_]>::to_vec).collect();
    let decode = |frame: &[Vec<u8>]| -> Vec<TxEnvelope> { frame.iter().filter_map(|raw| decoded(raw).ok()).collect() };
    let keys: Vec<[u8; 64]> = corpus(path, 500)?.iter().map(recover_pubkey_reference).collect::<Result<_, _>>()?;
    // The same answers first.
    let txs = decode(&frames[0]);
    let (bytes, ends) = signing_payloads(&txs)?;
    let leaves: Vec<B256> = txs.iter().map(|tx| *tx.tx_hash()).collect();
    for lanes in [Lanes::One, Lanes::Four, Lanes::Eight] {
        let raws: Vec<&[u8]> = frames[0].iter().map(Vec::as_slice).collect();
        assert_eq!(keccak256_each(&raws, lanes), leaves, "{lanes:?}: transaction hashes");
        let signed: Vec<B256> = txs.iter().map(|tx| tx.signature_hash()).collect();
        assert_eq!(keccak256_each(&slices(&bytes, &ends), lanes), signed, "{lanes:?}: signing hashes");
        assert_eq!(tree_root(&leaves, lanes), tree_root(&leaves, Lanes::One), "{lanes:?}: frame root");
    }
    println!(
        "{count} transactions in frames of 500, {} bytes the first; four at once: {}, eight: {}; us a transaction, median of {ROUNDS}",
        raws[0].len(), Lanes::Four.supported(), Lanes::Eight.supported()
    );
    let hash = per_tx(&frames, count, decode, |txs| txs.iter().for_each(|tx| used(*tx.tx_hash())));
    let signing = per_tx(&frames, count, decode, |txs| txs.iter().for_each(|tx| used(tx.signature_hash())));
    let address = per_tx(&frames, count, |_| (), |()| keys.iter().for_each(|key| used(pubkey_to_address(key))));
    let root = |pairs: &[B256]| {
        let mut level = pairs.to_vec();
        let mut pair = [0u8; 64];
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|two| {
                    pair[..32].copy_from_slice(two[0].as_slice());
                    pair[32..].copy_from_slice(two.get(1).unwrap_or(&two[0]).as_slice());
                    keccak256(pair)
                })
                .collect();
        }
        level[0]
    };
    let tree = per_tx(&frames, count, |_| (), |()| used(root(&leaves)));
    println!("today : transaction {hash:.3}, signing {signing:.3}, address {address:.3}, frame tree {tree:.3}, all {:.3}", hash + signing + address + tree);
    for lanes in [Lanes::Four, Lanes::Eight] {
        let hash = per_tx(&frames, count, <[_]>::to_vec, |raws| {
            let raws: Vec<&[u8]> = raws.iter().map(Vec::as_slice).collect();
            used(keccak256_each(&raws, lanes));
        });
        let signing = per_tx(&frames, count, decode, |txs| {
            if let Ok((bytes, ends)) = signing_payloads(&txs) {
                used(keccak256_each(&slices(&bytes, &ends), lanes));
            }
        });
        let address = per_tx(&frames, count, |_| (), |()| {
            let keys: Vec<&[u8]> = keys.iter().map(<[u8; 64]>::as_slice).collect();
            used(keccak256_each(&keys, lanes));
        });
        let tree = per_tx(&frames, count, |_| (), |()| used(tree_root(&leaves, lanes)));
        println!("{lanes:?}: transaction {hash:.3}, signing {signing:.3}, address {address:.3}, frame tree {tree:.3}, all {:.3}", hash + signing + address + tree);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["export", from, count, to] => export(from, count.parse()?, to),
        ["run", file] => run(file),
        ["hashes", from, count] => hashes(from, count.parse()?),
        _ => Err("usage: corpus_bench export <corpus file> <count> <out> | run <file> | hashes <corpus file> <count>".into()),
    }
}
