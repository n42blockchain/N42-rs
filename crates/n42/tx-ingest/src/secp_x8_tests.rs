// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_SECP_X8` on and off recover the same frame to the same accepted
//! set, in the same order, under the same senders: valid transactions of
//! every secp256k1 type, invalid signatures, high-s signatures (EIP-2),
//! transactions signed for another chain, 0x50 transactions between them,
//! with and without the sender cache, claimed and in shard mode.

use super::*;
use crate::coverage_tests::{alt, counter_lock, eth_tx, secp_address, secp_key};
use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxLegacy};
use alloy_primitives::{Signature, TxKind, U256};
use n42_engine_types::N42PooledTransaction;
use reth_transaction_pool::noop::NoopTransactionPool;

/// secp256k1 n, for the high-s twin of a signature.
fn order() -> U256 {
    U256::from_str_radix("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16).expect("n")
}

fn sign<T: SignableTransaction<Signature>>(tx: T, key: u8) -> Signed<T> {
    let message = secp256k1::Message::from_digest(tx.signature_hash().0);
    let (id, compact) =
        secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(message, &secp_key(key)).serialize_compact();
    let sig = Signature::new(
        U256::from_be_slice(&compact[..32]),
        U256::from_be_slice(&compact[32..]),
        id.to_u8() != 0,
    );
    tx.into_signed(sig)
}

fn eip1559(chain_id: u64, key: u8, nonce: u64) -> TxEip1559 {
    TxEip1559 {
        chain_id,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(Address::repeat_byte(key)),
        value: U256::from(nonce),
        ..Default::default()
    }
}

fn eth(tx: PooledTransactionVariant) -> N42PooledTxEnvelope {
    N42PooledTxEnvelope::Eth(tx)
}

/// The same transaction with its signature replaced.
fn resigned(tx: TxEip1559, sig: Signature) -> N42PooledTxEnvelope {
    eth(PooledTransactionVariant::Eip1559(tx.into_signed(sig)))
}

/// A frame of every kind the recovery sees, 200 long (four kernel calls).
fn frame() -> Vec<N42PooledTxEnvelope> {
    let mut out = Vec::new();
    for i in 0..200u64 {
        let key = 1 + (i % 37) as u8;
        let nonce = 10_000 + i;
        let tx = match i % 14 {
            0..=4 => eth_tx(key, nonce),
            5 => {
                let legacy = TxLegacy {
                    chain_id: Some(94),
                    nonce,
                    gas_price: 2_000_000_000,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::repeat_byte(7)),
                    value: U256::from(1u64),
                    ..Default::default()
                };
                eth(PooledTransactionVariant::Legacy(sign(legacy, key)))
            }
            6 => {
                // Pre-EIP-155 legacy (no chain id).
                let legacy = TxLegacy {
                    chain_id: None,
                    nonce,
                    gas_price: 2_000_000_000,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::repeat_byte(8)),
                    ..Default::default()
                };
                eth(PooledTransactionVariant::Legacy(sign(legacy, key)))
            }
            7 => {
                let tx = TxEip2930 {
                    chain_id: 94,
                    nonce,
                    gas_price: 2_000_000_000,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::repeat_byte(9)),
                    ..Default::default()
                };
                eth(PooledTransactionVariant::Eip2930(sign(tx, key)))
            }
            // Signed for another chain: it recovers (to some sender); the
            // pool refuses it later. The same on both paths.
            8 => eth(PooledTransactionVariant::Eip1559(sign(eip1559(1, key, nonce), key))),
            9 => {
                // High s: the valid signature's twin, refused by EIP-2.
                let tx = eip1559(94, key, nonce);
                let sig = *sign(tx.clone(), key).signature();
                resigned(tx, Signature::new(sig.r(), order() - sig.s(), !sig.v()))
            }
            10 => {
                // r = s = 0, and an r that is not on the curve.
                let tx = eip1559(94, key, nonce);
                if i % 28 == 10 {
                    resigned(tx, Signature::new(U256::ZERO, U256::ZERO, false))
                } else {
                    resigned(tx, Signature::new(U256::from(5u64), U256::from(1234u64), true))
                }
            }
            11 => {
                // One bit of s flipped: recovers some other sender.
                let tx = eip1559(94, key, nonce);
                let sig = *sign(tx.clone(), key).signature();
                resigned(tx, Signature::new(sig.r(), sig.s() ^ U256::from(1u64 << 7), sig.v()))
            }
            12 => {
                // s >= n and r >= n.
                let tx = eip1559(94, key, nonce);
                let sig = *sign(tx.clone(), key).signature();
                if i % 28 == 12 {
                    resigned(tx, Signature::new(sig.r(), order(), sig.v()))
                } else {
                    resigned(tx, Signature::new(order() + U256::from(1u64), sig.s(), sig.v()))
                }
            }
            _ => alt(1 + (i % 3) as u8, nonce),
        };
        out.push(tx);
    }
    out
}

type Outcome = Vec<(B256, Address)>;

fn run(
    pooled: Vec<N42PooledTxEnvelope>,
    claims: Vec<Address>,
    cache: Option<&reth_evm::SenderRecoveryCache>,
    shard: Option<(u64, u64)>,
    secp_x8: Option<Lanes>,
) -> Outcome {
    recover_decoded_with::<NoopTransactionPool<N42PooledTransaction>>(pooled, claims, cache, shard, false, secp_x8)
        .iter()
        .map(|tx| (*tx.hash(), tx.sender()))
        .collect()
}

#[test]
fn the_same_frame_recovers_the_same_with_the_knob_on_and_off() {
    for lanes in [Lanes::One, Lanes::Eight] {
        the_same_with(lanes);
    }
}

fn the_same_with(lanes: Lanes) {
    let _lock = counter_lock();
    n42_tx_types::set_alt_sig_enabled(true);
    let pooled = frame();
    let n = pooled.len();

    let items_before = STATS.secp_x8_items.load(Ordering::Relaxed);
    let batches_before = STATS.secp_x8_batches.load(Ordering::Relaxed);
    let off = run(pooled.clone(), Vec::new(), None, None, None);
    assert_eq!(STATS.secp_x8_items.load(Ordering::Relaxed), items_before, "off sends nothing to the batch");
    let on = run(pooled.clone(), Vec::new(), None, None, Some(lanes));
    assert_eq!(on, off);
    let eth_count = pooled.iter().filter(|tx| !tx.is_alt_sig()).count() as u64;
    assert_eq!(STATS.secp_x8_items.load(Ordering::Relaxed) - items_before, eth_count);
    assert_eq!(STATS.secp_x8_batches.load(Ordering::Relaxed) - batches_before, eth_count.div_ceil(64));

    // What was refused: high s, r = s = 0, s >= n, r >= n (the r = 5 lane
    // is whatever libsecp256k1 says, compared above); every valid
    // transaction under its signer.
    let kept: std::collections::HashSet<B256> = off.iter().map(|(h, _)| *h).collect();
    for (i, tx) in pooled.iter().enumerate() {
        if i % 28 == 24 {
            continue;
        }
        let refused = matches!(i % 14, 9 | 10 | 12);
        assert_eq!(!kept.contains(tx.hash()), refused, "position {i}");
        if i % 14 <= 7 {
            let key = 1 + (i % 37) as u8;
            let sender = off.iter().find(|(h, _)| h == tx.hash()).map(|(_, s)| *s);
            assert_eq!(sender, Some(secp_address(key)), "position {i}");
        }
    }
    assert!(kept.len() < n);

    // With the sender cache: a cold cache, then the same cache warm.
    for warm in [false, true] {
        let cache_off = reth_evm::SenderRecoveryCache::new(1024);
        let cache_on = reth_evm::SenderRecoveryCache::new(1024);
        if warm {
            run(pooled.clone(), Vec::new(), Some(&cache_off), None, None);
            run(pooled.clone(), Vec::new(), Some(&cache_on), None, Some(lanes));
        }
        let a = run(pooled.clone(), Vec::new(), Some(&cache_off), None, None);
        let b = run(pooled.clone(), Vec::new(), Some(&cache_on), None, Some(lanes));
        assert_eq!(a, b, "warm {warm}");
        assert_eq!(a, off);
        // The cache is lossy (one entry per bucket, a per-instance hash
        // seed), so which colliding entries survive differs between two
        // caches; every entry either holds must be the sender, and a refused
        // transaction is in neither.
        for (h, s) in &a {
            for cache in [&cache_on, &cache_off] {
                assert!(cache.get(h).is_none_or(|c| c == *s), "warm {warm}");
            }
        }
        let kept: std::collections::HashSet<&B256> = a.iter().map(|(h, _)| h).collect();
        for tx in pooled.iter().filter(|tx| !tx.is_alt_sig() && !kept.contains(tx.hash())) {
            assert_eq!(cache_on.get(tx.hash()), None);
            assert_eq!(cache_off.get(tx.hash()), None);
        }
    }

    // A claimed frame in shard mode: claims stand outside the shard, the
    // shard's own transactions are verified (and refused when invalid).
    let bogus = Address::repeat_byte(0xdd);
    let claims: Vec<Address> = pooled
        .iter()
        .map(|tx| match tx {
            N42PooledTxEnvelope::AltSig(a) => a.sender(),
            N42PooledTxEnvelope::Eth(_) => bogus,
        })
        .collect();
    let a = run(pooled.clone(), claims.clone(), None, Some((1, 3)), None);
    let b = run(pooled, claims, None, Some((1, 3)), Some(lanes));
    assert_eq!(a, b);
    assert!(a.iter().any(|(_, s)| *s == bogus) && a.iter().any(|(_, s)| *s != bogus));
}
