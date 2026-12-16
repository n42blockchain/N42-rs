// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A block's logs bloom and gov5 receipts root, computed in chunks on the
//! rayon pool.
//!
//! Both used to run serially over the whole receipt list, and the bloom ran
//! twice per build: once in the assembler's roots join and once beside
//! gov5's receipts root after the finish (W2, 70k receipts: 64 ms and 94 ms
//! of a 440 ms build). The bloom is an OR of per-log blooms, so chunks
//! combine in any order; gov5's root is one keccak over the concatenated
//! receipt encodings, so the chunks are encoded in parallel and absorbed in
//! order. Both results are byte-identical to the serial forms.

use alloy_consensus::TxReceipt;
use alloy_primitives::{logs_bloom, Bloom, Keccak256, Log, B256};
use n42_h2_consensus::header_profile::{encode_gov5_receipt, gov5_receipts_root, ReceiptView};
use rayon::prelude::*;

/// Receipts per chunk: ~1 ms of bloom work on the W2 shape, so a 70k block
/// splits into ~70 jobs. Blocks at or below one chunk stay serial.
const CHUNK: usize = 1024;

/// The logs bloom of `receipts`: [`logs_bloom`] over every log, in chunks.
pub fn parallel_logs_bloom<R>(receipts: &[R]) -> Bloom
where
    R: TxReceipt<Log = Log> + Sync,
{
    if receipts.len() <= CHUNK {
        return logs_bloom(receipts.iter().flat_map(|receipt| receipt.logs()));
    }
    receipts
        .par_chunks(CHUNK)
        .map(|chunk| logs_bloom(chunk.iter().flat_map(|receipt| receipt.logs())))
        .reduce(Bloom::default, |mut acc, part| {
            acc.accrue_bloom(&part);
            acc
        })
}

fn view<R: TxReceipt<Log = Log>>(receipt: &R) -> ReceiptView<'_> {
    ReceiptView { success: receipt.status(), cumulative_gas_used: receipt.cumulative_gas_used(), logs: receipt.logs() }
}

/// gov5's receipts root ([`gov5_receipts_root`]): the chunks' encodings
/// built in parallel, then hashed in order as one keccak stream.
pub fn parallel_gov5_receipts_root<R>(receipts: &[R]) -> B256
where
    R: TxReceipt<Log = Log> + Sync,
{
    if receipts.len() <= CHUNK {
        return gov5_receipts_root(receipts.iter().map(view));
    }
    let parts: Vec<Vec<u8>> = receipts
        .par_chunks(CHUNK)
        .map(|chunk| {
            let mut out = Vec::with_capacity(chunk.len() * 192);
            for receipt in chunk {
                encode_gov5_receipt(view(receipt), &mut out);
            }
            out
        })
        .collect();
    let mut hasher = Keccak256::new();
    for part in &parts {
        hasher.update(part);
    }
    hasher.finalize()
}

/// The builder's own execution fields after an assembly: gov5's receipts
/// root over `receipts`, and the bloom the assembler already put in the
/// block's header over the same receipts (`assembled_bloom`), not computed a
/// second time. Equal to
/// [`crate::hotstuff_consensus::gov5_receipt_root_bloom`] whenever the
/// header came from assembling `receipts`; the tests hold the assembler to
/// that.
pub fn gov5_root_with_assembled_bloom<R>(receipts: &[R], assembled_bloom: Bloom) -> (B256, Bloom)
where
    R: TxReceipt<Log = Log> + Sync,
{
    (parallel_gov5_receipts_root(receipts), assembled_bloom)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy_primitives::{Address, Bytes, LogData};

    /// `n` receipts, receipt `i` with `i % 5` logs of up to four topics and
    /// data of varying length: a contract-heavy block's shape.
    pub(crate) fn receipts_with_logs<T: Default>(n: usize) -> Vec<reth_ethereum_primitives::Receipt<T>> {
        (0..n)
            .map(|i| reth_ethereum_primitives::Receipt::<T> {
                tx_type: Default::default(),
                success: i % 7 != 3,
                cumulative_gas_used: 21_000 * (i as u64 + 1),
                logs: (0..i % 5)
                    .map(|j| Log {
                        address: Address::with_last_byte((i * 3 + j) as u8),
                        data: LogData::new_unchecked(
                            (0..(i + j) % 5)
                                .map(|t| B256::from(alloy_primitives::U256::from((i * 31 + j * 7 + t) as u64)))
                                .collect(),
                            Bytes::from(vec![(i ^ j) as u8; (i * 13 + j) % 90]),
                        ),
                    })
                    .collect(),
            })
            .collect()
    }

    /// The bloom as it was computed before: serially over every log.
    pub(crate) fn serial_bloom<R: TxReceipt<Log = Log>>(receipts: &[R]) -> Bloom {
        logs_bloom(receipts.iter().flat_map(|receipt| receipt.logs()))
    }

    /// gov5's root as it was computed before: one serial encode and hash.
    pub(crate) fn serial_root<R: TxReceipt<Log = Log>>(receipts: &[R]) -> B256 {
        gov5_receipts_root(receipts.iter().map(view))
    }

    #[test]
    fn chunked_bloom_and_root_equal_the_serial_forms() {
        for n in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17, 20_000] {
            let receipts = receipts_with_logs::<n42_tx_types::N42TxType>(n);
            assert_eq!(parallel_logs_bloom(&receipts), serial_bloom(&receipts), "bloom, {n} receipts");
            assert_eq!(parallel_gov5_receipts_root(&receipts), serial_root(&receipts), "root, {n} receipts");
        }
        assert_ne!(serial_bloom(&receipts_with_logs::<n42_tx_types::N42TxType>(20_000)), Bloom::ZERO);
    }

    #[test]
    fn empty_block_is_the_zero_bloom_and_keccak_of_nothing() {
        let none: [n42_tx_types::Receipt; 0] = [];
        assert_eq!(parallel_logs_bloom(&none), Bloom::ZERO);
        assert_eq!(parallel_gov5_receipts_root(&none), alloy_primitives::keccak256([]));
    }
}
