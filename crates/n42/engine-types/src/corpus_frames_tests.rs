// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Frame builds over the clients' common corpus (line G): 166 senders a
//! file taking turns, frames of 500, the files side by side, and a build
//! that fills half of the header's gas (`N42_BUILD_GAS_CAP`).

use std::collections::HashSet;
use std::sync::Arc;

use alloy_consensus::{Signed, Transaction as _, TxLegacy};
use alloy_primitives::{Address, Signature, TxKind, B256, U256};
use n42_tx_queue::{NewFrame, RoadMode, TxQueue};
use reth_primitives_traits::Recovered;
use reth_transaction_pool::{
    error::InvalidPoolTransactionError, BestTransactions, PoolTransaction, ValidPoolTransaction,
};

use super::{select_within, with_active};
use crate::N42PooledTransaction as Pooled;

const SENDERS: u64 = 166;
const RECEIVERS: u64 = 6_354;
const FRAME: u64 = 500;
const TX_GAS: u64 = 21_000;
/// An eighth of the corpus and of its block: a block still takes more than
/// `RECEIVERS` from each file, so its changed-accounts share is line G's.
const FILES: u64 = 6;
const BLOCK_FRAMES: u64 = 81;
const BLOCK_TXS: usize = (BLOCK_FRAMES * FRAME) as usize;
const BLOCK_GAS: u64 = BLOCK_FRAMES * FRAME * TX_GAS;

fn account(kind: u8, file: u64, index: u64) -> Address {
    let mut a = [0u8; 20];
    a[..8].copy_from_slice(&((file << 32 | index).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1).to_be_bytes());
    a[8..16].copy_from_slice(&(file << 32 | index).to_be_bytes());
    a[16] = kind;
    Address::from(a)
}

/// The `at`-th transaction of a file: senders in turn, receivers in turn.
fn corpus_tx(file: u64, at: u64) -> Pooled {
    let sender = account(1, file, at % SENDERS);
    let tx = TxLegacy {
        chain_id: Some(1220),
        nonce: at / SENDERS,
        gas_price: 1_000_000_000,
        gas_limit: TX_GAS,
        to: TxKind::Call(account(2, file, at % RECEIVERS)),
        value: U256::from(1),
        ..Default::default()
    };
    let hash = alloy_primitives::keccak256([file.to_be_bytes(), at.to_be_bytes()].concat());
    let signed: reth_ethereum_primitives::TransactionSigned =
        Signed::new_unchecked(tx, Signature::test_signature(), hash).into();
    Pooled::new(Recovered::new_unchecked(n42_tx_types::N42TxEnvelope::Eth(signed), sender), 110)
}

/// The files' connections, one frame of each in turn.
struct Feeder {
    frames: u64,
}

impl Feeder {
    fn push(&mut self, queue: &TxQueue<Pooled>) {
        let (file, n) = (self.frames % FILES, self.frames / FILES);
        self.frames += 1;
        let txs: Vec<Pooled> = (n * FRAME..(n + 1) * FRAME).map(|at| corpus_tx(file, at)).collect();
        let hashes: Vec<B256> = txs.iter().map(|tx| *tx.hash()).collect();
        let members = txs.iter().map(|tx| (tx.sender(), tx.nonce())).collect();
        let id = alloy_primitives::keccak256([file.to_be_bytes(), n.to_be_bytes()].concat());
        queue.push_frame(txs, Some(NewFrame { id, hashes, members, gas: FRAME * TX_GAS }));
    }
}

/// Transactions and distinct accounts of each of `blocks` blocks built as
/// the leader builds them: the selection taken by frame, cut at the build's
/// gas, the rest refused one by one from the last (as the build's lookahead
/// is) or, with `whole`, in one piece; the frames of the other connections
/// arriving meanwhile, the block handed off as an own one and pruned two
/// heights later.
fn leader(road: RoadMode, header_gas: u64, cap: u64, whole: bool, blocks: u64) -> Vec<(usize, usize)> {
    let queue = TxQueue::<Pooled>::with_run_length(8).with_frame_road(road);
    let mut feeder = Feeder { frames: 0 };
    let hash = |n: u64| B256::from(U256::from(0xb10c_0000 + n));
    let mut sealed: Vec<Vec<(Address, u64)>> = vec![Vec::new()];
    let mut out = Vec::new();
    for number in 1..=blocks {
        while queue.gate_len() < 8 * BLOCK_TXS {
            feeder.push(&queue);
        }
        queue.drain_now();
        let mut best = with_active(true, || select_within(&queue, hash(number - 1), header_gas, cap));
        let mut cands: Vec<Arc<ValidPoolTransaction<Pooled>>> = best
            .take_frame_segments()
            .into_iter()
            .flat_map(|(txs, from, to)| txs[from..to].to_vec())
            .collect();
        if cands.is_empty() {
            cands.extend(best.by_ref().take(BLOCK_TXS));
        }
        let mut over = cands.split_off(cands.len().min(BLOCK_TXS));
        if whole {
            queue.untake(std::mem::take(&mut over));
        }
        for (k, tx) in over.into_iter().rev().enumerate() {
            if k % 1_000 == 0 {
                feeder.push(&queue);
            }
            best.mark_invalid(&tx, InvalidPoolTransactionError::ExceedsGasLimit(TX_GAS, header_gas));
        }
        drop(best);
        let accounts: HashSet<Address> = cands.iter().flat_map(|tx| [tx.sender(), tx.to().unwrap_or_default()]).collect();
        out.push((cands.len(), accounts.len()));
        let body: Vec<(Address, u64)> = cands.iter().map(|tx| (tx.sender(), tx.nonce())).collect();
        let (dropped, _) = queue.forget_mined_parallel(hash(number - 1), body.len(), |i| body[i]);
        queue.hold_own_block(number, hash(number), dropped);
        sealed.push(body);
        if number > 2 {
            queue.prune_block(number - 2, hash(number - 2), &sealed[number as usize - 2], &[]);
        }
    }
    eprintln!("{road:?} header {}x cap {}: {out:?} {:?}", header_gas / BLOCK_GAS, cap / BLOCK_GAS, queue.road_stats());
    out
}

fn assert_line_g(blocks: &[(usize, usize)]) {
    for (n, (txs, accounts)) in blocks.iter().enumerate() {
        assert_eq!(*txs, BLOCK_TXS, "block {} is not full: {blocks:?}", n + 1);
        assert!(*accounts * 100 >= *txs * 95, "block {} changes {accounts} accounts: {blocks:?}", n + 1);
    }
}

/// The header allows twice what the build fills: every block is full, of
/// whole frames, and changes the corpus's share of accounts.
#[test]
fn a_capped_build_keeps_the_corpus_blocks_full_on_the_road() {
    assert_line_g(&leader(RoadMode::On, 2 * BLOCK_GAS, BLOCK_GAS, false, 16));
}

/// The same without the road, the frames through the lanes and the index.
#[test]
fn a_capped_build_keeps_the_corpus_blocks_full_off_the_road() {
    assert_line_g(&leader(RoadMode::Off, 2 * BLOCK_GAS, BLOCK_GAS, false, 16));
}

/// Where the harm lies: a plan of twice the build's fill leaves the later
/// blocks full when its unused half comes back in one piece, since the road
/// then knows its frames again.
#[test]
fn an_overlong_plan_handed_back_whole_harms_no_later_block() {
    assert_line_g(&leader(RoadMode::On, 2 * BLOCK_GAS, 0, true, 16));
}

/// The control: the same frames and connections with the header's limit
/// at the build's fill, as this repo's own floods run.
#[test]
fn the_corpus_blocks_are_full_when_the_header_is_the_fill() {
    assert_line_g(&leader(RoadMode::On, BLOCK_GAS, 0, false, 16));
}
