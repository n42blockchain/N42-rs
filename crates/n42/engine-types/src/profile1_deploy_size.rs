// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The single-transaction contract deploy size boundary on Profile 1, pinned
//! to gov5's `TestProfile1DeploySizeBoundary`
//! (`internal/profile1_deploy_size_test.go`, gov5 0e4e0342) to the gas.
//!
//! Profile 1 runs Amsterdam from genesis: a creation pays EIP-8037 state gas,
//! 120 x 1530 for the new account and 1530 per deployed byte, after the
//! EIP-7954 size check (65,536 bytes). EIP-7825's 2^24 bounds only the
//! regular gas: the part of the gas limit above it is the state-gas
//! reservoir (evm2 `ethereum::initial_gas_and_reservoir`), and state gas
//! the reservoir cannot pay spills into the regular budget. So 10,827 bytes
//! fit a 2^24 gas limit and 10,828 do not, while with 200M gas everything
//! up to 65,536 bytes deploys.
//!
//! The transaction is gov5's: type 2, a creation of value 0, max fee 2 gwei,
//! priority fee 1 gwei, nonce 0, from V3's funded sender, initcode
//! `PUSH3 n PUSH0 RETURN` (the runtime is n zero bytes); one block on the
//! V1 genesis (chain 1144) with V3 block 1's header (gas limit 480M, base
//! fee 1 gwei) holding only this transaction.

use crate::profile1_vectors::{chain, config, genesis_state, rewards, u64_of, vector};
use alloy_consensus::{Signed, TxEip1559};
use alloy_primitives::{address, Address, Bytes, Signature, TxKind, B256, U256};
use n42_tx_types::N42TxEnvelope;
use reth_chainspec::EthChainSpec as _;
use reth_evm::{
    execute::{BlockExecutor as _, Executor as _},
    ConfigureEvm as _,
};
use reth_primitives_traits::RecoveredBlock;

/// V3's funded sender (`allocAdditions`, 100 ETH): gov5's `v3Key`.
const SENDER: Address = address!("0xbbe8de86315808f7d16c5ae2650a17bbb22355f7");
const CAP_7825: u64 = 1 << 24;
const BIG: u64 = 200_000_000;

/// What one deployment gives: the receipt's status and gasUsed, the
/// transaction's execution and state gas (gov5's `AmsterdamCounters`), and
/// the block's gasUsed.
#[derive(Debug, PartialEq, Eq)]
struct Probe {
    ok: bool,
    used: u64,
    exec: u64,
    state: u64,
    header: u64,
}

fn initcode(n: u32) -> Bytes {
    let b = n.to_be_bytes();
    Bytes::from(vec![0x62, b[1], b[2], b[3], 0x5f, 0xf3])
}

/// V3 block 1's header (gas limit 480M, base fee 1 gwei) on the V1
/// genesis with V3's sender funded, and the chain's config.
fn chain_and_header() -> (std::sync::Arc<reth_chainspec::ChainSpec>, crate::profile1_vectors::Config, n42_header::N42Header) {
    let v3 = vector("V3/main.json");
    let spec = chain(&v3["allocAdditions"]);
    assert!(reth_chainspec::qmdb::is_n42_native(&spec.genesis));
    let c = config(&spec);
    let fields = &v3["blocks"][0]["header"];
    let header = n42_header::N42Header::from(alloy_consensus::Header {
        number: u64_of(&fields["number"]),
        timestamp: u64_of(&fields["timestamp"]),
        parent_hash: crate::profile1_vectors::b256(&fields["parentHash"]),
        beneficiary: fields["coinbase"].as_str().expect("coinbase").parse().expect("address"),
        gas_limit: u64_of(&fields["gasLimit"]),
        base_fee_per_gas: Some(u64_of(&fields["baseFeePerGas"])),
        parent_beacon_block_root: Some(B256::ZERO),
        withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
        ..Default::default()
    });
    assert_eq!((header.gas_limit, header.base_fee_per_gas), (480_000_000, Some(1_000_000_000)));
    assert_eq!(spec.chain().id(), 1144);
    assert_eq!(c.spec_at(header.timestamp, header.number), evm2::SpecId::AMSTERDAM);
    (spec, c, header)
}

/// gov5's transaction form from [`SENDER`] at `nonce`: max fee 2 gwei,
/// priority fee 1 gwei, value 0, empty access list.
fn tx(spec: &reth_chainspec::ChainSpec, nonce: u64, to: TxKind, gas: u64, input: Bytes) -> N42TxEnvelope {
    let tx = TxEip1559 {
        chain_id: spec.chain().id(),
        nonce,
        gas_limit: gas,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to,
        value: U256::ZERO,
        input,
        ..Default::default()
    };
    let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::with_last_byte(nonce as u8 + 1));
    N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::from(signed))
}

fn block_of(
    spec: &reth_chainspec::ChainSpec,
    header: n42_header::N42Header,
    txs: Vec<N42TxEnvelope>,
) -> RecoveredBlock<n42_tx_types::Block> {
    let senders = vec![SENDER; txs.len()];
    let body = n42_tx_types::BlockBody {
        transactions: txs,
        ommers: Vec::new(),
        withdrawals: Some(rewards(spec, header.beneficiary).into()),
    };
    RecoveredBlock::new_unhashed(n42_tx_types::Block::new(header, body), senders)
}

/// One block holding gov5's deployment of `n` zero bytes with `gas`,
/// executed per transaction (to read its counters) and by the import path
/// (`Executor::execute`); both must agree.
fn probe(n: u32, gas: u64) -> Probe {
    let (spec, c, header) = chain_and_header();
    let block = block_of(&spec, header, vec![tx(&spec, 0, TxKind::Create, gas, initcode(n))]);

    let mut ex = c.executor_for_block(genesis_state(&spec), block.sealed_block()).expect("an executor");
    ex.apply_pre_execution_changes().expect("pre-execution");
    let mut counters = None;
    ex.execute_transaction_with_commit_condition(block.transactions_recovered().next().expect("the tx"), |r, _| {
        counters = Some((r.is_success(), r.tx_gas_used(), r.execution_gas_spent(), r.state_gas_spent()));
        reth_evm::CommitChanges::Yes
    })
    .expect("the transaction executes");
    let out = ex.finish().expect("the block finishes");
    let (ok, used, exec, state) = counters.expect("counters");
    let receipt = &out.result.receipts[0];
    assert_eq!((receipt.success, receipt.cumulative_gas_used), (ok, used), "receipt against the tx result");

    let import = c.executor(genesis_state(&spec)).execute(&block).expect("the block executes");
    assert_eq!(import.result.receipts, out.result.receipts, "the import path's receipts");
    assert_eq!(import.result.gas_used, out.result.gas_used, "the import path's block gasUsed");
    Probe { ok, used, exec, state, header: out.result.gas_used }
}

/// The new-account charge and the per-byte deposit, from one- and two-byte
/// deployments, and gov5's one-byte totals.
#[test]
fn deploy_charges_183600_per_account_and_1530_per_byte() {
    let one = probe(1, BIG);
    let two = probe(2, BIG);
    assert_eq!(two.state - one.state, 1530, "code deposit state gas per byte");
    assert_eq!(one.state - 1530, 183_600, "new-account state gas");
    assert_eq!(one, Probe { ok: true, used: 209_218, exec: 24_384, state: 185_130, header: 185_130 });
}

/// gov5's rows (n, gas limit, status, receipt gasUsed, state, exec), and the
/// block's gasUsed = max(exec, state).
#[test]
fn deploy_size_boundary_matches_gov5() {
    #[rustfmt::skip]
    let rows: [(u32, u64, bool, u64, u64, u64); 6] = [
        (10_827, CAP_7825, true, 16_776_276, 16_748_910, 27_366),
        (10_828, CAP_7825, false, CAP_7825, 0, CAP_7825),
        (16_384, BIG, true, 25_280_319, 25_251_120, 29_199),
        (24_576, BIG, true, 37_817_023, 37_784_880, 32_143),
        (65_536, BIG, true, 100_504_383, 100_453_680, 50_703),
        (65_537, BIG, false, CAP_7825, 0, CAP_7825),
    ];
    let mut bad = Vec::new();
    for (n, gas, ok, used, state, exec) in rows {
        let want = Probe { ok, used, exec, state, header: exec.max(state) };
        let got = probe(n, gas);
        if ok {
            assert_eq!(state, 183_600 + 1530 * u64::from(n), "the row's own state figure");
        }
        if got != want {
            bad.push(format!("n={n} gas={gas}: got {got:?}, gov5 {want:?}"));
        }
    }
    assert!(bad.is_empty(), "differences from gov5:\n{}", bad.join("\n"));
}

/// The stock import's two-dimensional inclusion rule
/// (evm2 `block::ethereum` `validate_transaction_gas_limit`): a
/// transaction is refused when min(gas, 2^24) is over the block's regular
/// gas left or its gas limit is over the block's state gas left. Three
/// 65,536-byte creates at 200M gas leave 480M - 3 x 100,453,680 =
/// 178,638,960 state gas, under the fourth's 200M: a block of four is
/// refused at the fourth, one of three imports with gasUsed = its state
/// gas.
#[test]
fn import_refuses_a_fourth_200m_create_on_the_state_dimension() {
    let (spec, c, header) = chain_and_header();
    let creates = |k: u64| (0..k).map(|i| tx(&spec, i, TxKind::Create, BIG, initcode(65_536))).collect::<Vec<_>>();
    let three = c.executor(genesis_state(&spec)).execute(&block_of(&spec, header.clone(), creates(3))).expect("three fit");
    assert!(three.result.receipts.iter().all(|r| r.success));
    assert_eq!(three.result.gas_used, 3 * 100_453_680, "header gasUsed = max(regular, state)");
    let four = c.executor(genesis_state(&spec)).execute(&block_of(&spec, header, creates(4)));
    let err = format!("{:?}", four.expect_err("the fourth does not fit"));
    assert!(err.contains("TransactionGasLimitMoreThanAvailableBlockGas"), "{err}");
    assert!(err.contains("200000000") && err.contains("178638960"), "{err}");
}

/// A plain transfer with a 1,000,000,000 gas limit on the 480M block: its
/// regular part (2^24) fits, its gas limit is over the state gas left
/// (480M) even in an empty block, so a block holding it is refused.
#[test]
fn import_refuses_a_transfer_whose_gas_limit_is_over_the_block() {
    let (spec, c, header) = chain_and_header();
    let to = TxKind::Call(address!("0x0000000000000000000000000000000000001e91"));
    let block = block_of(&spec, header, vec![tx(&spec, 0, to, 1_000_000_000, Bytes::new())]);
    let err = format!("{:?}", c.executor(genesis_state(&spec)).execute(&block).expect_err("never includable"));
    assert!(err.contains("TransactionGasLimitMoreThanAvailableBlockGas"), "{err}");
    assert!(err.contains("1000000000") && err.contains("480000000"), "{err}");
}
