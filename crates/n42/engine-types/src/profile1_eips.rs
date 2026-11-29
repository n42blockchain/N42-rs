// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused EIP pins on the native profile-1 chain (evm2's Amsterdam spec),
//! for the rows of the EIP matrix (`audit-notes/eip-matrix-rs.md`, "Items
//! with no test") that a single block can show: EIP-161 (a touched empty
//! account is removed), EIP-7954 (the 64 KiB code-size cap on its own),
//! EIP-6110 (which address the deposit scan reads, and what it does with a
//! deposit-shaped log) and EIP-7997 (absent).
//!
//! Each test executes one block, header from gov5's V3 block 1 on V1's
//! genesis, through the stock executor. Its transactions carry a test
//! signature and a sender named directly (execution does not recover it).

use crate::profile1_vectors::{chain, config, genesis_state, rewards, u64_of, vector, Config};
use alloy_consensus::{Signed, TxEip1559};
use alloy_primitives::{address, keccak256, Address, Bytes, Signature, TxKind, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope;
use reth_chainspec::EthChainSpec as _;
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_primitives_traits::RecoveredBlock;
use std::sync::Arc;

type Output = reth_evm::BlockExecutionOutput<n42_tx_types::Receipt>;

const SENDER: Address = address!("0x00000000000000000000000000000000005e0d01");
const FUND: u128 = 1_000_000_000_000_000_000_000;

/// The native profile-1 chain, its config, and its genesis state with
/// [`SENDER`] funded.
fn native() -> (Arc<reth_chainspec::ChainSpec>, Config, CacheDB<EmptyDB>) {
    let v3 = vector("V3/main.json");
    let spec = chain(&v3["allocAdditions"]);
    assert!(reth_chainspec::qmdb::is_n42_native(&spec.genesis));
    let c = config(&spec);
    let mut db = genesis_state(&spec);
    db.insert_account_info(&SENDER, AccountInfo { balance: U256::from(FUND), ..Default::default() });
    (spec, c, db)
}

/// An EIP-1559 transaction from [`SENDER`] (test signature).
fn tx(spec: &reth_chainspec::ChainSpec, nonce: u64, to: TxKind, value: u64, gas_limit: u64, input: Bytes) -> N42TxEnvelope {
    let tx = TxEip1559 {
        chain_id: spec.chain().id(),
        nonce,
        gas_limit,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1,
        to,
        value: U256::from(value),
        input,
        ..Default::default()
    };
    let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::with_last_byte(nonce as u8 + 1));
    N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::from(signed))
}

/// V3 block 1's header carrying `txs` from [`SENDER`], executed on `db`.
fn execute(spec: &reth_chainspec::ChainSpec, c: &Config, db: CacheDB<EmptyDB>, txs: Vec<N42TxEnvelope>) -> Output {
    let v3 = vector("V3/main.json");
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
    assert_eq!(c.spec_at(header.timestamp, header.number), evm2::SpecId::AMSTERDAM);
    let senders = vec![SENDER; txs.len()];
    let body = n42_tx_types::BlockBody {
        transactions: txs,
        ommers: Vec::new(),
        withdrawals: Some(rewards(spec, header.beneficiary).into()),
    };
    let block = RecoveredBlock::new_unhashed(n42_tx_types::Block::new(header, body), senders);
    c.executor(db).execute(&block).expect("the block executes")
}

/// Initcode that returns `len` zero bytes as the runtime code
/// (`PUSH3 len PUSH1 0 RETURN`).
fn returning_zeros(len: usize) -> Bytes {
    let len = (len as u32).to_be_bytes();
    Bytes::from(vec![0x62, len[1], len[2], len[3], 0x60, 0x00, 0xf3])
}

/// EIP-161 (standard D4): an account that is empty (nonce 0, balance 0, no
/// code) and touched by a zero-value call is removed: the bundle names it
/// destroyed and the QMDB write set deletes its key. The same call to an
/// empty account that holds code leaves it.
#[test]
fn eip161_a_touched_empty_account_is_removed() {
    let (spec, c, mut db) = native();
    let empty = address!("0x0000000000000000000000000000000000e161e1");
    let coded = address!("0x0000000000000000000000000000000000e161c0");
    db.insert_account_info(&empty, AccountInfo::default());
    db.insert_account_info(&coded, AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0x00]))));
    let txs = vec![
        tx(&spec, 0, TxKind::Call(empty), 0, 100_000, Bytes::new()),
        tx(&spec, 1, TxKind::Call(coded), 0, 100_000, Bytes::new()),
    ];
    let out = execute(&spec, &c, db, txs);
    assert!(out.result.receipts.iter().all(|r| r.success), "both calls succeed");
    let account = out.state.state.get(&empty).expect("the touched empty account is in the bundle");
    assert!(account.info.is_none(), "the touched empty account is removed: {account:?}");
    if let Some(account) = out.state.state.get(&coded) {
        assert!(account.info.is_some(), "an account with code is never removed");
    }
    let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, 1_795_564_801);
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&out.state, leaf).to_operations();
    let key = n42_twig_core::qmdb_compat::gov5_account_key(&empty.0 .0);
    assert!(ops.iter().any(|op| op.key == key && op.value.is_none()), "the QMDB write set deletes its key");
}

/// EIP-7954 on its own: under Amsterdam a deployment may return runtime code
/// of exactly 0x10000 bytes (64 KiB, up from EIP-170's 0x6000); one byte
/// more fails the creation (no code, the receipt fails).
#[test]
fn eip7954_code_size_cap_is_64_kib() {
    let (spec, c, db) = native();
    const MAX: usize = 0x10000;
    let gas = 400_000_000;
    let out = execute(
        &spec,
        &c,
        db,
        vec![
            tx(&spec, 0, TxKind::Create, 0, gas / 2, returning_zeros(MAX)),
            tx(&spec, 1, TxKind::Create, 0, gas / 2, returning_zeros(MAX + 1)),
        ],
    );
    let at_max = SENDER.create(0);
    let over = SENDER.create(1);
    assert!(out.result.receipts[0].success, "code of exactly {MAX} bytes deploys");
    let info = out.state.state.get(&at_max).and_then(|a| a.info.clone()).expect("the contract exists");
    let code = info.code.clone().or_else(|| out.state.contracts.get(&info.code_hash).cloned()).expect("its code");
    assert_eq!(code.original_bytes().len(), MAX, "the deployed code's length");
    assert!(!out.result.receipts[1].success, "code of {} bytes fails", MAX + 1);
    let over_code = out.state.state.get(&over).and_then(|a| a.info.as_ref()).map(|i| i.code_hash);
    assert!(
        over_code.is_none_or(|h| h == alloy_primitives::KECCAK256_EMPTY),
        "no code at the failed creation's address"
    );
}

/// Runtime code that logs its calldata with one topic, `topic`
/// (`CALLDATACOPY(0, 0, size); LOG1(0, size, topic); STOP`).
fn logger(topic: B256) -> Bytecode {
    let mut code = vec![0x36, 0x5f, 0x5f, 0x37, 0x7f];
    code.extend_from_slice(topic.as_slice());
    code.extend_from_slice(&[0x36, 0x5f, 0xa1, 0x00]);
    Bytecode::new_raw(Bytes::from(code))
}

/// A canonical ABI `DepositEvent` payload (576 bytes) for the five fields.
fn deposit_event(fields: [&[u8]; 5]) -> Vec<u8> {
    let mut head = Vec::new();
    let mut tail = Vec::new();
    for field in fields {
        head.extend_from_slice(&U256::from(160 + tail.len()).to_be_bytes::<32>());
        tail.extend_from_slice(&U256::from(field.len()).to_be_bytes::<32>());
        let mut padded = field.to_vec();
        padded.resize(field.len().div_ceil(32) * 32, 0);
        tail.extend_from_slice(&padded);
    }
    head.extend(tail);
    head
}

/// EIP-6110 on profile 1, pinned as it is: the profile-1 genesis names no
/// `depositContractAddress`, so the chain spec carries no deposit contract
/// and evm2 scans Ethereum mainnet's address
/// `0x00000000219ab540356cBB839Cbe05303d7705Fa` (gov5 and n42-26 do the
/// same). That address holds no code on profile 1 and is not deployable
/// there (a plain CREATE from mainnet's deployer), so the scan is inert in
/// practice; but a deposit-shaped log from that address would become a 0x00
/// request, and one from any other address is ignored.
#[test]
fn eip6110_the_deposit_scan_reads_the_mainnet_address() {
    let (spec, c, mut db) = native();
    assert!(spec.genesis.config.deposit_contract_address.is_none(), "profile 1 names no deposit contract");
    assert!(spec.deposit_contract().is_none(), "the chain spec carries none");
    let mainnet = alloy_eips::eip6110::MAINNET_DEPOSIT_CONTRACT_ADDRESS;
    assert_eq!(mainnet, address!("0x00000000219ab540356cBB839Cbe05303d7705Fa"));
    assert!(!spec.genesis.alloc.contains_key(&mainnet), "no code there on profile 1");
    let other = address!("0x00000000000000000000000000000000000d6110");
    let topic = keccak256("DepositEvent(bytes,bytes,bytes,bytes,bytes)");
    db.insert_account_info(&mainnet, AccountInfo::default().with_code(logger(topic)));
    db.insert_account_info(&other, AccountInfo::default().with_code(logger(topic)));
    let (pubkey, credentials, amount, signature, index) = ([0x11u8; 48], [0x22u8; 32], [0x33u8; 8], [0x44u8; 96], [0x55u8; 8]);
    let data = Bytes::from(deposit_event([&pubkey, &credentials, &amount, &signature, &index]));
    assert_eq!(data.len(), 576);

    // From another address: ignored, no request.
    let out = execute(&spec, &c, db.clone(), vec![tx(&spec, 0, TxKind::Call(other), 0, 200_000, data.clone())]);
    assert_eq!(out.result.receipts[0].logs.iter().filter(|l| l.address == other).count(), 1, "the log is emitted");
    assert!(out.result.requests.iter().all(|r| r.first() != Some(&0x00)), "no deposit request from another address");
    assert_eq!(out.result.requests.requests_hash(), alloy_eips::eip7685::EMPTY_REQUESTS_HASH);

    // From the mainnet address: one 0x00 request with the five fields.
    let out = execute(&spec, &c, db, vec![tx(&spec, 0, TxKind::Call(mainnet), 0, 200_000, data)]);
    let mut expected = vec![0x00u8];
    for field in [&pubkey[..], &credentials, &amount, &signature, &index] {
        expected.extend_from_slice(field);
    }
    let deposits: Vec<_> = out.result.requests.iter().filter(|r| r.first() == Some(&0x00)).collect();
    assert_eq!(deposits.len(), 1, "one deposit request");
    assert_eq!(deposits[0].as_ref(), expected.as_slice(), "the request carries the five fields");
}

/// EIP-7997 (standard D2: absent): the deterministic CREATE2 factory is not
/// in the profile-1 genesis and a block does not put it in (no fork-time
/// state change), so `0x4e59b448...4956C` stays empty.
#[test]
fn eip7997_the_factory_is_absent() {
    let (spec, c, db) = native();
    let factory = address!("0x4e59b44847b379578588920cA78FbF26c0B4956C");
    assert!(!spec.genesis.alloc.contains_key(&factory), "not in the genesis");
    let out = execute(&spec, &c, db, Vec::new());
    assert!(!out.state.state.contains_key(&factory), "a block does not create it");
}
