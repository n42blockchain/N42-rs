// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `BLOCKHASH` of a block this node does not know.
//!
//! The opcode asks the state only for the 256 blocks below the executing one,
//! and every one of them exists: a hash the state cannot name is this node's
//! gap, never the value zero. Executing on with zero writes a wrong state and
//! a wrong root (chain 1210, block 192677). It is an internal error, which no
//! road turns into a verdict on the block.

use alloy_consensus::{SignableTransaction as _, TxLegacy};
use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use alloy_signer::SignerSync as _;
use n42_tx_types::{Block, N42Primitives};
use reth_evm::{
    database::StateProviderDatabase,
    execute::{BlockExecutionError, Executor as _},
    ConfigureEvm as _,
};
use reth_primitives_traits::{Block as _, SealedBlock};
use reth_provider::{
    test_utils::{ExtendedAccount, MockEthProvider},
    StateProviderFactory as _,
};
use std::sync::Arc;

/// `sstore(number, blockhash(calldataload(0)))`.
const STORES_A_BLOCK_HASH: [u8; 6] = [0x5f, 0x35, 0x40, 0x43, 0x55, 0x00];
const CONTRACT: Address = Address::repeat_byte(0xc7);
/// The executing block.
const NUMBER: u64 = 1_000;

pub(crate) fn signer() -> alloy_signer_local::PrivateKeySigner {
    alloy_signer_local::PrivateKeySigner::from_bytes(&B256::repeat_byte(0x71)).expect("key")
}

pub(crate) fn chain() -> Arc<n42_header::N42ChainSpec> {
    let genesis: alloy_genesis::Genesis = serde_json::from_value(serde_json::json!({
        "config": {
            "chainId": 1143, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0,
            "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0, "istanbulBlock": 0,
            "berlinBlock": 0, "londonBlock": 0, "terminalTotalDifficulty": 0, "shanghaiTime": 0
        },
        "alloc": {}, "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0"
    }))
    .expect("genesis");
    Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis)))
}

/// A provider that knows block `NUMBER - 1` and block `NUMBER - 256`, and
/// holds the zero hash of a snapshot's placeholder header at `NUMBER - 2`.
fn provider() -> MockEthProvider<N42Primitives> {
    let provider = MockEthProvider::<N42Primitives>::new();
    for (number, hash) in [
        (NUMBER - 1, B256::repeat_byte(0x01)),
        (NUMBER - 256, B256::repeat_byte(0x56)),
        (NUMBER - 2, B256::ZERO),
    ] {
        let header = alloy_consensus::Header { number, ..Default::default() };
        provider.add_header(hash, n42_header::N42Header::from(header));
    }
    provider.add_account(signer().address(), ExtendedAccount::new(0, U256::from(1_000_000)));
    provider.add_account(
        CONTRACT,
        ExtendedAccount::new(1, U256::ZERO).with_bytecode(Bytes::from_static(&STORES_A_BLOCK_HASH)),
    );
    provider
}

/// Block `NUMBER`, whose one transaction stores the hash of block `asked`.
fn block(asked: u64) -> SealedBlock<Block> {
    let tx = TxLegacy {
        chain_id: Some(1143),
        gas_limit: 100_000,
        to: TxKind::Call(CONTRACT),
        input: B256::from(U256::from(asked)).to_vec().into(),
        ..Default::default()
    };
    let signature = signer().sign_hash_sync(&tx.signature_hash()).expect("signs");
    let transactions = vec![reth_ethereum_primitives::TransactionSigned::from(tx.into_signed(signature)).into()];
    Block {
        header: n42_header::N42Header::from(alloy_consensus::Header {
            number: NUMBER,
            parent_hash: B256::repeat_byte(0x01),
            timestamp: NUMBER * 8,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(alloy_consensus::constants::EMPTY_WITHDRAWALS),
            ..Default::default()
        }),
        body: alloy_consensus::BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(Default::default()) },
    }
    .seal_slow()
}

/// What the contract stores for the hash of block `asked`.
fn stored(asked: u64) -> Result<B256, BlockExecutionError> {
    let state = provider().latest().expect("state");
    let db = StateProviderDatabase::new(reth_provider::StateProvider::into_evm_state_provider(state));
    let block = block(asked).try_recover().expect("recovered");
    let output = n42_engine_types::N42EvmConfig::new(chain()).executor(db).execute(&block)?;
    // Zero stored over zero leaves the contract untouched.
    let slot = output.state.account(&CONTRACT).and_then(|account| account.storage.get(&U256::from(NUMBER)));
    Ok(slot.map(|slot| B256::from(slot.present_value)).unwrap_or_default())
}

#[test]
fn a_known_hash_inside_the_window_is_read() {
    assert_eq!(stored(NUMBER - 1).expect("executes"), B256::repeat_byte(0x01));
    assert_eq!(stored(NUMBER - 256).expect("executes"), B256::repeat_byte(0x56), "the window's last block");
}

/// The error is internal: a validation error would make the block INVALID.
#[test]
fn an_unknown_hash_inside_the_window_is_an_internal_error() {
    for (asked, what) in [(NUMBER - 3, "no such header"), (NUMBER - 255, "no such header"), (NUMBER - 2, "a placeholder")] {
        match stored(asked) {
            Err(BlockExecutionError::Internal(err)) => {
                assert!(err.to_string().contains(&asked.to_string()), "the error names block {asked}: {err}");
            }
            other => panic!("BLOCKHASH({asked}), {what}: {other:?}"),
        }
    }
}

/// Outside the window the opcode answers zero and asks nothing, as on Ethereum.
#[test]
fn a_number_outside_the_window_stays_zero() {
    for asked in [0, NUMBER - 257, NUMBER, NUMBER + 1, u64::MAX] {
        assert_eq!(stored(asked).expect("executes"), B256::ZERO, "BLOCKHASH({asked})");
    }
}
