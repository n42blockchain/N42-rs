// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An account whose code hash this node holds no bytecode for.
//!
//! The execution ends with an internal error that names it, which
//! no road turns into a verdict on the block. An account without code (the
//! hash of empty code, the zero hash, or none) reads as empty code.

use crate::block_hash_tests::{chain, signer};
use alloy_consensus::{SignableTransaction as _, TxLegacy};
use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, KECCAK256_EMPTY, U256};
use alloy_signer::SignerSync as _;
use n42_engine_types::{parallel_build::import_block, parallel_transfer::Dispatch, unknown_code::CodeUnknownToBlock, N42EvmConfig};
use n42_tx_types::{Block, N42Primitives};
use reth_evm::{
    database::StateProviderDatabase,
    execute::{BlockExecutionError, Executor as _},
    ConfigureEvm as _,
};
use reth_primitives_traits::{Block as _, RecoveredBlock};
use reth_provider::{
    test_utils::{ExtendedAccount, MockEthProvider},
    EvmStateProviderAdapter, StateProvider as _, StateProviderBox, StateProviderFactory as _,
};

/// `sstore(number, extcodesize(calldataload(0)))`.
const STORES_A_CODE_SIZE: [u8; 6] = [0x5f, 0x35, 0x3b, 0x43, 0x55, 0x00];
const READER: Address = Address::repeat_byte(0xc8);
const TARGET: Address = Address::repeat_byte(0xc9);
/// The target's code: `sstore(1, 1)`.
const CODE: [u8; 6] = [0x60, 0x01, 0x60, 0x01, 0x55, 0x00];
const NUMBER: u64 = 1_000;

type Provider = MockEthProvider<N42Primitives>;

/// A provider whose accounts are the sender, the reader and `target`.
fn provider(target: ExtendedAccount) -> Provider {
    let provider = Provider::new();
    provider.add_account(signer().address(), sender());
    provider.add_account(READER, ExtendedAccount::new(1, U256::ZERO).with_bytecode(Bytes::from_static(&STORES_A_CODE_SIZE)));
    provider.add_account(TARGET, target);
    provider
}

fn sender() -> ExtendedAccount {
    ExtendedAccount::new(0, U256::from(1_000_000))
}

/// The target with its code, and the target with the code's hash alone.
fn with_code() -> ExtendedAccount {
    ExtendedAccount::new(1, U256::ZERO).with_bytecode(Bytes::from_static(&CODE))
}

fn without_its_code() -> ExtendedAccount {
    ExtendedAccount::new(1, U256::ZERO).with_code_hash(keccak256(CODE))
}

fn database(provider: &Provider) -> StateProviderDatabase<EvmStateProviderAdapter<StateProviderBox>> {
    StateProviderDatabase::new(provider.latest().expect("state").into_evm_state_provider())
}

/// Block `NUMBER` with one transaction to `to`.
fn block(to: Address, input: Bytes) -> RecoveredBlock<Block> {
    let tx = TxLegacy { chain_id: Some(1143), gas_limit: 100_000, to: TxKind::Call(to), input, ..Default::default() };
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
    .try_recover()
    .expect("recovered")
}

fn size_of_the_target() -> RecoveredBlock<Block> {
    block(READER, TARGET.into_word().to_vec().into())
}

/// Executes `block` on `provider`: the value `account` ends with at `slot`.
fn stored(provider: &Provider, block: &RecoveredBlock<Block>, account: Address, slot: u64) -> Result<U256, BlockExecutionError> {
    let output = N42EvmConfig::new(chain()).executor(database(provider)).execute(block)?;
    assert!(output.result.receipts[0].success);
    // Zero stored over zero leaves the account untouched.
    let slot = output.state.account(&account).and_then(|account| account.storage.get(&U256::from(slot)));
    Ok(slot.map(|slot| slot.present_value).unwrap_or_default())
}

/// `result` is an internal error naming the block, `account` and the target's
/// code hash: a validation error would make the block INVALID.
#[track_caller]
fn assert_no_verdict<T: std::fmt::Debug>(result: Result<T, BlockExecutionError>, account: Address, what: &str) {
    match result {
        Err(BlockExecutionError::Internal(err)) => {
            let named = err.downcast_other::<CodeUnknownToBlock>().unwrap_or_else(|| panic!("{what}: {err}"));
            assert_eq!((named.asking, named.parent), (NUMBER, B256::repeat_byte(0x01)), "{what}");
            assert_eq!((named.account, named.code_hash), (Some(account), keccak256(CODE)), "{what}");
        }
        other => panic!("{what}: {other:?}"),
    }
}

/// Called or read, once and again; and executed as ever with the code there.
#[test]
fn a_missing_code_is_an_internal_error_until_it_is_there() {
    let provider = provider(without_its_code());
    let (called, read) = (block(TARGET, Bytes::new()), size_of_the_target());
    for _ in 0..2 {
        assert_no_verdict(stored(&provider, &called, TARGET, 1), TARGET, "called");
        assert_no_verdict(stored(&provider, &read, READER, NUMBER), TARGET, "read");
        let again = n42_engine_types::head_reexecution::reexecute_block(&N42EvmConfig::new(chain()), database(&provider), &called);
        assert_no_verdict(again, TARGET, "a head executed once more");
    }
    provider.add_account(TARGET, with_code());
    assert_eq!(stored(&provider, &called, TARGET, 1).expect("executes"), U256::from(1));
    assert_eq!(stored(&provider, &read, READER, NUMBER).expect("executes"), U256::from(CODE.len()));
}

/// Whether a sender with a code hash may send depends on the code.
#[test]
fn a_sender_whose_code_is_missing_is_not_judged() {
    let provider = provider(with_code());
    provider.add_account(signer().address(), sender().with_code_hash(keccak256(CODE)));
    // The target's code is the sender's here: take it away as well.
    provider.add_account(TARGET, ExtendedAccount::new(1, U256::ZERO));
    assert_no_verdict(stored(&provider, &size_of_the_target(), READER, NUMBER), signer().address(), "sent");
}

#[test]
fn an_account_without_code_reads_as_empty_code() {
    let plain = || ExtendedAccount::new(1, U256::ZERO);
    for (target, what) in [
        (plain(), "no hash"),
        (plain().with_code_hash(KECCAK256_EMPTY), "the hash of empty code"),
        (plain().with_code_hash(B256::ZERO), "the zero hash"),
    ] {
        let provider = provider(target);
        assert_eq!(stored(&provider, &size_of_the_target(), READER, NUMBER).expect(what), U256::ZERO, "{what}: read");
        assert_eq!(stored(&provider, &block(TARGET, Bytes::new()), TARGET, 1).expect(what), U256::ZERO, "{what}: called");
    }
}

/// The parallel import leaves the block to the serial one, which ends in the
/// internal error above.
#[test]
fn the_parallel_import_does_not_take_a_missing_code_for_none() {
    let import = |provider: &Provider| {
        let open = || Some(database(provider));
        import_block(&N42EvmConfig::new(chain()), &block(TARGET, Bytes::new()), database(provider), &open, Dispatch::LargestFirst(4), None)
            .map(|(output, _)| output.result.gas_used)
    };
    assert_eq!(import(&provider(ExtendedAccount::new(1, U256::ZERO))).expect("a plain transfer"), 21_000);
    let refused = import(&provider(without_its_code()));
    assert!(refused.is_err(), "{refused:?}");
}

/// What `eth_getCode` reads: an error instead of no code.
#[test]
fn the_code_of_an_account_is_an_error_when_it_is_missing() {
    let read = |target: ExtendedAccount| provider(target).latest().expect("state").account_code(&TARGET);
    let err = read(without_its_code()).expect_err("no answer");
    assert!(err.to_string().contains(&keccak256(CODE).to_string()), "{err}");
    assert_eq!(read(with_code()).expect("reads").expect("code").original_bytes(), Bytes::from_static(&CODE));
    let plain = || ExtendedAccount::new(1, U256::ZERO);
    for target in [plain(), plain().with_code_hash(KECCAK256_EMPTY), plain().with_code_hash(B256::ZERO)] {
        assert_eq!(read(target).expect("reads"), None);
    }
}
