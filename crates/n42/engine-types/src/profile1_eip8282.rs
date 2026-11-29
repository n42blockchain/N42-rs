// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The EIP-8282 builder-request calls on a native chain (standard B8 / D2,
//! gov5 `UsesEIP8282BuilderRequests` = Glamsterdam and not `IsN42Native`;
//! `docs/EVM2_PORT_PLAN.md` S1 / S2).
//!
//! Profile 1 executes evm2's Amsterdam spec from block 0, and evm2 gates the
//! two end-of-block EIP-8282 system calls on that spec alone. They are
//! harmless while both predeploys hold no code (an empty call changes
//! nothing and its type-only request is dropped), so every test here puts
//! code, nonce 1 and one queued request at both addresses, as a deployment
//! followed by a paid request would leave them. A call would then reset the
//! contract's excess slot and drain the queue into a 0x03 / 0x04 request.
//!
//! The serial executor (the engine-tree import, the payload builder's
//! `BasicBlockBuilder`, the follower's serial import) runs gov5's V3 blocks
//! here; the parallel build and the follower's parallel import run the same
//! check in `parallel_build`'s tests (`*_eip8282_*`). Mirrors n42-26's
//! `crates/n42-node/tests/profile1_vectors.rs` (`*eip8282*`).

use crate::profile1_vectors::{apply, block_of, chain, config, decode, genesis_state, hex, vector, Config};
use alloy_eips::eip8282::{
    BUILDER_DEPOSIT_CONTRACT_ADDRESS, BUILDER_DEPOSIT_CONTRACT_CODE, BUILDER_EXIT_CONTRACT_ADDRESS,
    BUILDER_EXIT_CONTRACT_CODE,
};
use alloy_primitives::{Address, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_trie::bundle_state::BundleState;
use std::sync::Arc;

/// Both EIP-8282 predeploy addresses.
pub(crate) const EIP8282_ADDRESSES: [Address; 2] = [BUILDER_DEPOSIT_CONTRACT_ADDRESS, BUILDER_EXIT_CONTRACT_ADDRESS];

/// Puts the two EIP-8282 predeploys into `db`: alloy-eips' runtime code,
/// nonce 1, the excess slot (0) at the inhibitor 2^256-1 and one queued
/// request each (count 1, queue tail 1, the entry's slots from 4 on: six for
/// a builder deposit, three for an exit). Same shape as n42-26's
/// `deploy_eip8282_predeploys`.
pub(crate) fn deploy_eip8282_predeploys<DB>(db: &mut CacheDB<DB>) {
    for (who, code, entry_slots) in [
        (BUILDER_DEPOSIT_CONTRACT_ADDRESS, &BUILDER_DEPOSIT_CONTRACT_CODE, 6u64),
        (BUILDER_EXIT_CONTRACT_ADDRESS, &BUILDER_EXIT_CONTRACT_CODE, 3),
    ] {
        db.insert_account_info(&who, AccountInfo::default().with_nonce(1).with_code(Bytecode::new_raw(code.clone())));
        db.insert_account_storage(&who, &U256::ZERO, &U256::MAX);
        db.insert_account_storage(&who, &U256::from(1), &U256::from(1));
        db.insert_account_storage(&who, &U256::from(3), &U256::from(1));
        for slot in 4..4 + entry_slots {
            db.insert_account_storage(&who, &U256::from(slot), &U256::from(0x4242_0000 + slot));
        }
    }
}

/// Whether `requests` carry a builder request (0x03 / 0x04).
pub(crate) fn has_builder_request(requests: &alloy_eips::eip7685::Requests) -> bool {
    requests.iter().any(|r| matches!(r.first(), Some(0x03 | 0x04)))
}

/// One QMDB operation: key and value (`None` = delete).
type Op = (B256, Option<Vec<u8>>);

/// What one block came to.
#[derive(Debug)]
struct Run {
    ops: Vec<Op>,
    root: B256,
    state: BundleState,
    requests: alloy_eips::eip7685::Requests,
    gas_used: u64,
}

/// V3 main's first `count` blocks executed in turn by `exec` on the
/// profile-1 genesis state, with the predeploys put into the state before
/// block `deploy_before` when it is `Some` (0: as if in the genesis; 1: as
/// a deployment in block 0 leaves them). Each block's sorted QMDB
/// operations and root (over the genesis forest, which never holds the
/// predeploys, so the roots compare the blocks' own writes), bundle,
/// requests and gas.
fn run(exec: &Config, count: usize, deploy_before: Option<usize>) -> Vec<Run> {
    let v3 = vector("V3/main.json");
    let spec = chain(&v3["allocAdditions"]);
    let blocks = v3["blocks"].as_array().expect("blocks");
    let genesis_hash = crate::profile1_vectors::b256(&blocks[0]["header"]["parentHash"]);
    let alloc = n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc);
    let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis_hash, &alloc).expect("the genesis forest");
    let mut db = genesis_state(&spec);
    let mut parent = genesis_hash;
    let mut out = Vec::new();
    for (i, block) in blocks.iter().take(count).enumerate() {
        if deploy_before == Some(i) {
            deploy_eip8282_predeploys(&mut db);
        }
        let txs = block["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .map(|raw| decode(&hex(raw)).expect("a V3 transaction decodes"))
            .collect();
        let recovered = block_of(&spec, &block["header"], txs).expect("a V3 block");
        let output = exec.executor(db.clone()).execute(&recovered).expect("the block executes");
        let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, recovered.header().timestamp);
        let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
        let mut sorted: Vec<Op> = ops.to_operations().into_iter().map(|op| (B256::from(op.key), op.value)).collect();
        sorted.sort();
        let prepared = forest.compute_operations(parent, ops).expect("the block applies");
        let root = prepared.root;
        let hash = B256::with_last_byte(0xe0 + i as u8);
        forest.insert(hash, recovered.header().number, prepared).expect("filed");
        parent = hash;
        apply(&mut db, &output.state);
        out.push(Run {
            ops: sorted,
            root,
            state: output.state,
            requests: output.result.requests,
            gas_used: output.result.gas_used,
        });
    }
    out
}

/// Every block of `deployed` equals the same block of `empty` (QMDB write
/// set, root, requests, gas) and leaves both predeploys alone.
fn assert_no_eip8282_calls(empty: &[Run], deployed: &[Run]) {
    assert_eq!(empty.len(), deployed.len());
    for (block, (empty, deployed)) in empty.iter().zip(deployed).enumerate() {
        for who in EIP8282_ADDRESSES {
            assert!(!deployed.state.state.contains_key(&who), "block {block}: {who} was called");
        }
        assert!(!has_builder_request(&deployed.requests), "block {block}: a builder request");
        assert_eq!(deployed.requests, empty.requests, "block {block}: requests");
        assert_eq!(
            deployed.requests.requests_hash(),
            alloy_eips::eip7685::EMPTY_REQUESTS_HASH,
            "block {block}: the requests hash is sha256(\"\")"
        );
        assert_eq!(deployed.ops, empty.ops, "block {block}: QMDB write set");
        assert_eq!(deployed.root, empty.root, "block {block}: QMDB root");
        assert_eq!(deployed.gas_used, empty.gas_used, "block {block}: gas used");
    }
}

/// The native profile-1 chain under evm2's Amsterdam spec.
fn native() -> (Arc<reth_chainspec::ChainSpec>, Config) {
    let v3 = vector("V3/main.json");
    let spec = chain(&v3["allocAdditions"]);
    assert!(!crate::n42_evm::eip8282_builder_requests_active(&spec.genesis));
    let c = config(&spec);
    let ts = crate::profile1_vectors::u64_of(&v3["blocks"][0]["header"]["timestamp"]);
    assert_eq!(c.spec_at(ts, 1), evm2::SpecId::AMSTERDAM, "the blocks run evm2's Amsterdam spec");
    (spec, c)
}

/// Code and queued requests at both predeploys from the start: no call, no
/// 0x03 / 0x04 request, their storage untouched, and every block's write
/// set, root, requests and gas equal those of the run with the addresses
/// empty.
#[test]
fn native_chain_makes_no_eip8282_calls_even_with_code_deployed() {
    let (_, c) = native();
    let empty = run(&c, 3, None);
    let deployed = run(&c, 3, Some(0));
    assert_no_eip8282_calls(&empty, &deployed);
}

/// The predeploys appear mid-chain, as a deployment in block 0 would leave
/// them (code in the state after block 0); blocks 1 and 2 make no call.
#[test]
fn native_chain_mid_chain_eip8282_deploy_makes_no_calls() {
    let (_, c) = native();
    let empty = run(&c, 3, None);
    let deployed = run(&c, 3, Some(1));
    assert_no_eip8282_calls(&empty, &deployed);
}

/// Over-gating guard: the same alloc and blocks on a chain that is not
/// N42-native, with reth's Amsterdam scheduled, make both calls (each resets
/// its contract's excess slot and drains the queued request into a 0x03 /
/// 0x04 request), as evm2 does. This is what the native tests above would
/// see without the gate.
#[test]
fn non_native_amsterdam_chain_keeps_the_eip8282_calls() {
    use reth_chainspec::{EthereumHardfork, ForkCondition};
    let (spec, _) = native();
    let mut plain = (*spec).clone();
    for key in ["n42Profile", "consensus", "hotstuff"] {
        plain.genesis.config.extra_fields.remove(key);
    }
    plain.hardforks.insert(EthereumHardfork::Amsterdam, ForkCondition::Timestamp(0));
    assert!(crate::n42_evm::eip8282_builder_requests_active(&plain.genesis));
    let c = config(&Arc::new(plain));
    let deployed = run(&c, 1, Some(0));
    let first = &deployed[0];
    for who in EIP8282_ADDRESSES {
        let account = first.state.state.get(&who).unwrap_or_else(|| panic!("{who} was not called"));
        let excess = account.storage.get(&U256::ZERO).expect("the excess slot changed");
        assert_eq!(excess.original_value(), U256::MAX, "{who}");
        assert_eq!(excess.present_value, U256::ZERO, "{who}");
    }
    for request_type in [0x03, 0x04] {
        assert!(
            first.requests.iter().any(|r| r.first() == Some(&request_type) && r.len() > 1),
            "no {request_type:#04x} request"
        );
    }
}

// ------------------------------------------------- user-paid request input --

/// A builder-deposit input the deposit predeploy accepts (184 bytes: pubkey
/// 48, withdrawal credentials 32, amount 8 big-endian gwei, signature 96;
/// the code reverts unless the amount is at least 1e9 gwei and the value
/// covers the fee plus the amount in wei). The input the mixed rounds send.
fn builder_deposit_input(amount_gwei: u64) -> Vec<u8> {
    let mut input = vec![0xa1; 48];
    input.extend_from_slice(&[0xc2; 32]);
    input.extend_from_slice(&amount_gwei.to_be_bytes());
    input.extend_from_slice(&[0xb3; 96]);
    input
}

/// Calls each predeploy (code only, nonce 1, empty storage, as the mixed
/// rounds' genesis holds them) with `(to, value, input)` in one native block
/// and returns each transaction's success and the predeploys' storage after.
fn user_requests(calls: &[(Address, U256, Vec<u8>)]) -> (Vec<bool>, BundleState) {
    use alloy_consensus::{SignableTransaction as _, TxEip1559, TxEnvelope};
    use alloy_eips::eip2718::{Decodable2718 as _, Encodable2718 as _};
    use alloy_signer::SignerSync as _;
    use reth_chainspec::EthChainSpec as _;
    let (spec, c) = native();
    let mut db = genesis_state(&spec);
    for (who, code) in [
        (BUILDER_DEPOSIT_CONTRACT_ADDRESS, &BUILDER_DEPOSIT_CONTRACT_CODE),
        (BUILDER_EXIT_CONTRACT_ADDRESS, &BUILDER_EXIT_CONTRACT_CODE),
    ] {
        db.insert_account_info(&who, AccountInfo::default().with_nonce(1).with_code(Bytecode::new_raw(code.clone())));
    }
    let key = alloy_primitives::keccak256("n42-mixed-matrix-8282-sender");
    let sender = alloy_signer_local::PrivateKeySigner::from_bytes(&key).expect("a key");
    db.insert_account_info(&sender.address(), AccountInfo::default().with_balance(U256::from(10u128.pow(21))));
    let txs = calls
        .iter()
        .enumerate()
        .map(|(nonce, (to, value, input))| {
            let tx = TxEip1559 {
                chain_id: spec.chain().id(),
                nonce: nonce as u64,
                gas_limit: 3_000_000,
                max_fee_per_gas: 2_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                to: alloy_primitives::TxKind::Call(*to),
                value: *value,
                access_list: Default::default(),
                input: input.clone().into(),
            };
            let signature = sender.sign_hash_sync(&tx.signature_hash()).expect("signed");
            let raw = TxEnvelope::from(tx.into_signed(signature)).encoded_2718();
            n42_tx_types::N42TxEnvelope::decode_2718(&mut raw.as_slice()).expect("decodes")
        })
        .collect();
    let recovered = block_of(&spec, &vector("V3/main.json")["blocks"][0]["header"], txs).expect("a block");
    let output = c.executor(db).execute(&recovered).expect("the block executes");
    assert!(!has_builder_request(&output.result.requests), "a native block drains nothing");
    (output.result.receipts.iter().map(|r| r.success).collect(), output.state)
}

fn slot(state: &BundleState, who: Address, slot: u64) -> U256 {
    state.state.get(&who).and_then(|a| a.storage.get(&U256::from(slot))).map(|s| s.present_value).unwrap_or_default()
}

/// The mixed rounds' builder-deposit and exit calls queue on a native chain
/// (count slot 1 and queue tail slot 3 rise), and e8282's deposit input
/// (184 x 0xab: an amount of 0xabab.. gwei, beyond any value) reverts.
#[test]
fn native_chain_queues_user_paid_builder_requests() {
    let one_eth_and_fee = U256::from(1_000_000_000_000_000_000u128 + 1_000_000_000);
    let (ok, state) = user_requests(&[
        (BUILDER_DEPOSIT_CONTRACT_ADDRESS, one_eth_and_fee, builder_deposit_input(1_000_000_000)),
        (BUILDER_DEPOSIT_CONTRACT_ADDRESS, one_eth_and_fee, builder_deposit_input(1_000_000_000)),
        (BUILDER_EXIT_CONTRACT_ADDRESS, U256::from(1_000_000_000u64), vec![0xcd; 48]),
        (BUILDER_DEPOSIT_CONTRACT_ADDRESS, U256::from(1_000_000_000u64), vec![0xab; 184]),
        (BUILDER_DEPOSIT_CONTRACT_ADDRESS, one_eth_and_fee, builder_deposit_input(999_999_999)),
    ]);
    assert_eq!(ok, [true, true, true, false, false]);
    assert_eq!(slot(&state, BUILDER_DEPOSIT_CONTRACT_ADDRESS, 1), U256::from(2), "deposit count");
    assert_eq!(slot(&state, BUILDER_DEPOSIT_CONTRACT_ADDRESS, 3), U256::from(2), "deposit queue tail");
    assert_eq!(slot(&state, BUILDER_EXIT_CONTRACT_ADDRESS, 1), U256::from(1), "exit count");
    let input = builder_deposit_input(1_000_000_000);
    println!("deposit input 0x{} value {one_eth_and_fee}", alloy_primitives::hex::encode(&input));
}
