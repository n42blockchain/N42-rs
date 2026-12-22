// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! rs's import of the balance-saturation vectors (the vectors carrying
//! `expectedPostStateRoot` in `testdata/p1_includability_vectors.json`,
//! `docs/P1_INCLUDABILITY_DRAFT.md` section 2.2): a balance credit past
//! 2^256 - 1, by a transfer and by a reward withdrawal, saturates. The block
//! runs through `HotStuffConsensus` (`validate_header`,
//! `validate_block_pre_execution`), `N42EvmConfig`'s executor on the vector's
//! parent state over the profile-1 test genesis, and
//! `validate_block_post_execution`; the test asserts that it imports, that the
//! credited account stays at 2^256 - 1, and that the QMDB root of the
//! post-state, built as a fresh forest of the whole post-state
//! (`qmdb_genesis_root`), equals the vector's `expectedPostStateRoot`. The
//! root with the credit wrapped instead is printed for comparison.

use crate::{hotstuff_consensus::HotStuffConsensus, n42_evm::N42EvmConfig};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_primitives::{Address, Bytes, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope as TransactionSigned;
use reth_consensus::{Consensus as _, FullConsensus as _, HeaderValidator as _};
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_primitives_traits::{RecoveredBlock, SealedHeader, SignedTransaction as _};
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};

const VECTORS: &str = include_str!("../testdata/p1_includability_vectors.json");

fn hex_bytes(value: &Value) -> Bytes {
    alloy_primitives::hex::decode(value.as_str().expect("a hex string")).expect("hex").into()
}

fn quantity_u64(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u64")
}

fn quantity_u256(value: &Value) -> U256 {
    U256::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u256")
}

/// The profile-1 test genesis on the vectors' slot grid.
fn chain(file: &Value) -> Arc<n42_header::N42ChainSpec> {
    let mut genesis: Value =
        serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/genesis_8s.json")).expect("genesis");
    genesis["timestamp"] = Value::String(format!("{:#x}", file["chain"]["genesisTimestamp"].as_u64().expect("ts")));
    let genesis: Genesis = serde_json::from_value(genesis).expect("a genesis");
    assert!(reth_chainspec::qmdb::is_profile1(&genesis));
    Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis)))
}

/// The parent state as a genesis allocation: the test genesis's accounts
/// (its system contracts) overlaid with the vector's `parentState`.
fn parent_alloc(genesis: &Genesis, vector: &Value) -> BTreeMap<Address, GenesisAccount> {
    let mut alloc: BTreeMap<Address, GenesisAccount> = genesis.alloc.clone().into_iter().collect();
    for (address, account) in vector["parentState"].as_object().expect("parentState") {
        let code = hex_bytes(&account["code"]);
        alloc.insert(
            address.parse().expect("address"),
            GenesisAccount {
                balance: quantity_u256(&account["balance"]),
                nonce: Some(quantity_u64(&account["nonce"])),
                code: (!code.is_empty()).then_some(code),
                ..Default::default()
            },
        );
    }
    alloc
}

fn database(alloc: &BTreeMap<Address, GenesisAccount>) -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    for (who, account) in alloc {
        let mut info = AccountInfo { balance: account.balance, nonce: account.nonce.unwrap_or_default(), ..Default::default() };
        if let Some(code) = &account.code {
            info = info.with_code(Bytecode::new_raw(code.clone()));
        }
        db.insert_account_info(who, info);
        for (slot, value) in account.storage.iter().flatten() {
            db.insert_account_storage(who, &U256::from_be_bytes(slot.0), &U256::from_be_bytes(value.0));
        }
    }
    db
}

/// The QMDB root of `alloc` as a fresh forest.
fn root_of(alloc: &BTreeMap<Address, GenesisAccount>) -> B256 {
    let genesis = Genesis { alloc: alloc.clone().into_iter().collect(), ..Default::default() };
    reth_chainspec::qmdb::qmdb_genesis_root(&genesis).expect("a QMDB root")
}

/// What rs's import does with one saturation vector.
#[derive(Debug)]
struct Outcome {
    import: Result<(), String>,
    /// The credited account, its parent balance and its post-state balance.
    credited: Address,
    before: U256,
    after: Option<U256>,
    /// The post-state root, and the root with the credit wrapped instead.
    root: Option<B256>,
    wrapped_root: Option<B256>,
}

fn run(vector: &Value, spec: &Arc<n42_header::N42ChainSpec>, consensus: &HotStuffConsensus<n42_header::N42ChainSpec>) -> Outcome {
    let header: n42_header::N42Header =
        alloy_rlp::Decodable::decode(&mut hex_bytes(&vector["header"]["rlp"]).as_ref()).expect("the header");
    let rewards: Vec<(Address, U256)> = vector["body"]["rewards"]
        .as_array()
        .expect("rewards")
        .iter()
        .map(|reward| (reward["address"].as_str().expect("address").parse().expect("address"), quantity_u256(&reward["amount"])))
        .collect();
    let txs: Vec<TransactionSigned> = vector["body"]["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|raw| TransactionSigned::decode_2718_exact(&hex_bytes(raw)).expect("decodes"))
        .collect();
    // The credited account and the amount it receives.
    let (credited, credit) = match txs.first() {
        Some(tx) => (alloy_consensus::Transaction::to(tx).expect("a call"), alloy_consensus::Transaction::value(tx)),
        None => (header.beneficiary, rewards.iter().find(|(who, _)| *who == header.beneficiary).expect("a coinbase reward").1),
    };
    let alloc = parent_alloc(&spec.genesis().clone(), vector);
    let before = alloc.get(&credited).map(|account| account.balance).unwrap_or_default();
    let senders = txs.iter().map(|tx| tx.try_recover().expect("recovers")).collect::<Vec<_>>();
    let sealed = SealedHeader::seal_slow(header);
    let mut outcome = Outcome { import: Ok(()), credited, before, after: None, root: None, wrapped_root: None };
    if let Err(err) = consensus.validate_header(&sealed) {
        outcome.import = Err(format!("validate_header: {err}"));
        return outcome;
    }
    let body = n42_tx_types::BlockBody {
        transactions: txs,
        ommers: Vec::new(),
        withdrawals: Some(n42_h2_consensus::rewards_to_withdrawals(&rewards).expect("withdrawals").into()),
    };
    let block = reth_primitives_traits::SealedBlock::from_sealed_parts(sealed, body);
    if let Err(err) = consensus.validate_block_pre_execution(&block) {
        outcome.import = Err(format!("validate_block_pre_execution: {err}"));
        return outcome;
    }
    let block = RecoveredBlock::new_sealed(block, senders);
    let output = match N42EvmConfig::new(Arc::clone(spec)).executor(database(&alloc)).execute(&block) {
        Ok(output) => output,
        Err(err) => {
            outcome.import = Err(format!("execution: {err}"));
            return outcome;
        }
    };
    // The post-state: the parent's allocation with the block's changes.
    let mut post = alloc;
    for (address, account) in &output.state.state {
        let Some(info) = &account.info else {
            post.remove(address);
            continue;
        };
        let entry = post.entry(*address).or_default();
        entry.balance = info.balance;
        entry.nonce = Some(info.nonce);
        let storage = entry.storage.get_or_insert_with(Default::default);
        for (slot, value) in &account.storage {
            let key = B256::from(slot.to_be_bytes::<32>());
            if value.present_value.is_zero() {
                storage.remove(&key);
            } else {
                storage.insert(key, B256::from(value.present_value.to_be_bytes::<32>()));
            }
        }
        if storage.is_empty() {
            entry.storage = None;
        }
    }
    outcome.after = post.get(&credited).map(|account| account.balance);
    outcome.root = Some(root_of(&post));
    let mut wrapped = post.clone();
    wrapped.entry(credited).or_default().balance = before.wrapping_add(credit);
    outcome.wrapped_root = Some(root_of(&wrapped));
    outcome.import = consensus
        .validate_block_post_execution(&block, &output.result, None, None)
        .map_err(|err| format!("validate_block_post_execution: {err}"));
    outcome
}

#[test]
fn rs_import_of_the_saturation_p1_vectors() {
    let file: Value = serde_json::from_str(VECTORS).expect("the vector file");
    let spec = chain(&file);
    let consensus = HotStuffConsensus::new(Arc::clone(&spec)).expect("the committee pool").without_header_signatures();
    let saturating: Vec<&Value> = file["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .filter(|vector| !vector["expectedPostStateRoot"].is_null())
        .collect();
    assert_eq!(saturating.len(), 2);
    for vector in saturating {
        let name = vector["name"].as_str().expect("name");
        assert_eq!(vector["expected"]["result"], "accept", "{name}");
        assert_eq!(vector["import"]["result"], "accept", "{name}");
        let outcome = run(vector, &spec, &consensus);
        println!(
            "{name}: import {:?}; {} before {:#x}, after {:?}; post-state root {:?}; root with the credit wrapped {:?}",
            outcome.import,
            outcome.credited,
            outcome.before,
            outcome.after.map(|balance| format!("{balance:#x}")),
            outcome.root,
            outcome.wrapped_root,
        );
        assert_eq!(outcome.import, Ok(()), "{name}");
        assert_eq!(outcome.before, U256::MAX, "{name}");
        assert_eq!(outcome.after, Some(U256::MAX), "{name}: the credit saturates");
        let expected: B256 = vector["expectedPostStateRoot"].as_str().expect("root").parse().expect("a root");
        assert_eq!(outcome.root, Some(expected), "{name}: the post-state root");
        assert_ne!(outcome.root, outcome.wrapped_root, "{name}: the wrapped credit gives another root");
    }
}
