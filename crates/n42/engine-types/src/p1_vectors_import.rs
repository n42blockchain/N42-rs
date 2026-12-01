// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! rs's IMPORT verdict on every Profile-1 includability vector
//! (`testdata/p1_includability_vectors.json`, `docs/P1_INCLUDABILITY_DRAFT.md`).
//!
//! The vectors' `expected` is the VOTE rule. Import is a different list
//! (the binding stage, decode and widths, tx type, slot 5 / verifiers, the
//! rewards rule, the deferred fields and execution validity): a block the
//! vote refuses may still import, and every honest client has to give a
//! certified block the same import verdict. This test runs each vector
//! through what rs's import does with it: the validator's decode of the wire
//! block (`decode_raw_block_body_ref`), the payload conversion's transaction
//! decode and sender recovery, `N42Consensus`'s type gates, `HotStuffConsensus`
//! (`validate_header`, `validate_header_against_parent` with this node's
//! result for the parent, `validate_block_pre_execution`), and the block's
//! execution by `N42EvmConfig` on the vector's parent state over the
//! profile-1 test genesis (its system contracts), then
//! `validate_block_post_execution`. It asserts the verdicts recorded in
//! [`IMPORT_ACCEPTS`] (the refuse vectors rs's import accepts).

use crate::{hotstuff_consensus::HotStuffConsensus, n42_evm::N42EvmConfig};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, Bytes, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, EmptyDB},
};
use n42_tx_types::N42TxEnvelope as TransactionSigned;
use reth_chainspec::EthChainSpec as _;
use reth_consensus::{Consensus as _, FullConsensus as _, HeaderValidator as _};
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_primitives_traits::{RecoveredBlock, SealedHeader, SignedTransaction as _};
use serde_json::Value;
use std::sync::Arc;

const VECTORS: &str = include_str!("../testdata/p1_includability_vectors.json");

/// Refuse vectors (by the vote rule) that rs's import accepts, at this
/// commit. Every other refuse vector is refused at import, and every accept
/// vector imports.
const IMPORT_ACCEPTS: &[&str] = &[
    // Vote-only rules (the coordinator's ruling: import is the binding stage,
    // decode and widths, tx type, slot 5 / verifiers, the rewards rule, the
    // deferred fields and execution validity); gov5 accepts each at import.
    "refuse_legacy_without_chain_id",
    "refuse_block_gas_over_by_one",
    "refuse_three_170m_transfers",
    "refuse_sender_then_authority",
    "refuse_sender_then_authority_next_nonce",
    "refuse_self_sponsored_authorization_alone",
    "refuse_delegated_sender",
    "refuse_delegated_sender_second",
    "refuse_balance_two_transactions_one_wei_short",
    "refuse_fund_then_spend_partial",
    "refuse_balance_sum_overflow",
    // Split against gov5 (which refuses at import): stage H's slot 5 and
    // verifiers, not refused by rs's decode yet.
    "refuse_body_verifiers",
    "refuse_body_verifiers_well_formed",
    "refuse_body_zkproof",
    "refuse_body_zkproof_explicit_empty",
    // Split against gov5: evm2 sums the up-front cost with saturation
    // (`ethereum/eip1559.rs:79`), so value 2^256-1 plus gas passes the
    // balance check of a 2^256-1 balance (`ethereum/mod.rs:453`); geth and
    // gov5 refuse the transaction.
    "refuse_balance_value_overflow",
];

fn hex_bytes(value: &Value) -> Bytes {
    alloy_primitives::hex::decode(value.as_str().expect("a hex string")).expect("hex").into()
}

fn quantity_u64(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u64")
}

fn quantity_u256(value: &Value) -> U256 {
    U256::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u256")
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    use alloy_rlp::Encodable as _;
    let payload: Vec<u8> = items.concat();
    let mut out = Vec::new();
    alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
    out.extend_from_slice(&payload);
    out
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    use alloy_rlp::Encodable as _;
    let mut out = Vec::new();
    bytes.encode(&mut out);
    out
}

fn rewards_of(vector: &Value) -> Vec<(Address, U256)> {
    vector["body"]["rewards"]
        .as_array()
        .expect("rewards")
        .iter()
        .map(|reward| (reward["address"].as_str().expect("address").parse().expect("address"), quantity_u256(&reward["amount"])))
        .collect()
}

/// `[header, txs, verifiers, rewards(, slot 5)]`, as the vectors define it.
fn wire_block(vector: &Value) -> Vec<u8> {
    use alloy_rlp::Encodable as _;
    let body = &vector["body"];
    let header = hex_bytes(&vector["header"]["rlp"]).to_vec();
    let txs: Vec<Vec<u8>> =
        body["transactions"].as_array().expect("transactions").iter().map(|raw| rlp_bytes(&hex_bytes(raw))).collect();
    let verifiers: Vec<Vec<u8>> =
        body["verifiers"].as_array().expect("verifiers").iter().map(|item| hex_bytes(item).to_vec()).collect();
    let rewards: Vec<Vec<u8>> = rewards_of(vector)
        .into_iter()
        .map(|(address, amount)| {
            let mut a = Vec::new();
            address.encode(&mut a);
            let mut b = Vec::new();
            amount.encode(&mut b);
            rlp_list(&[a, b])
        })
        .collect();
    let mut items = vec![header, rlp_list(&txs), rlp_list(&verifiers), rlp_list(&rewards)];
    if !body["zkproof"].is_null() {
        items.push(rlp_bytes(&hex_bytes(&body["zkproof"])));
    }
    rlp_list(&items)
}

/// The template vector expanded (the file's rule), as the bin harness does.
fn expanded(vector: &Value, keys: &Value) -> Value {
    use alloy_consensus::SignableTransaction as _;
    use alloy_eips::eip2718::Encodable2718 as _;
    let template = &vector["body"]["transactionTemplate"];
    if template.is_null() {
        return vector.clone();
    }
    let secret: B256 =
        keys[template["from"].as_str().expect("from")]["secret"].as_str().expect("secret").parse().expect("secret");
    let signer = alloy_signer_local::PrivateKeySigner::from_bytes(&secret).expect("a valid secret");
    let to = template["to"].as_str().map(|to| to.parse::<Address>().expect("to"));
    let nonce_start = quantity_u64(&template["nonceStart"]);
    let transactions: Vec<Value> = (0..template["count"].as_u64().expect("count"))
        .map(|i| {
            let tx = alloy_consensus::TxEip1559 {
                chain_id: quantity_u64(&template["chainId"]),
                nonce: nonce_start + i,
                gas_limit: quantity_u64(&template["gas"]),
                max_fee_per_gas: quantity_u256(&template["maxFeePerGas"]).to::<u128>(),
                max_priority_fee_per_gas: quantity_u256(&template["maxPriorityFeePerGas"]).to::<u128>(),
                to: to.map_or(alloy_primitives::TxKind::Create, alloy_primitives::TxKind::Call),
                value: quantity_u256(&template["value"]),
                access_list: Default::default(),
                input: hex_bytes(&template["input"]),
            };
            let (signature, recovery) =
                signer.credential().sign_prehash_recoverable(tx.signature_hash().as_slice()).expect("signs");
            let signature = alloy_primitives::Signature::from((signature, recovery));
            let raw = alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).encoded_2718();
            Value::String(alloy_primitives::hex::encode_prefixed(raw))
        })
        .collect();
    let mut out = vector.clone();
    out["body"]["transactions"] = Value::Array(transactions);
    out
}

/// The profile-1 test genesis on the vectors' slot grid.
fn chain(file: &Value) -> Arc<n42_header::N42ChainSpec> {
    let mut genesis: Value =
        serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/genesis_8s.json")).expect("genesis");
    genesis["timestamp"] = Value::String(format!("{:#x}", file["chain"]["genesisTimestamp"].as_u64().expect("ts")));
    let genesis: alloy_genesis::Genesis = serde_json::from_value(genesis).expect("a genesis");
    assert!(reth_chainspec::qmdb::is_profile1(&genesis));
    Arc::new(n42_header::N42ChainSpec::from(reth_chainspec::ChainSpec::from(genesis)))
}

fn parent_state(spec: &n42_header::N42ChainSpec, vector: &Value) -> CacheDB<EmptyDB> {
    let mut db = CacheDB::new(EmptyDB::default());
    for (who, account) in &spec.genesis().alloc {
        let mut info = AccountInfo { balance: account.balance, nonce: account.nonce.unwrap_or_default(), ..Default::default() };
        if let Some(code) = &account.code {
            info = info.with_code(Bytecode::new_raw(code.clone()));
        }
        db.insert_account_info(who, info);
        for (slot, value) in account.storage.iter().flatten() {
            db.insert_account_storage(who, &U256::from_be_bytes(slot.0), &U256::from_be_bytes(value.0));
        }
    }
    for (address, account) in vector["parentState"].as_object().expect("parentState") {
        let code = hex_bytes(&account["code"]);
        let mut info = AccountInfo {
            balance: quantity_u256(&account["balance"]),
            nonce: quantity_u64(&account["nonce"]),
            ..Default::default()
        };
        if !code.is_empty() {
            info = info.with_code(Bytecode::new_raw(code));
        }
        db.insert_account_info(&address.parse::<Address>().expect("address"), info);
    }
    db
}

/// rs's import verdict: `Ok(())` imports, `Err(stage: reason)` refuses.
fn import_verdict(
    vector: &Value,
    spec: &Arc<n42_header::N42ChainSpec>,
    consensus: &HotStuffConsensus<n42_header::N42ChainSpec>,
) -> Result<(), String> {
    // The validator's decode of the wire block (h2-node intake).
    let wire = wire_block(vector);
    // B15 at the validator's intake (`service.rs` `profile1_header_refusal`).
    let max_block_bytes = vector["maxBlockBytes"].as_u64().expect("maxBlockBytes");
    n42_h2_consensus::HeaderRules::profile1(480_000_000, max_block_bytes, None)
        .check_block_bytes(wire.len())
        .map_err(|err| format!("block_size (service.rs intake): {err}"))?;
    let profile = n42_h2_consensus::N42HeaderProfile::Gov5H2;
    n42_h2_consensus::decode_raw_block_body_ref(&wire, profile).map_err(|err| format!("decode (block_body.rs): {err}"))?;
    let header: n42_header::N42Header =
        alloy_rlp::Decodable::decode(&mut hex_bytes(&vector["header"]["rlp"]).as_ref()).map_err(|err| format!("header rlp: {err}"))?;
    let voted: B256 = vector["votedBlockHash"].as_str().expect("voted").parse().expect("voted");
    if header.hash_slow() != voted {
        return Err("payload_header: the header does not hash to the voted hash (engine_validator.rs)".into());
    }
    // The payload conversion: each transaction decodes exactly, senders recover.
    let mut txs = Vec::new();
    for raw in vector["body"]["transactions"].as_array().expect("transactions") {
        txs.push(TransactionSigned::decode_2718_exact(&hex_bytes(raw)).map_err(|err| format!("tx decode: {err}"))?);
    }
    // N42Consensus's gates (consensus.rs): no 0x50 without altSigTx, no blob on a native chain.
    if txs.iter().any(|tx| tx.is_alt_sig() || alloy_eips::Typed2718::is_eip4844(tx)) {
        return Err("tx type gate (consensus.rs)".into());
    }
    let senders = txs
        .iter()
        .map(|tx| tx.try_recover().map_err(|err| format!("sender recovery: {err}")))
        .collect::<Result<Vec<_>, _>>()?;
    let sealed = SealedHeader::seal_slow(header.clone());
    consensus.validate_header(&sealed).map_err(|err| format!("validate_header: {err}"))?;
    // The parent, by its fixed hash, with this node's execution of it.
    let parent = &vector["parent"];
    let parent_hash: B256 = parent["hash"].as_str().expect("hash").parse().expect("hash");
    let executed = &parent["executed"];
    crate::executed_fields::remember(
        parent_hash,
        crate::executed_fields::ExecutedFields {
            state_root: executed["stateRoot"].as_str().expect("s").parse().expect("s"),
            receipts_root: executed["receiptsRoot"].as_str().expect("r").parse().expect("r"),
            logs_bloom: executed["logsBloom"].as_str().expect("b").parse().expect("b"),
            gas_used: executed["gasUsed"].as_u64().expect("g"),
            requests_hash: executed["requestsHash"].as_str().expect("q").parse().expect("q"),
        },
    );
    let parent_header = SealedHeader::new(
        n42_header::N42Header::from(alloy_consensus::Header {
            number: parent["number"].as_u64().expect("number"),
            timestamp: parent["timestamp"].as_u64().expect("timestamp"),
            gas_limit: parent["gasLimit"].as_u64().expect("gasLimit"),
            gas_used: parent["gasUsed"].as_u64().expect("gasUsed"),
            base_fee_per_gas: Some(parent["baseFeePerGas"].as_u64().expect("baseFee")),
            ..Default::default()
        }),
        parent_hash,
    );
    match consensus.validate_header_against_parent(&sealed, &parent_header) {
        Ok(()) => {}
        // The committee link depends on the parent's real evidence, which the
        // vectors give as a value: compared here against the vector's.
        Err(err) if err.to_string().contains("committee") || err.to_string().contains("beacon") => {
            let link: B256 = parent["committeeLink"].as_str().expect("link").parse().expect("link");
            if header.parent_beacon_block_root != Some(link) {
                return Err(format!("committee_evidence: {err}"));
            }
        }
        Err(err) => return Err(format!("validate_header_against_parent: {err}")),
    }
    let body = n42_tx_types::BlockBody {
        transactions: txs,
        ommers: Vec::new(),
        withdrawals: Some(
            n42_h2_consensus::rewards_to_withdrawals(&rewards_of(vector)).map_err(|err| format!("rewards: {err}"))?.into(),
        ),
    };
    let block = reth_primitives_traits::SealedBlock::from_sealed_parts(sealed, body);
    consensus.validate_block_pre_execution(&block).map_err(|err| format!("validate_block_pre_execution: {err}"))?;
    let block = RecoveredBlock::new_sealed(block, senders);
    let config = N42EvmConfig::new(Arc::clone(spec));
    let output = config.executor(parent_state(spec, vector)).execute(&block).map_err(|err| format!("execution: {err}"))?;
    consensus
        .validate_block_post_execution(&block, &output.result, None, None)
        .map_err(|err| format!("validate_block_post_execution: {err}"))?;
    Ok(())
}

#[test]
fn rs_import_verdict_on_every_p1_includability_vector() {
    let file: Value = serde_json::from_str(VECTORS).expect("the vector file");
    let spec = chain(&file);
    assert_eq!(spec.chain().id(), file["chain"]["chainId"].as_u64().expect("chain id"));
    // The vectors carry a zero seal and a coinbase off the schedule (the
    // draft's "Seal and coinbase": not exercised); every other rule stands.
    let consensus = HotStuffConsensus::new(Arc::clone(&spec)).expect("the committee pool").without_header_signatures();
    let mut lines = Vec::new();
    let mut accepted_refusals = Vec::new();
    let mut refused_accepts = Vec::new();
    for vector in file["vectors"].as_array().expect("vectors") {
        let vector = &expanded(vector, &file["keys"]);
        let name = vector["name"].as_str().expect("name");
        let vote_refuses = vector["expected"]["result"] == "refuse";
        let verdict = import_verdict(vector, &spec, &consensus);
        lines.push(format!(
            "{name}: vote {} | import {}",
            if vote_refuses { format!("refuse {}", vector["expected"]["check"]) } else { "accept".into() },
            verdict.as_ref().map_or_else(|err| format!("REFUSE {err}"), |()| "ACCEPT".into())
        ));
        match (vote_refuses, verdict.is_ok()) {
            (true, true) => accepted_refusals.push(name.to_owned()),
            (false, false) => refused_accepts.push(name.to_owned()),
            _ => {}
        }
    }
    println!("{}", lines.join("\n"));
    assert!(refused_accepts.is_empty(), "accept vectors rs's import refuses: {refused_accepts:?}");
    let mut listed: Vec<&str> = IMPORT_ACCEPTS.to_vec();
    listed.sort_unstable();
    accepted_refusals.sort();
    assert_eq!(accepted_refusals, listed, "refuse vectors rs's import accepts");
}
