// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! rs's CURRENT includability check against the Profile-1 includability
//! vectors (`crates/n42/engine-types/testdata/p1_includability_vectors.json`,
//! `docs/P1_INCLUDABILITY_DRAFT.md`).
//!
//! What runs: [`check_includable`], the direct-import path's pre-vote check
//! (`import_foreign_block`, `N42_FOLLOWER_DIRECT_IMPORT`). **A Profile-1
//! validator does not call it today**: its JSON Engine API path drops the
//! early `checked` answer (`n42-h2-execution` `el.rs` `new_payload_checked`,
//! `n42-h2-el-rpc` `engine.rs`), so its Round-1 vote waits for the import and
//! execution decides. Around the check the test stands in for what the direct
//! path does before it: the payload's decoding (`tx_decode`), the consensus
//! gates for type 3 and 0x50 (`N42Consensus::validate_block_pre_execution`,
//! `tx_type`) and sender recovery (`signature`).
//!
//! Before the check the test runs what rs's import checks of a block's
//! header and its binding to the body ([`rs_import_binding`], stage H of the
//! draft): the size and header-form rules of the validator's body intake
//! (`n42-h2-node` `service.rs` `accept_body_once` ->
//! `profile1_import_refusal`), the rewards and transactions roots of the
//! execution layer's body conversion (`engine_validator.rs`
//! `convert_body_to_block`, `block_body.rs` `decode_raw_block_body_ref`,
//! `hotstuff_consensus.rs` `validate_body_against_header`) and the parent
//! rules (`hotstuff_consensus.rs` `validate_header_against_parent`). On
//! Profile 1 all of them run before rs's Round-1 vote, because that vote waits
//! for the import.
//!
//! The test compares, per vector, the outcome and the check id (rs's message
//! mapped to an id by [`id_of`]); a refusal agrees when its id is among the
//! vector's acceptable ids (`check`, an id or an array: the outcome binds). The vectors encode the drafted rule, which
//! rs's check does not implement in full yet; the vectors rs disagrees with
//! today are listed in [`RS_DISAGREES_TODAY`], and the test asserts that the
//! list is exact, so it passes now and fails as soon as rs's behaviour on a
//! vector changes (in either direction) without the list being updated.

use super::*;
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Bytes, U256};
use reth_primitives_traits::Account;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../crates/n42/engine-types/testdata/p1_includability_vectors.json");

/// Vectors on which rs's current check gives another outcome or another
/// check id than the drafted rule, with what rs says instead.
const RS_DISAGREES_TODAY: &[(&str, &str)] = &[
    ("refuse_legacy_without_chain_id", "accept"),
    ("refuse_initcode_over_cap", "accept"),
    ("refuse_nonce_max", "accept"),
    ("refuse_floor_gas_short", "intrinsic_gas"),
    ("refuse_execution_gas_over_cap", "accept"),
    ("refuse_authority_then_sender", "accept"),
    ("refuse_sender_then_authority", "accept"),
    ("refuse_sender_then_authority_next_nonce", "accept"),
    ("refuse_self_sponsored_authorization", "accept"),
    ("refuse_self_sponsored_authorization_alone", "accept"),
    ("refuse_sender_with_code", "accept"),
    ("refuse_delegated_sender", "accept"),
    ("refuse_delegated_sender_second", "accept"),
    // rs checks the body's rewards against the header's root before it
    // derives the rewards the block pays (block_body.rs:322-327): a body that
    // disagrees with its root is refused as rewards_root, not rewards_body.
    ("refuse_rewards_body_amount", "rewards_root"),
    ("refuse_rewards_body_dropped", "rewards_root"),
    ("refuse_rewards_body_added", "rewards_root"),
    // block_body.rs:290-302 caps the count at gasLimit / 21,000.
    ("accept_more_transactions_than_gas_limit_over_21000", "rs_tx_count_cap"),
    // block_body.rs skips the verifiers list and reads a fifth element as the
    // access list: neither is refused today.
    ("refuse_body_verifiers", "accept"),
    ("refuse_body_verifiers_well_formed", "accept"),
    ("refuse_body_zkproof", "accept"),
    ("refuse_body_zkproof_explicit_empty", "accept"),
    // frame_scan::tx_cost and the run totals saturate (frame_scan.rs:132,
    // follower_import.rs:1127/1170): a balance of 2^256 - 1 covers a wrapped sum.
    ("refuse_balance_value_overflow", "accept"),
    ("refuse_balance_sum_overflow", "accept"),
    ("gov5_shape4_authority_then_sender", "accept"),
    ("gov5_shape4_self_sponsored", "accept"),
    ("gov5_shape5_gas_between_intrinsic_and_floor", "intrinsic_gas"),
    ("gov5_shape5_floor_over_cap", "accept"),
];

/// A list of RLP items, each already encoded.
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

/// The vector's block on the wire: `[header, txs, verifiers, rewards]`, and
/// a fifth element when `body.zkproof` is not null, even an empty one (the
/// draft's stage H, `body_zkproof`).
fn wire_block(vector: &Value) -> Vec<u8> {
    use alloy_rlp::Encodable as _;
    let body = &vector["body"];
    let header = hex_bytes(&vector["header"]["rlp"]).to_vec();
    let txs: Vec<Vec<u8>> =
        body["transactions"].as_array().expect("transactions").iter().map(|raw| rlp_bytes(&hex_bytes(raw))).collect();
    let verifiers: Vec<Vec<u8>> =
        body["verifiers"].as_array().expect("verifiers").iter().map(|item| hex_bytes(item).to_vec()).collect();
    let rewards: Vec<Vec<u8>> = body["rewards"]
        .as_array()
        .expect("rewards")
        .iter()
        .map(|reward| {
            let address: Address = reward["address"].as_str().expect("address").parse().expect("address");
            let mut address_rlp = Vec::new();
            address.encode(&mut address_rlp);
            let mut amount_rlp = Vec::new();
            quantity_u256(&reward["amount"]).encode(&mut amount_rlp);
            rlp_list(&[address_rlp, amount_rlp])
        })
        .collect();
    let mut items = vec![header, rlp_list(&txs), rlp_list(&verifiers), rlp_list(&rewards)];
    if !body["zkproof"].is_null() {
        items.push(rlp_bytes(&hex_bytes(&body["zkproof"])));
    }
    rlp_list(&items)
}

/// A profile-1 header refusal as a check id of the draft.
fn profile1_id(error: &n42_h2_consensus::Profile1Error) -> &'static str {
    let variant = format!("{error:?}");
    let name = variant.split(['(', ' ', '{']).next().unwrap_or_default();
    match name {
        "BlockTooLarge" => "block_size",
        "Extra" | "LegacyExtra" | "Qc" | "Difficulty" | "Nonce" | "MixHash" | "OmmersHash" | "Missing" | "GasLimit"
        | "RequestsHash" | "BlobGas" | "SlotNumber" | "AccessListHash" => "header_form",
        "ParentLink" | "TimestampBeforeParent" | "TimestampOffGrid" | "TimestampSameSlot" | "BaseFee" => "header_link",
        "GasUsed" | "CarriedRequestsHash" => "deferred_fields",
        _ => "unmapped",
    }
}

/// What rs's import checks of the header and its binding to the body say
/// about one vector, in rs's order: `None` when they pass.
fn rs_import_binding(vector: &Value, chain: &Value) -> Option<&'static str> {
    use n42_h2_consensus::{BlockBodyError, HeaderRules, N42HeaderProfile, SlotGrid};
    let wire = wire_block(vector);
    let max_block_bytes = vector["maxBlockBytes"].as_u64().expect("maxBlockBytes");
    let rules = HeaderRules::profile1(chain["gasLimit"].as_u64().expect("gasLimit"), max_block_bytes, None).with_slot_grid(
        SlotGrid::from_interval_ms(
            chain["genesisTimestamp"].as_u64().expect("genesisTimestamp"),
            chain["blockIntervalMs"].as_u64().expect("blockIntervalMs"),
        ),
    );
    // The validator's intake (`accept_body_once` -> `profile1_header_refusal`):
    // the header decodes, B15 on the bytes received, then the header alone.
    let Ok((_, header)) = n42_h2_consensus::decode_block_body_header(&wire, N42HeaderProfile::Gov5H2) else {
        return Some("unmapped");
    };
    if let Err(error) = rules.check_block_bytes(wire.len()) {
        return Some(profile1_id(&error));
    }
    if let Err(error) = rules.check_header(&header) {
        return Some(profile1_id(&error));
    }
    // The execution layer's body conversion: the rewards against the root
    // (and as withdrawals), then the transactions root.
    let body = match n42_h2_consensus::decode_raw_block_body_ref(&wire, N42HeaderProfile::Gov5H2) {
        Ok(body) => body,
        Err(BlockBodyError::RewardsRootMismatch | BlockBodyError::InvalidRewards(_)) => return Some("rewards_root"),
        // `block_body.rs`: at most gasLimit / 21,000 transactions, a bound the
        // rule does not have (B16; EIP-2780 transactions cost from 12,000).
        Err(BlockBodyError::TooManyTransactions { .. }) => return Some("rs_tx_count_cap"),
        Err(_) => return Some("unmapped"),
    };
    // `validate_body_against_header` on profile 1 (B6): the rewards
    // commitment is the only spelling.
    if header.withdrawals_root != Some(n42_h2_consensus::gov5_rewards_root(body.rewards.iter().copied())) {
        return Some("rewards_root");
    }
    // `HotStuffConsensus::check_profile1_rewards`: the body pays exactly the
    // rewards the header implies (`block_rewards` of the coinbase).
    if body.rewards != p1_vector_rewards_config(chain).block_rewards(header.beneficiary) {
        return Some("rewards_body");
    }
    let root = alloy_consensus::proofs::ordered_trie_root_with_encoder(&body.transactions, |tx, out| out.extend_from_slice(tx));
    if root != header.transactions_root {
        return Some("tx_root");
    }
    // `convert_body_to_block` (`engine_validator.rs:226-228`): the block
    // sealed from the payload must hash to the hash the proposal named.
    let voted: B256 = vector["votedBlockHash"].as_str().expect("votedBlockHash").parse().expect("votedBlockHash");
    if alloy_primitives::keccak256(hex_bytes(&vector["header"]["rlp"])) != voted {
        return Some("payload_header");
    }
    // `validate_header_against_parent`: B4, B13, B14 and the link; the
    // deferred fields against the parent's execution; the committee link.
    let parent = &vector["parent"];
    let parent_header = n42_header::N42Header::from(alloy_consensus::Header {
        number: parent["number"].as_u64().expect("number"),
        timestamp: parent["timestamp"].as_u64().expect("timestamp"),
        gas_limit: parent["gasLimit"].as_u64().expect("gasLimit"),
        gas_used: parent["gasUsed"].as_u64().expect("gasUsed"),
        base_fee_per_gas: Some(parent["baseFeePerGas"].as_u64().expect("baseFeePerGas")),
        ..Default::default()
    });
    let parent_hash: B256 = parent["hash"].as_str().expect("hash").parse().expect("hash");
    if let Err(error) = rules.check_against_parent(&header, &parent_header, parent_hash) {
        return Some(profile1_id(&error));
    }
    let executed = &parent["executed"];
    let expected = n42_qmdb_reth::executed_fields::ExecutedFields {
        state_root: executed["stateRoot"].as_str().expect("stateRoot").parse().expect("stateRoot"),
        receipts_root: executed["receiptsRoot"].as_str().expect("receiptsRoot").parse().expect("receiptsRoot"),
        logs_bloom: executed["logsBloom"].as_str().expect("logsBloom").parse().expect("logsBloom"),
        gas_used: executed["gasUsed"].as_u64().expect("gasUsed"),
        requests_hash: executed["requestsHash"].as_str().expect("requestsHash").parse().expect("requestsHash"),
    };
    if n42_qmdb_reth::executed_fields::fields_from_child_header_deferring_requests(&header.inner, true) != expected {
        return Some("deferred_fields");
    }
    let link: B256 = parent["committeeLink"].as_str().expect("committeeLink").parse().expect("committeeLink");
    if header.parent_beacon_block_root != Some(link) {
        return Some("committee_evidence");
    }
    None
}

/// The chain's `hotstuff` block as rs reads it: the vectors' generator ran on
/// gov5's profile-1 test genesis (`genesis_8s.json`, whose faucet every
/// vector pays), with the vector file's `devBlockReward`.
fn p1_vector_rewards_config(chain: &Value) -> n42_qmdb_reth::HotStuffGenesisConfig {
    let genesis: alloy_genesis::Genesis =
        serde_json::from_str(include_str!("../../../crates/n42/h2-consensus/testdata/profile1/genesis_8s.json"))
            .expect("the profile-1 test genesis");
    let config = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(&genesis).expect("a hotstuff genesis");
    let reward: U256 = chain["devBlockReward"].as_str().expect("devBlockReward").parse().expect("wei");
    assert_eq!(config.dev_block_reward, reward, "the vectors' reward is the test genesis's");
    config
}

fn hex_bytes(value: &Value) -> Bytes {
    alloy_primitives::hex::decode(value.as_str().expect("a hex string")).expect("hex").into()
}

fn quantity_u64(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u64")
}

fn quantity_u256(value: &Value) -> U256 {
    U256::from_str_radix(value.as_str().expect("a quantity").trim_start_matches("0x"), 16).expect("u256")
}

/// rs's refusal message, as a check id of the draft.
fn id_of(message: &str) -> &'static str {
    if message.contains("chain id") {
        "chain_id"
    } else if message.contains("blob transactions are not includable") {
        "tx_type"
    } else if message.contains("under the base fee") {
        "fee_cap_below_base_fee"
    } else if message.contains("priority fee over the fee cap") {
        "priority_fee_above_fee_cap"
    } else if message.contains("empty authorization list") {
        "empty_authorization_list"
    } else if message.contains("gas limits sum to") {
        "block_gas"
    } else if message.contains("under the intrinsic") {
        // rs checks max(intrinsic, floor) as one condition.
        "intrinsic_gas"
    } else if message.contains(": nonce ") {
        "nonce"
    } else if message.contains("of a balance of") {
        "balance"
    } else {
        "unmapped"
    }
}

/// What rs's direct path says about one vector: `None` accept, else the id.
fn rs_verdict(vector: &Value, chain: &Value) -> Option<&'static str> {
    if let Some(id) = rs_import_binding(vector, chain) {
        return Some(id);
    }
    let chain_id = chain["chainId"].as_u64().expect("chainId");
    let header = &vector["header"];
    let mut txs = Vec::new();
    for raw in vector["body"]["transactions"].as_array().expect("transactions") {
        match TransactionSigned::decode_2718_exact(&hex_bytes(raw)) {
            Ok(tx) => txs.push(tx),
            Err(_) => return Some("tx_decode"),
        }
    }
    // `N42Consensus::validate_block_pre_execution`: type 3 on a native chain
    // and 0x50 without `altSigTx` (Profile 1 has neither).
    if txs.iter().any(|tx| alloy_eips::Typed2718::is_eip4844(tx) || tx.is_alt_sig()) {
        return Some("tx_type");
    }
    let mut senders = Vec::with_capacity(txs.len());
    for tx in &txs {
        match tx.recover_signer() {
            Ok(sender) => senders.push(sender),
            Err(_) => return Some("signature"),
        }
    }
    let block_header: n42_header::N42Header =
        alloy_rlp::Decodable::decode(&mut hex_bytes(&header["rlp"]).as_ref()).expect("the header's RLP");
    let body = n42_tx_types::BlockBody { transactions: txs, ommers: Vec::new(), withdrawals: Some(Vec::new().into()) };
    let block = RecoveredBlock::new_sealed(SealedBlock::new_unhashed(Block { header: block_header, body }), senders);
    let provider = MockEthProvider::<n42_tx_types::N42Primitives>::new();
    provider.extend_accounts(vector["parentState"].as_object().expect("parentState").iter().map(|(address, account)| {
        let account = Account {
            nonce: quantity_u64(&account["nonce"]),
            balance: quantity_u256(&account["balance"]),
            bytecode_hash: None,
        };
        let code = hex_bytes(&vector["parentState"][address.as_str()]["code"]);
        let extended = ExtendedAccount::new(account.nonce, account.balance);
        let extended = if code.is_empty() { extended } else { extended.with_bytecode(code) };
        (address.parse::<Address>().expect("an address"), extended)
    }));
    // Profile 1 is checked under evm2's Amsterdam (`spec_for_intrinsic_gas`).
    match check_includable(&provider, B256::ZERO, None, &block, chain_id, evm2::SpecId::AMSTERDAM) {
        Ok(()) => None,
        Err(message) => Some(id_of(&message)),
    }
}

/// The vector with `body.transactionTemplate` expanded into
/// `body.transactions` (the file's rule: transaction i is the template with
/// nonce = nonceStart + i, signed by keys[from] with RFC 6979 ECDSA).
fn expanded(vector: &Value, keys: &Value) -> Value {
    use alloy_consensus::SignableTransaction as _;
    use alloy_eips::eip2718::Encodable2718 as _;
    let template = &vector["body"]["transactionTemplate"];
    if template.is_null() {
        return vector.clone();
    }
    assert_eq!(template["type"], "0x2", "only EIP-1559 templates");
    assert!(template["accessList"].as_array().expect("accessList").is_empty(), "no access lists");
    let secret: B256 = keys[template["from"].as_str().expect("from")]["secret"].as_str().expect("secret").parse().expect("secret");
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
    assert_eq!(transactions.first(), Some(&template["first"]), "the template's first transaction");
    assert_eq!(transactions.last(), Some(&template["last"]), "the template's last transaction");
    let mut out = vector.clone();
    out["body"]["transactions"] = Value::Array(transactions);
    out
}

#[test]
fn p1_includability_vectors_against_the_direct_path_check() {
    let file: Value = serde_json::from_str(VECTORS).expect("the vector file");
    assert_eq!(file["schema"], "n42-p1-includability-vectors-3");
    let chain = &file["chain"];
    let mut disagreements = Vec::new();
    let mut lines = Vec::new();
    for vector in file["vectors"].as_array().expect("vectors") {
        let vector = &expanded(vector, &file["keys"]);
        let name = vector["name"].as_str().expect("name");
        let expected = &vector["expected"];
        let acceptable: Option<Vec<&str>> = (expected["result"] == "refuse").then(|| match &expected["check"] {
            Value::Array(ids) => ids.iter().map(|id| id.as_str().expect("an id")).collect(),
            id => vec![id.as_str().expect("check")],
        });
        let got = rs_verdict(vector, chain);
        let agree = match (&acceptable, got) {
            (None, None) => true,
            (Some(ids), Some(id)) => ids.contains(&id),
            _ => false,
        };
        lines.push(format!(
            "{:<5} {name}: expected {}, rs {}",
            if agree { "ok" } else { "DIFF" },
            acceptable.map_or_else(|| "accept".to_owned(), |ids| ids.join("|")),
            got.unwrap_or("accept")
        ));
        if !agree {
            disagreements.push((name.to_owned(), got.unwrap_or("accept").to_owned()));
        }
    }
    println!("{}", lines.join("\n"));
    let listed: Vec<(String, String)> =
        RS_DISAGREES_TODAY.iter().map(|(name, got)| ((*name).to_owned(), (*got).to_owned())).collect();
    assert_eq!(
        disagreements, listed,
        "rs's agreement with the P1 includability vectors changed; update RS_DISAGREES_TODAY (and the draft's table)"
    );
}
