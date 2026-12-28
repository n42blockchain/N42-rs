// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public vectors produced independently by the wallet (`PQClean`) and Go client.
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Address, B256, Bytes, U256};
use n42_tx_types::{FalconTx, N42PooledTxEnvelope, N42TxEnvelope, N42TxType};
use reth_codecs::Compact;
use reth_primitives_traits::SignerRecoverable;

fn vector(json: &str) -> (FalconTx, Vec<u8>) {
    let v: serde_json::Value = serde_json::from_str(json).unwrap();
    let raw = hex::decode(v["rawTransaction"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    let tx = FalconTx::decode_2718_exact(&raw).unwrap();
    let sender: Address = v["sender"].as_str().unwrap().parse().unwrap();
    let digest: B256 = v["signingHash"].as_str().unwrap().parse().unwrap();
    assert_eq!(tx.tx().signing_hash(), digest);
    assert_eq!(tx.verify().unwrap(), sender);
    assert_eq!(tx.encoded_2718(), raw);
    (tx, raw)
}

#[test]
fn wallet_and_go_signatures_roundtrip_storage_pool_and_json() {
    for json in [
        include_str!("testdata/falcon512_wallet_v1.json"),
        include_str!("testdata/falcon512_go_v1.json"),
    ] {
        let (tx, raw) = vector(json);
        let env = N42TxEnvelope::decode_2718_exact(&raw).unwrap();
        assert!(matches!(env, N42TxEnvelope::Falcon(_)));
        assert_eq!(env.recover_signer().unwrap(), tx.sender());
        let mut compact = Vec::new();
        let len = env.to_compact(&mut compact);
        let (stored, rest) = N42TxEnvelope::from_compact(&compact, len);
        assert!(rest.is_empty());
        assert_eq!(stored, env);
        assert_eq!(stored.recover_signer().unwrap(), tx.sender());
        let pooled = N42PooledTxEnvelope::decode_2718_exact(&raw).unwrap();
        assert_eq!(pooled.encoded_2718(), raw);
        assert_eq!(pooled.recover_signer().unwrap(), tx.sender());
        let encoded = serde_json::to_string(&env).unwrap();
        let decoded: N42TxEnvelope = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, env);
        let mut kind = Vec::new();
        let id = N42TxType::Falcon.to_compact(&mut kind);
        assert_eq!(N42TxType::from_compact(&kind, id).0, N42TxType::Falcon);
    }
}

#[test]
fn signature_binds_payment_and_rejects_other_modes() {
    let (valid, raw) = vector(include_str!("testdata/falcon512_wallet_v1.json"));
    for case in 0..8 {
        let mut tx = valid.tx().clone();
        match case {
            0 => tx.chain_id += 1,
            1 => tx.nonce += 1,
            2 => tx.value += U256::from(1),
            3 => tx.to = Address::with_last_byte(1),
            4 => tx.pubkey_mode = 1,
            5 => tx.alg_type = 1,
            6 => tx.pubkey = Bytes::from(vec![0; 897]),
            _ => tx.max_fee_per_gas += 1,
        }
        assert!(FalconTx::new(tx, valid.signature().clone()).verify().is_err());
    }
    let mut trailing = raw.clone();
    trailing.push(0);
    assert!(FalconTx::decode_2718_exact(&trailing).is_err());
    for len in [0, 32, 665, 667, 690] {
        assert!(
            FalconTx::new(valid.tx().clone(), Bytes::from(vec![0; len]))
                .verify()
                .is_err()
        );
    }
    let mut bad = raw;
    *bad.last_mut().unwrap() ^= 1;
    assert!(FalconTx::decode_2718_exact(&bad).unwrap().verify().is_err());
}

/// The shared vector of good and malformed signatures and keys, a signature
/// of another length and a coefficient above 2,047 among them, against the
/// check this node makes: the shape first, then the library.
#[test]
fn malformed_signatures_and_keys_get_the_shared_verdict() {
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!("testdata/falcon512_verify.json")).unwrap();
    assert_eq!(cases.len(), 43);
    for case in cases {
        let field = |name: &str| hex::decode(case[name].as_str().unwrap()).unwrap();
        let verdict = n42_tx_types::falcon::verify_signature(&field("publicKey"), &field("message"), &field("signature"));
        assert_eq!(verdict.is_ok(), case["valid"].as_bool().unwrap(), "{}", case["name"]);
    }
}

#[test]
fn the_rpc_json_has_the_names_of_type_2_and_the_key() {
    let (tx, _) = vector(include_str!("testdata/falcon512_wallet_v1.json"));
    let json = serde_json::to_value(N42TxEnvelope::from(tx)).unwrap();
    let mut keys: Vec<_> = json.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "accessList", "algType", "chainId", "gas", "hash", "input", "maxFeePerGas", "maxPriorityFeePerGas", "nonce",
            "pubkey", "pubkeyMode", "signature", "to", "type", "value"
        ]
    );
    assert_eq!(json["type"], "0x5");
    assert_eq!(json["algType"], "0x0");
}

#[test]
fn evm_mapping_and_rpc_receipt_preserve_the_extended_type() {
    use alloy_consensus::Typed2718;
    let (tx, _) = vector(include_str!("testdata/falcon512_wallet_v1.json"));
    let env = N42TxEnvelope::from(tx.clone());
    let evm2::ethereum::TxEnvelope::Eip1559(evm) = n42_tx_types::evm::evm_tx_of(&env) else { panic!("executes as type 2") };
    assert_eq!(evm2::ethereum::TxEnvelope::from(env), evm2::ethereum::TxEnvelope::Eip1559(evm.clone()));
    let inner = tx.tx();
    assert_eq!(
        evm,
        alloy_consensus::TxEip1559 {
            chain_id: inner.chain_id,
            nonce: inner.nonce,
            gas_limit: inner.gas_limit,
            max_fee_per_gas: inner.max_fee_per_gas,
            max_priority_fee_per_gas: inner.max_priority_fee_per_gas,
            to: inner.to.into(),
            value: inner.value,
            access_list: inner.access_list.clone(),
            input: inner.input.clone(),
        }
    );
    let receipt = n42_tx_types::N42RpcReceipt::from_receipt(
        N42TxType::Falcon,
        alloy_consensus::Receipt {
            status: true.into(),
            cumulative_gas_used: 21000,
            logs: Vec::new(),
        },
    );
    assert_eq!(receipt.ty(), 5);
    let json = serde_json::to_value(&receipt).unwrap();
    assert_eq!(json["type"], "0x5");
    let restored: n42_tx_types::N42RpcReceipt = serde_json::from_value(json).unwrap();
    assert_eq!(restored.ty(), 5);
}
