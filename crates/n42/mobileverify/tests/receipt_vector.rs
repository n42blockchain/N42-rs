// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The cross-client receipt vector in the light client phone vectors
//! (`n42-h2-consensus/testdata/light_client_phone_v1.json`,
//! `receipt_vectors`) is reproduced byte for byte by this crate's own signer.

use alloy_primitives::B256;
use n42_mobileverify::keys::DeviceKey;
use n42_mobileverify::receipt::{signing_message, Receipt};

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("string").trim_start_matches("0x")).expect("hex")
}

#[test]
fn production_signer_reproduces_the_phone_file_receipt_vector() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../h2-consensus/testdata/light_client_phone_v1.json");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(path).expect("phone file")).expect("json");
    let vectors = file["receipt_vectors"].as_array().expect("receipt_vectors");
    assert!(!vectors.is_empty());
    for v in vectors {
        let hash = B256::from_slice(&unhex(&v["block_hash"]));
        let root = B256::from_slice(&unhex(&v["receipts_root"]));
        let number = v["block_number"].as_u64().expect("number");
        let message = signing_message(hash, number, root);
        assert_eq!(message.to_vec(), unhex(&v["message_hex"]), "message layout");
        assert_eq!(&message[32..40], &number.to_le_bytes());

        // The key is KeyGen(sha256(seed label)); recompute it from the scalar's public key.
        let pubkey = unhex(&v["public_key_hex"]);
        let ikm: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(b"n42-light-client-proof-v1/receipt-v1/key").into()
        };
        let key = DeviceKey::from_ikm(&ikm).expect("key");
        assert_eq!(key.secret_scalar().to_vec(), unhex(&v["secret_key_hex"]));
        assert_eq!(key.pubkey().to_vec(), pubkey);

        let sig = key.sign_receipt(hash, number, root);
        assert_eq!(sig.to_vec(), unhex(&v["signature_hex"]), "signature bytes");

        let receipt = Receipt {
            block_hash: hash,
            block_number: number,
            computed_receipts_root: root,
            verifier_pubkey: key.pubkey(),
            signature: sig,
            timestamp_ms: 0,
        };
        receipt.verify_signature().expect("verifies");
        let mut other = receipt.clone();
        other.timestamp_ms = 12345;
        other.verify_signature().expect("timestamp is not signed");
    }
}
