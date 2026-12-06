// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of Profile 1's self-sponsored admission rule: the predicate, the
//! validator, a reth pool behind it (RPC, gossip and forward, reorg and
//! reload doors), the RPC error and the cross-client vectors.

use super::*;
use crate::N42PooledTransaction;
use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702};
use alloy_eips::{
    eip2718::{Decodable2718, Encodable2718},
    eip7702::{Authorization, SignedAuthorization},
};
use alloy_primitives::{Bytes, Signature, TxKind, B256, U256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use n42_tx_types::{p1_admission, N42PooledTxEnvelope, N42TxEnvelope};
use reth_primitives_traits::Recovered;
use reth_transaction_pool::{
    blobstore::InMemoryBlobStore, error::PoolErrorKind, validate::ValidTransaction, CoinbaseTipOrdering, Pool,
    PoolConfig, TransactionPool,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

/// The chain of the vectors: mx7702's (Profile 1, deferred execution).
pub(crate) const CHAIN: u64 = 4350;
const GWEI: u128 = 1_000_000_000;

pub(crate) fn key(n: u8) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::repeat_byte(n)).expect("key")
}

/// `authority`'s authorization to delegate to 0x55..55 on `chain_id`.
pub(crate) fn authorization(authority: &PrivateKeySigner, chain_id: u64, nonce: u64) -> SignedAuthorization {
    let auth = Authorization { chain_id: U256::from(chain_id), address: Address::repeat_byte(0x55), nonce };
    let signature = authority.sign_hash_sync(&auth.signature_hash()).expect("signs");
    auth.into_signed(signature)
}

/// A type-4 transaction from `from` at `nonce` carrying `authorizations`.
pub(crate) fn delegation(from: &PrivateKeySigner, nonce: u64, authorizations: Vec<SignedAuthorization>) -> N42TxEnvelope {
    let tx = TxEip7702 {
        chain_id: CHAIN,
        nonce,
        gas_limit: 100_000,
        max_fee_per_gas: 2 * GWEI,
        max_priority_fee_per_gas: GWEI,
        to: Address::repeat_byte(0x77),
        authorization_list: authorizations,
        ..Default::default()
    };
    let signature = from.sign_hash_sync(&tx.signature_hash()).expect("signs");
    N42TxEnvelope::Eth(alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).into())
}

fn transfer(from: &PrivateKeySigner, nonce: u64) -> N42TxEnvelope {
    let tx = TxEip1559 {
        chain_id: CHAIN,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: 2 * GWEI,
        max_priority_fee_per_gas: GWEI,
        to: TxKind::Call(Address::repeat_byte(0x77)),
        value: U256::from(1u64),
        ..Default::default()
    };
    let signature = from.sign_hash_sync(&tx.signature_hash()).expect("signs");
    N42TxEnvelope::Eth(alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).into())
}

fn pooled(tx: N42TxEnvelope, sender: Address) -> N42PooledTransaction {
    let len = tx.encode_2718_len();
    N42PooledTransaction::new(Recovered::new_unchecked(tx, sender), len)
}

/// An authorization whose signature cannot recover: r = 0.
fn unrecoverable(authority: &PrivateKeySigner) -> SignedAuthorization {
    let good = authorization(authority, CHAIN, 0);
    SignedAuthorization::new_unchecked(good.strip_signature(), 0, U256::ZERO, U256::from(1u64))
}

#[test]
fn a_self_sponsored_authorization_is_refused_and_a_sponsored_one_is_not() {
    let (a, b) = (key(0x71), key(0x72));
    let own = delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]);
    assert!(p1_admission::self_sponsored(&own, a.address()));
    assert!(admission_refusal(true, &own, a.address()).is_some());
    // The same authorization carried by another sender: sponsored.
    let sponsored = delegation(&b, 0, vec![authorization(&a, CHAIN, 1)]);
    assert!(!p1_admission::self_sponsored(&sponsored, b.address()));
    assert!(admission_refusal(true, &sponsored, b.address()).is_none());
    // Off Profile 1 nothing is refused.
    assert!(admission_refusal(false, &own, a.address()).is_none());
    // A transaction without an authorization list is never self-sponsored.
    assert!(!p1_admission::self_sponsored(&transfer(&a, 0), a.address()));
}

#[test]
fn an_authority_that_does_not_recover_is_not_the_sender() {
    let a = key(0x71);
    let bad = unrecoverable(&a);
    assert_eq!(p1_admission::recovers(&bad), None);
    assert!(!p1_admission::self_sponsored(&delegation(&a, 0, vec![bad]), a.address()));
    // High s (EIP-2): outside the bounds, so not recovered either, though
    // ecrecover alone would give an address.
    let good = authorization(&a, CHAIN, 0);
    let n = U256::from_be_bytes(alloy_primitives::hex!(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
    ));
    let high = SignedAuthorization::new_unchecked(good.clone().strip_signature(), good.y_parity() ^ 1, good.r(), n - good.s());
    assert_eq!(p1_admission::recovers(&high), None);
    assert!(!p1_admission::self_sponsored(&delegation(&a, 0, vec![high]), a.address()));
}

#[test]
fn one_of_several_authorizations_naming_the_sender_is_enough() {
    let (a, b, c) = (key(0x71), key(0x72), key(0x73));
    let list = vec![authorization(&b, CHAIN, 0), unrecoverable(&a), authorization(&c, CHAIN, 0), authorization(&a, CHAIN, 1)];
    assert!(p1_admission::self_sponsored(&delegation(&a, 0, list.clone()), a.address()));
    // The same list from b: b's own authorization is first.
    assert!(p1_admission::self_sponsored(&delegation(&b, 0, list.clone()), b.address()));
    // From a fourth key none of them names: sponsored.
    assert!(!p1_admission::self_sponsored(&delegation(&key(0x74), 0, list), key(0x74).address()));
}

#[test]
fn an_authorization_for_another_chain_still_counts() {
    // Stage 3 counts every tuple that recovers, whatever chain it names
    // (a tuple for another chain is skipped by execution, but its
    // authority is still "an authority" to the includability check), so
    // the pool refuses on the same terms.
    let a = key(0x71);
    let other_chain = delegation(&a, 0, vec![authorization(&a, CHAIN + 1, 1)]);
    assert!(p1_admission::self_sponsored(&other_chain, a.address()));
    let universal = delegation(&a, 0, vec![authorization(&a, 0, 1)]);
    assert!(p1_admission::self_sponsored(&universal, a.address()));
}

#[test]
fn the_builder_screen_and_the_pool_agree() {
    // The pool's predicate is the builder's stage-3 screen restricted to
    // the transaction's own sender.
    let (a, b) = (key(0x71), key(0x72));
    let cases = [
        (delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]), a.address()),
        (delegation(&b, 0, vec![authorization(&a, CHAIN, 1)]), b.address()),
        (delegation(&a, 0, vec![unrecoverable(&a)]), a.address()),
        (delegation(&a, 0, vec![authorization(&b, CHAIN, 0), authorization(&a, 7, 1)]), a.address()),
    ];
    for (tx, sender) in cases {
        let mut rules = crate::p1_includability::BuilderRules::default();
        let screened = rules.screen(&tx, sender, CHAIN, || Ok::<_, std::convert::Infallible>(false)).expect("infallible");
        assert_eq!(screened == Some("authority_is_sender"), p1_admission::self_sponsored(&tx, sender));
    }
}

/// An inner validator that admits everything and counts what it saw.
#[derive(Debug, Default, Clone)]
pub(crate) struct AdmitAll {
    pub(crate) seen: Arc<AtomicUsize>,
    /// The senders' on-chain nonces (0 when absent).
    pub(crate) nonces: Arc<std::sync::Mutex<std::collections::HashMap<Address, u64>>>,
}

impl TransactionValidator for AdmitAll {
    type Transaction = N42PooledTransaction;
    type Block = n42_tx_types::Block;

    async fn validate_transaction(
        &self,
        _origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> TransactionValidationOutcome<Self::Transaction> {
        self.seen.fetch_add(1, Ordering::Relaxed);
        let authorities = alloy_consensus::Transaction::authorization_list(&transaction)
            .map(|list| list.iter().filter_map(|auth| auth.recover_authority().ok()).collect());
        TransactionValidationOutcome::Valid {
            balance: U256::from(10u128.pow(24)),
            state_nonce: self.nonces.lock().expect("nonces").get(&transaction.sender()).copied().unwrap_or(0),
            bytecode_hash: None,
            transaction: ValidTransaction::Valid(transaction),
            propagate: true,
            authorities,
        }
    }
}

#[tokio::test]
async fn the_validator_refuses_before_the_inner_one_and_keeps_a_batch_in_order() {
    let (a, b, c) = (key(0x71), key(0x72), key(0x73));
    let inner = AdmitAll::default();
    let validator = P1AdmissionValidator::new(inner.clone(), true);
    let own = pooled(delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]), a.address());
    let outcome = validator.validate_transaction(TransactionOrigin::Local, own.clone()).await;
    let TransactionValidationOutcome::Invalid(_, err) = outcome else { panic!("refused") };
    assert_eq!(err.to_string(), p1_admission::SELF_SPONSORED_AUTHORIZATION);
    let InvalidPoolTransactionError::Other(other) = &err else { panic!("an `Other` refusal") };
    assert!(!other.is_bad_transaction(), "no peer penalty");
    assert_eq!(inner.seen.load(Ordering::Relaxed), 0, "no state read for a refused transaction");

    let batch = vec![
        pooled(transfer(&b, 0), b.address()),
        own.clone(),
        pooled(delegation(&c, 0, vec![authorization(&a, CHAIN, 1)]), c.address()),
        pooled(delegation(&b, 1, vec![authorization(&b, CHAIN, 2)]), b.address()),
    ];
    let hashes: Vec<B256> = batch.iter().map(|tx| *tx.hash()).collect();
    for outcomes in [
        validator.validate_transactions(batch.iter().cloned().map(|tx| (TransactionOrigin::External, tx))).await,
        validator.validate_transactions_with_origin(TransactionOrigin::External, batch.clone()).await,
    ] {
        assert_eq!(outcomes.iter().map(|o| o.tx_hash()).collect::<Vec<_>>(), hashes, "the batch's order");
        let refused: Vec<bool> = outcomes.iter().map(|o| o.as_invalid().is_some()).collect();
        assert_eq!(refused, [false, true, false, true]);
    }
    assert_eq!(inner.seen.load(Ordering::Relaxed), 4, "two per batch reached the inner validator");

    // Off Profile 1 everything goes through.
    let off = P1AdmissionValidator::new(AdmitAll::default(), false);
    assert!(off.validate_transaction(TransactionOrigin::Local, own).await.as_invalid().is_none());
}

pub(crate) type TestPool = Pool<P1AdmissionValidator<AdmitAll>, CoinbaseTipOrdering<N42PooledTransaction>, InMemoryBlobStore>;

pub(crate) fn test_pool(profile1: bool) -> TestPool {
    test_pool_over(AdmitAll::default(), profile1)
}

/// [`test_pool`] over `inner` (keep a clone to set the senders' nonces).
pub(crate) fn test_pool_over(inner: AdmitAll, profile1: bool) -> TestPool {
    Pool::new(
        P1AdmissionValidator::new(inner, profile1),
        CoinbaseTipOrdering::default(),
        InMemoryBlobStore::default(),
        PoolConfig::default(),
    )
}

/// The JSON-RPC error a pool refusal becomes, as reth's
/// `eth_sendRawTransaction` returns it (`EthApiError::from(PoolError)`,
/// then into a JSON-RPC error object).
fn rpc_error(err: reth_transaction_pool::error::PoolError) -> jsonrpsee::types::ErrorObject<'static> {
    reth_rpc_eth_types::EthApiError::from(err).into()
}

#[tokio::test]
async fn the_pool_refuses_on_every_door_with_the_agreed_error() {
    let (a, b) = (key(0x71), key(0x72));
    let own = pooled(delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]), a.address());
    let sponsored = pooled(delegation(&b, 0, vec![authorization(&a, CHAIN, 1)]), b.address());
    let pool = test_pool(true);

    // eth_sendRawTransaction (origin Local), and the validator's forward of
    // the fleet's gossip, which is the same RPC.
    let err = pool.add_transaction(TransactionOrigin::Local, own.clone()).await.expect_err("refused");
    assert!(!err.is_bad_transaction(), "a non-penalising refusal for devp2p gossip");
    assert!(matches!(&err.kind, PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Other(_))));
    let object = rpc_error(err);
    assert_eq!(object.code(), -32000);
    assert_eq!(object.message(), "self-sponsored authorization is not includable on Profile 1");

    // devp2p gossip and the binary ingest (origin External, a batch), and
    // the re-injection after a reorg (`add_external_transactions`).
    let results = pool.add_transactions(TransactionOrigin::External, vec![own.clone(), sponsored.clone()]).await;
    assert!(results[0].is_err() && results[1].is_ok());
    let results = pool.add_external_transactions(vec![own.clone()]).await;
    assert!(results[0].as_ref().is_err_and(|err| !err.is_bad_transaction()));
    assert_eq!(pool.len(), 1);
    assert!(pool.get(own.hash()).is_none());
    assert!(pool.get(sponsored.hash()).is_some());

    // Off Profile 1 the pool takes it.
    let off = test_pool(false);
    off.add_transaction(TransactionOrigin::Local, own.clone()).await.expect("admitted off profile 1");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persisted_pool_reloads_without_a_self_sponsored_transaction() {
    // reth's backup task: at start-up it re-adds every backed-up
    // transaction through `add_transaction` (the validator), then removes
    // the file. A self-sponsored transaction saved by an older binary, or
    // before the rule applied, is refused there: that is the eviction.
    let (a, b) = (key(0x71), key(0x72));
    let own = delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]);
    let kept = transfer(&b, 0);
    let dir = std::env::temp_dir().join(format!("n42-p1-admission-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("txpool-transactions-backup.rlp");
    let mut rlp = Vec::new();
    alloy_rlp::encode_list::<_, N42TxEnvelope>(&[own.clone(), kept.clone()], &mut rlp);
    std::fs::write(&file, &rlp).expect("written");

    let pool = test_pool(true);
    let runtime = reth_tasks::Runtime::test();
    let config = reth_transaction_pool::maintain::LocalTransactionBackupConfig::with_local_txs_backup(file.clone());
    let task_pool = pool.clone();
    runtime.spawn_critical_with_graceful_shutdown_signal("backup", move |shutdown| {
        reth_transaction_pool::maintain::backup_local_transactions_task(shutdown, task_pool, config)
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while file.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!file.exists(), "the backup was read");
    assert!(pool.get(kept.hash()).is_some(), "the transfer is back");
    assert!(pool.get(own.hash()).is_none(), "the self-sponsored transaction is not");
    runtime.graceful_shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_pending_nonce_counts_own_transactions_not_authorizations() {
    // `eth_getTransactionCount(addr, "pending")` is the on-chain nonce, or
    // one past the sender's highest consecutive pool transaction
    // (`get_highest_consecutive_transaction_by_sender`); an authorization
    // naming `addr` in another sender's transaction is not counted.
    let (a, b) = (key(0x71), key(0x72));
    let pool = test_pool(true);
    pool.add_transaction(TransactionOrigin::Local, pooled(delegation(&b, 0, vec![authorization(&a, CHAIN, 0)]), b.address()))
        .await
        .expect("sponsored is admitted");
    assert!(pool.get_highest_consecutive_transaction_by_sender(a.address(), 0).is_none(), "a's count stays 0");
    let highest = pool.get_highest_consecutive_transaction_by_sender(b.address(), 0).expect("b's own");
    assert_eq!(highest.nonce(), 0, "b's count is 1");
}

/// The cross-client vectors (`testdata/p1_admission_vectors.json`).
mod vectors {
    use super::*;
    use sha2::Digest as _;

    pub(super) const SCHEMA: &str = "n42-p1-admission-vectors-1";
    const FILE: &str = "p1_admission_vectors.json";

    fn dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata")
    }

    fn hex(bytes: &[u8]) -> String {
        alloy_primitives::hex::encode_prefixed(bytes)
    }

    /// The file, from deterministic keys: authority key 0x71..71, other
    /// sender 0x72..72, chain 4350, an authorization to 0x55..55 at nonce 1.
    pub(super) fn generate() -> String {
        let (authority, other) = (key(0x71), key(0x72));
        let auth = authorization(&authority, CHAIN, 1);
        let own = delegation(&authority, 0, vec![auth.clone()]);
        let sponsored = delegation(&other, 0, vec![auth]);
        let case = |name: &str, tx: &N42TxEnvelope, sender: Address, expected: serde_json::Value| {
            serde_json::json!({
                "name": name,
                "raw": hex(&tx.encoded_2718()),
                "hash": tx.trie_hash().to_string(),
                "chain_id": CHAIN,
                "sender": sender.to_checksum(None),
                "authority": authority.address().to_checksum(None),
                "expected": expected,
            })
        };
        let doc = serde_json::json!({
            "schema": SCHEMA,
            "description": "Profile 1 admission: a type-4 transaction whose recovered authorization list contains its own sender is refused by every admission path with JSON-RPC error -32000 and the message below, byte-exact; the same authorization carried by another sender is admitted. Keys: authority 0x71 repeated, other sender 0x72 repeated (secp256k1 secret keys of 32 equal bytes).",
            "chain_id": CHAIN,
            "cases": [
                case("refuse_self_sponsored_authorization", &own, authority.address(),
                    serde_json::json!({"admitted": false, "code": -32000, "message": p1_admission::SELF_SPONSORED_AUTHORIZATION})),
                case("accept_sponsored_authorization", &sponsored, other.address(), serde_json::json!({"admitted": true})),
            ],
        });
        let mut text = serde_json::to_string_pretty(&doc).expect("serialises");
        text.push('\n');
        text
    }

    fn sums_line(text: &str) -> String {
        format!("{}  {FILE}\n", alloy_primitives::hex::encode(sha2::Sha256::digest(text.as_bytes())))
    }

    /// `N42_WRITE_P1_ADMISSION_VECTORS=1` writes the file and its sum.
    #[test]
    fn the_vectors_regenerate_byte_identically() {
        let text = generate();
        if std::env::var("N42_WRITE_P1_ADMISSION_VECTORS").as_deref() == Ok("1") {
            std::fs::write(dir().join(FILE), &text).expect("written");
            std::fs::write(dir().join("SHA256SUMS"), sums_line(&text)).expect("written");
        }
        let on_disk = std::fs::read(dir().join(FILE)).expect("the vector file");
        assert!(on_disk == text.as_bytes(), "the generator and the file differ");
    }

    #[tokio::test]
    async fn the_vectors_read_back_through_the_predicate_the_pool_and_the_rpc_error() {
        let bytes = std::fs::read(dir().join(FILE)).expect("the vector file");
        let sums = std::fs::read_to_string(dir().join("SHA256SUMS")).expect("SHA256SUMS");
        let line = sums.lines().find(|l| l.ends_with(FILE)).expect("listed");
        let (want, _) = line.split_once("  ").expect("a sha256sum line");
        assert_eq!(alloy_primitives::hex::encode(sha2::Sha256::digest(&bytes)), want);

        let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(doc["schema"], SCHEMA);
        let cases = doc["cases"].as_array().expect("cases");
        assert_eq!(cases.len(), 2);
        for case in cases {
            let raw: Bytes = case["raw"].as_str().expect("raw").parse().expect("hex");
            let pooled_tx = N42PooledTxEnvelope::decode_2718_exact(&raw).expect("decodes");
            let recovered = reth_primitives_traits::SignedTransaction::try_into_recovered(pooled_tx).expect("recovers");
            let sender: Address = case["sender"].as_str().expect("sender").parse().expect("address");
            assert_eq!(recovered.signer(), sender);
            assert_eq!(alloy_consensus::Transaction::chain_id(&*recovered), case["chain_id"].as_u64());
            let authority: Address = case["authority"].as_str().expect("authority").parse().expect("address");
            let listed = alloy_consensus::Transaction::authorization_list(&*recovered).expect("type 4");
            assert_eq!(listed.iter().filter_map(p1_admission::recovers).collect::<Vec<_>>(), vec![authority]);

            let tx = <N42PooledTransaction as PoolTransaction>::from_pooled(recovered);
            let expected = &case["expected"];
            let admitted = expected["admitted"].as_bool().expect("admitted");
            assert_eq!(admission_refusal(true, &tx, sender).is_none(), admitted, "{}", case["name"]);
            let pool = test_pool(true);
            match pool.add_transaction(TransactionOrigin::Local, tx).await {
                Ok(_) => assert!(admitted, "{}", case["name"]),
                Err(err) => {
                    assert!(!admitted, "{}", case["name"]);
                    let object = rpc_error(err);
                    assert_eq!(i64::from(object.code()), expected["code"].as_i64().expect("code"));
                    assert_eq!(object.message(), expected["message"].as_str().expect("message"));
                }
            }
        }
    }
}

#[test]
fn the_signature_placeholder_is_not_a_sender() {
    // A transaction with a placeholder signature (the shape the builder's
    // tests use) is judged by the sender it is recovered under, not by the
    // signature: the rule reads only the authorizations.
    let a = key(0x71);
    let tx = TxEip7702 {
        chain_id: CHAIN,
        authorization_list: vec![authorization(&a, CHAIN, 0)],
        ..Default::default()
    };
    let envelope = N42TxEnvelope::Eth(
        alloy_consensus::TxEnvelope::from(alloy_consensus::Signed::new_unchecked(tx, Signature::test_signature(), B256::ZERO)).into(),
    );
    assert!(p1_admission::self_sponsored(&envelope, a.address()));
    assert!(!p1_admission::self_sponsored(&envelope, key(0x72).address()));
}
