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

pub(crate) fn transfer(from: &PrivateKeySigner, nonce: u64) -> N42TxEnvelope {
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

/// A legacy transfer from `from` at `nonce`, EIP-155 on `chain_id` or,
/// with `None`, pre-EIP-155.
pub(crate) fn legacy(from: &PrivateKeySigner, nonce: u64, chain_id: Option<u64>) -> N42TxEnvelope {
    let tx = alloy_consensus::TxLegacy {
        chain_id,
        nonce,
        gas_price: 2 * GWEI,
        gas_limit: 21_000,
        to: TxKind::Call(Address::repeat_byte(0x77)),
        value: U256::from(1u64),
        ..Default::default()
    };
    let signature = from.sign_hash_sync(&tx.signature_hash()).expect("signs");
    N42TxEnvelope::Eth(alloy_consensus::TxEnvelope::from(tx.into_signed(signature)).into())
}

/// The EIP-7702 delegation designator to `target`: `0xef0100 || target`.
pub(crate) fn designator(target: Address) -> Bytes {
    [&[0xef, 0x01, 0x00][..], target.as_slice()].concat().into()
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
        let screened = rules.screen(&tx, sender, CHAIN, true, || Ok::<_, std::convert::Infallible>(false)).expect("infallible");
        assert_eq!(screened == Some("authority_is_sender"), p1_admission::self_sponsored(&tx, sender));
    }
}

/// An inner validator that admits everything and counts what it saw.
#[derive(Debug, Default, Clone)]
pub(crate) struct AdmitAll {
    pub(crate) seen: Arc<AtomicUsize>,
    /// The senders' on-chain nonces (0 when absent).
    pub(crate) nonces: Arc<std::sync::Mutex<std::collections::HashMap<Address, u64>>>,
    /// The senders' code hashes (none when absent), reported as reth's
    /// validator reports the account it read (`bytecode_hash`).
    pub(crate) codes: Arc<std::sync::Mutex<std::collections::HashMap<Address, B256>>>,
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
            bytecode_hash: self.codes.lock().expect("codes").get(&transaction.sender()).copied(),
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
    /// sender 0x72..72, chain 4350, an authorization to 0x55..55 at nonce 1;
    /// round 7: a pre-EIP-155 legacy transfer from 0x74..74, and a transfer
    /// from 0x73..73 whose parent-state account carries a delegation
    /// designator to 0x55..55.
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
        let refusal = |message: &str| serde_json::json!({"admitted": false, "code": -32000, "message": message});
        let unprotected_sender = key(0x74);
        let unprotected = legacy(&unprotected_sender, 0, None);
        let delegated = key(0x73);
        let from_delegated = transfer(&delegated, 1);
        let doc = serde_json::json!({
            "schema": SCHEMA,
            "description": "Profile 1 admission: a type-4 transaction whose recovered authorization list contains its own sender is refused by every admission path with JSON-RPC error -32000 and the message below, byte-exact; the same authorization carried by another sender is admitted. Round 7: a legacy transaction without a chain id (pre-EIP-155) is refused, and so is a transaction whose sender has code in the pool's current state (pre_state: the parent-state account), an EIP-7702 delegation designator included. Keys: authority 0x71 repeated, other sender 0x72 repeated, delegated sender 0x73 repeated, legacy sender 0x74 repeated (secp256k1 secret keys of 32 equal bytes).",
            "chain_id": CHAIN,
            "cases": [
                case("refuse_self_sponsored_authorization", &own, authority.address(),
                    serde_json::json!({"admitted": false, "code": -32000, "message": p1_admission::SELF_SPONSORED_AUTHORIZATION})),
                case("accept_sponsored_authorization", &sponsored, other.address(), serde_json::json!({"admitted": true})),
                serde_json::json!({
                    "name": "refuse_legacy_without_chain_id",
                    "raw": hex(&unprotected.encoded_2718()),
                    "hash": unprotected.trie_hash().to_string(),
                    "chain_id": null,
                    "sender": unprotected_sender.address().to_checksum(None),
                    "expected": refusal(p1_admission::LEGACY_WITHOUT_CHAIN_ID),
                }),
                serde_json::json!({
                    "name": "refuse_sender_with_delegation",
                    "raw": hex(&from_delegated.encoded_2718()),
                    "hash": from_delegated.trie_hash().to_string(),
                    "chain_id": CHAIN,
                    "sender": delegated.address().to_checksum(None),
                    "pre_state": {
                        delegated.address().to_checksum(None): {
                            "balance": "0xd3c21bcecceda1000000",
                            "nonce": 1,
                            "code": hex(&designator(Address::repeat_byte(0x55))),
                        },
                    },
                    "expected": refusal(p1_admission::SENDER_WITH_CODE),
                }),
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
        let names: Vec<&str> = cases.iter().map(|case| case["name"].as_str().expect("name")).collect();
        assert_eq!(
            names,
            [
                "refuse_self_sponsored_authorization",
                "accept_sponsored_authorization",
                "refuse_legacy_without_chain_id",
                "refuse_sender_with_delegation"
            ]
        );
        for case in cases {
            let raw: Bytes = case["raw"].as_str().expect("raw").parse().expect("hex");
            let pooled_tx = N42PooledTxEnvelope::decode_2718_exact(&raw).expect("decodes");
            let recovered = reth_primitives_traits::SignedTransaction::try_into_recovered(pooled_tx).expect("recovers");
            let sender: Address = case["sender"].as_str().expect("sender").parse().expect("address");
            assert_eq!(recovered.signer(), sender);
            assert_eq!(recovered.trie_hash().to_string(), case["hash"].as_str().expect("hash"));
            assert_eq!(alloy_consensus::Transaction::chain_id(&*recovered), case["chain_id"].as_u64());
            if let Some(authority) = case["authority"].as_str() {
                let authority: Address = authority.parse().expect("address");
                let listed = alloy_consensus::Transaction::authorization_list(&*recovered).expect("type 4");
                assert_eq!(listed.iter().filter_map(p1_admission::recovers).collect::<Vec<_>>(), vec![authority]);
            }
            // The parent state the pool reads, as reth's validator would
            // report it: nonce and code hash.
            let inner = AdmitAll::default();
            let mut coded = false;
            for (address, account) in case["pre_state"].as_object().into_iter().flatten() {
                let address: Address = address.parse().expect("address");
                let code: Bytes = account["code"].as_str().expect("code").parse().expect("hex");
                let code_hash = alloy_primitives::keccak256(&code);
                assert!(p1_admission::has_code(Some(code_hash)));
                coded |= address == sender;
                inner.codes.lock().expect("codes").insert(address, code_hash);
                inner.nonces.lock().expect("nonces").insert(address, account["nonce"].as_u64().expect("nonce"));
            }

            let tx = <N42PooledTransaction as PoolTransaction>::from_pooled(recovered);
            let expected = &case["expected"];
            let admitted = expected["admitted"].as_bool().expect("admitted");
            assert_eq!(admission_refusal(true, &tx, sender).is_none() && !coded, admitted, "{}", case["name"]);
            let pool = test_pool_over(inner, true);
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

// ------------------------------------------------------------- round 7

/// The code hash of a delegation designator to 0x55..55.
fn delegated_code_hash() -> B256 {
    alloy_primitives::keccak256(designator(Address::repeat_byte(0x55)))
}

#[test]
fn a_legacy_transaction_without_chain_id_is_refused_and_one_with_it_is_not() {
    let a = key(0x74);
    let unprotected = legacy(&a, 0, None);
    assert!(p1_admission::legacy_without_chain_id(&unprotected));
    assert_eq!(p1_admission::static_refusal(&unprotected, a.address()), Some(p1_admission::LEGACY_WITHOUT_CHAIN_ID));
    let err = admission_refusal(true, &unprotected, a.address()).expect("refused");
    assert_eq!(err.to_string(), "legacy transaction without chain id is not includable on Profile 1");
    assert!(admission_refusal(false, &unprotected, a.address()).is_none(), "off Profile 1");
    // EIP-155 legacy, and the typed transactions (which always carry one).
    let protected = legacy(&a, 0, Some(CHAIN));
    assert!(!p1_admission::legacy_without_chain_id(&protected));
    assert!(admission_refusal(true, &protected, a.address()).is_none());
    assert!(!p1_admission::legacy_without_chain_id(&transfer(&a, 0)));
    assert!(!p1_admission::legacy_without_chain_id(&delegation(&a, 0, vec![authorization(&key(0x72), CHAIN, 0)])));
    // A self-sponsored authorization keeps its own message.
    let own = delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]);
    assert_eq!(p1_admission::static_refusal(&own, a.address()), Some(p1_admission::SELF_SPONSORED_AUTHORIZATION));
}

#[test]
fn code_is_any_hash_but_the_empty_one() {
    assert!(!p1_admission::has_code(None));
    assert!(!p1_admission::has_code(Some(alloy_primitives::KECCAK256_EMPTY)));
    assert!(p1_admission::has_code(Some(delegated_code_hash())));
    assert!(p1_admission::has_code(Some(B256::repeat_byte(0x11))));
}

#[test]
fn the_process_wide_gate_covers_both_static_refusals() {
    // `refused` is what the paths that bypass the pool (the ingest's drop,
    // the queue's reorg door) call.
    let a = key(0x74);
    let unprotected = legacy(&a, 0, None);
    let own = delegation(&a, 0, vec![authorization(&a, CHAIN, 1)]);
    let _guard = PROFILE1_FLAG.lock().expect("flag");
    p1_admission::set_profile1(true);
    let on = (p1_admission::refused(&unprotected, a.address()), p1_admission::refused(&own, a.address()));
    p1_admission::set_profile1(false);
    let off = (p1_admission::refused(&unprotected, a.address()), p1_admission::refused(&own, a.address()));
    assert_eq!((on, off), ((true, true), (false, false)));
}

/// Serialises the tests that flip the process-wide Profile-1 flag.
static PROFILE1_FLAG: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[tokio::test]
async fn the_validator_refuses_a_sender_with_code_from_the_inner_outcome() {
    let (a, b, c) = (key(0x73), key(0x72), key(0x74));
    let inner = AdmitAll::default();
    inner.codes.lock().expect("codes").insert(a.address(), delegated_code_hash());
    // The empty-code hash is no code.
    inner.codes.lock().expect("codes").insert(b.address(), alloy_primitives::KECCAK256_EMPTY);
    let validator = P1AdmissionValidator::new(inner.clone(), true);

    let from_coded = pooled(transfer(&a, 0), a.address());
    let outcome = validator.validate_transaction(TransactionOrigin::Local, from_coded.clone()).await;
    let TransactionValidationOutcome::Invalid(tx, err) = outcome else { panic!("refused") };
    assert_eq!(tx.hash(), from_coded.hash());
    assert_eq!(err.to_string(), p1_admission::SENDER_WITH_CODE);
    let InvalidPoolTransactionError::Other(other) = &err else { panic!("an `Other` refusal") };
    assert!(!other.is_bad_transaction(), "no peer penalty");
    assert_eq!(inner.seen.load(Ordering::Relaxed), 1, "decided from the inner validator's one read");
    assert!(validator.validate_transaction(TransactionOrigin::Local, pooled(transfer(&b, 0), b.address())).await.is_valid());

    // A batch: the static refusal before the inner validator, the code
    // refusal after it, in the batch's order.
    let batch = vec![
        pooled(transfer(&b, 1), b.address()),
        from_coded.clone(),
        pooled(legacy(&c, 0, None), c.address()),
        pooled(legacy(&c, 0, Some(CHAIN)), c.address()),
    ];
    let hashes: Vec<B256> = batch.iter().map(|tx| *tx.hash()).collect();
    for outcomes in [
        validator.validate_transactions(batch.iter().cloned().map(|tx| (TransactionOrigin::External, tx))).await,
        validator.validate_transactions_with_origin(TransactionOrigin::External, batch.clone()).await,
    ] {
        assert_eq!(outcomes.iter().map(|o| o.tx_hash()).collect::<Vec<_>>(), hashes, "the batch's order");
        let messages: Vec<Option<String>> = outcomes.iter().map(|o| o.as_invalid().map(|e| e.to_string())).collect();
        assert_eq!(
            messages,
            [
                None,
                Some(p1_admission::SENDER_WITH_CODE.to_owned()),
                Some(p1_admission::LEGACY_WITHOUT_CHAIN_ID.to_owned()),
                None
            ]
        );
    }
    // One read before, then three per batch (the legacy one never reached it).
    assert_eq!(inner.seen.load(Ordering::Relaxed), 2 + 3 + 3);

    // Off Profile 1 the outcome passes as it came.
    let off = P1AdmissionValidator::new(inner, false);
    assert!(off.validate_transaction(TransactionOrigin::Local, from_coded).await.is_valid());
}

#[test]
fn reths_own_code_refusal_takes_the_agreed_message() {
    // Code that is not a delegation: reth's validator refuses it itself
    // (EIP-3607); on Profile 1 the refusal carries the agreed message.
    let a = key(0x73);
    let tx = pooled(transfer(&a, 0), a.address());
    let reths = || {
        TransactionValidationOutcome::Invalid(
            tx.clone(),
            InvalidPoolTransactionError::Consensus(
                reth_primitives_traits::transaction::error::InvalidTransactionError::SignerAccountHasBytecode,
            ),
        )
    };
    let on = sender_code_refusal(true, reths());
    assert_eq!(on.as_invalid().map(|e| e.to_string()).as_deref(), Some(p1_admission::SENDER_WITH_CODE));
    let off = sender_code_refusal(false, reths());
    assert_ne!(off.as_invalid().map(|e| e.to_string()).as_deref(), Some(p1_admission::SENDER_WITH_CODE));
    // Another refusal of reth's is left alone.
    let nonce = TransactionValidationOutcome::Invalid(
        tx,
        InvalidPoolTransactionError::Consensus(
            reth_primitives_traits::transaction::error::InvalidTransactionError::NonceNotConsistent { tx: 0, state: 1 },
        ),
    );
    assert_ne!(sender_code_refusal(true, nonce).as_invalid().map(|e| e.to_string()).as_deref(), Some(p1_admission::SENDER_WITH_CODE));
}

#[tokio::test]
async fn the_pool_refuses_round_seven_with_the_agreed_errors() {
    let (a, c) = (key(0x73), key(0x74));
    let inner = AdmitAll::default();
    inner.codes.lock().expect("codes").insert(a.address(), delegated_code_hash());
    let pool = test_pool_over(inner, true);
    for (tx, message) in [
        (pooled(legacy(&c, 0, None), c.address()), "legacy transaction without chain id is not includable on Profile 1"),
        (pooled(transfer(&a, 0), a.address()), "sender with code or delegation is not includable on Profile 1"),
    ] {
        // eth_sendRawTransaction (Local) and the forward.
        let err = pool.add_transaction(TransactionOrigin::Local, tx.clone()).await.expect_err("refused");
        assert!(!err.is_bad_transaction(), "a non-penalising refusal for devp2p gossip");
        assert!(matches!(&err.kind, PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Other(_))));
        let object = rpc_error(err);
        assert_eq!(object.code(), -32000);
        assert_eq!(object.message(), message);
        // devp2p gossip and the ingest's pool door, and the re-injection
        // after a reorg.
        let results = pool.add_transactions(TransactionOrigin::External, vec![tx.clone()]).await;
        assert!(results[0].as_ref().is_err_and(|err| !err.is_bad_transaction()));
        let results = pool.add_external_transactions(vec![tx.clone()]).await;
        assert!(results[0].is_err());
        assert!(pool.get(tx.hash()).is_none());
    }
    assert_eq!(pool.len(), 0);
    // An EIP-155 legacy transaction from a sender without code is admitted.
    pool.add_transaction(TransactionOrigin::Local, pooled(legacy(&c, 0, Some(CHAIN)), c.address())).await.expect("admitted");
}

/// A committed chain of one block at `number` holding `txs`, with
/// `outcome` as its execution outcome.
fn committed(
    number: u64,
    txs: Vec<(Address, N42TxEnvelope)>,
    outcome: reth_execution_types::ExecutionOutcome<<n42_tx_types::N42Primitives as reth_primitives_traits::NodePrimitives>::Receipt>,
) -> CanonStateNotification<n42_tx_types::N42Primitives> {
    let (senders, transactions): (Vec<_>, Vec<_>) = txs.into_iter().unzip();
    let header = n42_header::N42Header::from(alloy_consensus::Header { number, ..Default::default() });
    let body = n42_tx_types::BlockBody { transactions, ommers: Vec::new(), withdrawals: None };
    let block = reth_primitives_traits::RecoveredBlock::new_sealed(
        reth_primitives_traits::SealedBlock::seal_slow(n42_tx_types::Block { header, body }),
        senders,
    );
    CanonStateNotification::Commit { new: Arc::new(Chain::new(vec![block], outcome, Default::default())) }
}

/// The outcome of a lean notification (`N42_CANON_NOTIFY_LEAN=1`): no bundle.
fn lean(first_block: u64) -> reth_execution_types::ExecutionOutcome<<n42_tx_types::N42Primitives as reth_primitives_traits::NodePrimitives>::Receipt> {
    reth_execution_types::ExecutionOutcome { first_block, ..Default::default() }
}

const RICH: u128 = 1_000_000_000_000_000_000_000_000;

/// Round 7, item 8's required test: a transaction is admitted, a delegation
/// for its sender lands in a canonical block (a lean notification: the
/// authority comes from the block, the code from the latest state), and the
/// transaction is gone: the pool no longer holds it, so
/// `eth_getTransactionByHash` (the database, then `pool.get`) no longer
/// reports it pending. Sent again, it is refused with the agreed error.
#[tokio::test]
async fn a_landed_delegation_evicts_the_senders_pooled_transactions() {
    use futures_util::StreamExt as _;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    let (a, sponsor, c, d) = (key(0x73), key(0x72), key(0x75), key(0x76));
    let inner = AdmitAll::default();
    let pool = test_pool_over(inner.clone(), true);
    let waiting = pooled(transfer(&a, 0), a.address());
    let next = pooled(transfer(&a, 1), a.address());
    let kept = pooled(transfer(&c, 0), c.address());
    let bystander = pooled(transfer(&d, 0), d.address());
    for tx in [&waiting, &next, &kept, &bystander] {
        pool.add_transaction(TransactionOrigin::Local, tx.clone()).await.expect("admitted");
    }
    assert!(pool.pending_transactions().iter().any(|tx| tx.hash() == waiting.hash()));

    // The block: the sponsor's type-4 transaction delegates a (applied: a
    // has code after it) and names c in a tuple that did not apply (wrong
    // nonce: c has no code). d is not named.
    let landed = delegation(&sponsor, 0, vec![authorization(&a, CHAIN, 0), authorization(&c, CHAIN, 7)]);
    let state = MockEthProvider::default();
    state.add_account(a.address(), ExtendedAccount::new(1, U256::from(RICH)).with_bytecode(designator(Address::repeat_byte(0x55))));
    state.add_account(c.address(), ExtendedAccount::new(0, U256::from(RICH)));
    let notifications = vec![committed(10, vec![(sponsor.address(), landed)], lean(10))];
    let seen: Vec<_> =
        evict_on_delegation(futures_util::stream::iter(notifications), pool.clone(), state, true).collect().await;
    assert_eq!(seen.len(), 1, "the maintenance task still sees the notification");

    assert!(pool.get(waiting.hash()).is_none() && pool.get(next.hash()).is_none(), "a's transactions are gone");
    assert!(!pool.pending_transactions().iter().any(|tx| tx.sender() == a.address()));
    assert!(pool.get(kept.hash()).is_some(), "an authority whose tuple did not apply keeps its transactions");
    assert!(pool.get(bystander.hash()).is_some());

    // Sent again: the pool's state now reports a's code.
    inner.codes.lock().expect("codes").insert(a.address(), delegated_code_hash());
    let err = pool.add_transaction(TransactionOrigin::Local, waiting.clone()).await.expect_err("refused");
    let object = rpc_error(err);
    assert_eq!((object.code(), object.message()), (-32000, p1_admission::SENDER_WITH_CODE));
}

/// With the execution outcome in the notification (the default, not lean)
/// the code is read from its bundle, not from state; an account the bundle
/// does not hold is read from state, and a failed read evicts.
#[tokio::test]
async fn the_eviction_reads_the_bundle_before_the_state() {
    use reth_trie::bundle_state::{AccountStatus, BundleAccount, BundleState};
    let (a, sponsor, c, d) = (key(0x73), key(0x72), key(0x75), key(0x76));
    let pool = test_pool(true);
    let (from_a, from_c, from_d) =
        (pooled(transfer(&a, 0), a.address()), pooled(transfer(&c, 0), c.address()), pooled(transfer(&d, 0), d.address()));
    for tx in [&from_a, &from_c, &from_d] {
        pool.add_transaction(TransactionOrigin::Local, tx.clone()).await.expect("admitted");
    }
    let mut bundle = BundleState::default();
    let info = |code_hash| evm2::evm::AccountInfo { code_hash, nonce: 1, ..Default::default() };
    bundle.state.insert(
        a.address(),
        BundleAccount::new(Some(Default::default()), Some(info(delegated_code_hash())), Default::default(), AccountStatus::Changed),
    );
    bundle.state.insert(
        c.address(),
        BundleAccount::new(Some(Default::default()), Some(info(alloy_primitives::KECCAK256_EMPTY)), Default::default(), AccountStatus::Changed),
    );
    let outcome = reth_execution_types::ExecutionOutcome { bundle, first_block: 10, ..Default::default() };
    let landed = delegation(&sponsor, 0, vec![authorization(&a, CHAIN, 0), authorization(&c, CHAIN, 0), authorization(&d, CHAIN, 0)]);
    let CanonStateNotification::Commit { new } = committed(10, vec![(sponsor.address(), landed)], outcome) else { unreachable!() };
    let mut asked = Vec::new();
    let evicted = evict_delegated_senders(&pool, &new, |authority| {
        asked.push(authority);
        Err::<bool, _>("state unavailable")
    });
    assert_eq!(asked, vec![d.address()], "only the account the bundle does not hold is read");
    assert_eq!(evicted, vec![*from_a.hash(), *from_d.hash()]);
    assert!(pool.get(from_c.hash()).is_some(), "the bundle says c has no code");
}

#[tokio::test]
async fn off_profile1_nothing_is_evicted_and_authorities_are_read_from_blocks() {
    use futures_util::StreamExt as _;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    let (a, sponsor) = (key(0x73), key(0x72));
    let pool = test_pool(false);
    let waiting = pooled(transfer(&a, 0), a.address());
    pool.add_transaction(TransactionOrigin::Local, waiting.clone()).await.expect("admitted");
    let state = MockEthProvider::default();
    state.add_account(a.address(), ExtendedAccount::new(1, U256::from(RICH)).with_bytecode(designator(Address::repeat_byte(0x55))));
    let landed = delegation(&sponsor, 0, vec![authorization(&a, CHAIN, 0), unrecoverable(&sponsor), authorization(&a, CHAIN, 1)]);
    let notification = committed(10, vec![(sponsor.address(), landed)], lean(10));
    let CanonStateNotification::Commit { new } = &notification else { unreachable!() };
    assert_eq!(delegation_authorities(new), vec![a.address()], "each recovered authority once");
    let _: Vec<_> =
        evict_on_delegation(futures_util::stream::iter(vec![notification]), pool.clone(), state, false).collect().await;
    assert!(pool.get(waiting.hash()).is_some());
}
