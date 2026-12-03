// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generator for the vectors of `docs/P1_INCLUDABILITY_DRAFT.md` (DRAFT):
//! the Profile-1 pre-vote includability rule.
//!
//! Every transaction is signed here from keys derived from public labels
//! (`keccak256("n42-p1-includability-key" ‖ label)`), so the output is
//! byte-reproducible: secp256k1 signing is RFC 6979 deterministic. Each
//! vector's expected result is computed by [`reference_check`], a direct
//! transcription of the draft's rule in its evaluation order, and is also
//! written down by hand next to the vector; the generator refuses to print a
//! file where the two differ. Nothing here is normative: where this file and
//! the draft disagree, the draft wins and this file has a bug.
//!
//! ```text
//! cargo run -p n42-engine-types --example p1_includability_vectors \
//!     > crates/n42/engine-types/testdata/p1_includability_vectors.json
//! ```

use alloy_consensus::{
    transaction::SignerRecoverable as _, SignableTransaction, Transaction as _, TxEip1559, TxEip4844, TxEip7702,
    TxEnvelope, TxLegacy,
};
use alloy_eips::{
    eip2718::{Decodable2718, Encodable2718},
    eip2930::{AccessList, AccessListItem},
    eip7702::{Authorization, SignedAuthorization},
    Typed2718 as _,
};
use alloy_primitives::{keccak256, Address, Bloom, Bytes, Signature, TxKind, B256, U256};
use n42_header::N42Header;
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use evm2::{SpecId, Version};
use n42_tx_types::N42TxEnvelope;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const SCHEMA: &str = "n42-p1-includability-vectors-4";
/// Profile 1's chain id (`crates/n42/qmdb-reth/testdata/profile1`).
const CHAIN_ID: u64 = 1144;
/// Profile 1's fixed block gas limit (AM22).
const GAS_LIMIT: u64 = 480_000_000;
/// Profile 1's genesis base fee, 1 gwei.
const BASE_FEE: u64 = 1_000_000_000;
const GWEI: u128 = 1_000_000_000;
const ETH: u128 = 1_000_000_000_000_000_000;
/// The block every vector is checked as, unless it says otherwise: number 2,
/// on the slot grid one interval after its parent.
const NUMBER: u64 = 2;
/// Profile 1's genesis timestamp G (`n42_profile1_draft.json`).
const GENESIS_TIME: u64 = 0x6924_0000;
/// Profile 1's `blockIntervalMs` in whole seconds (8000 ms): B4's grid.
const INTERVAL_SECS: u64 = 8;
const TIMESTAMP: u64 = GENESIS_TIME + NUMBER * INTERVAL_SECS;
/// Profile 1's `maxBlockBytes` (B15).
const MAX_BLOCK_BYTES: u64 = 67_108_864;
/// Profile 1's `devBlockReward`, 1 ETH.
const DEV_BLOCK_REWARD: u128 = 1_000_000_000_000_000_000;
/// Profile 1's `devFaucetAddress` (`n42_profile1_draft.json`).
const FAUCET: Address = alloy_primitives::address!("0x42e9819036f61bF665D5f727E8C03121f12f586e");
/// EIP-8037's cap on a transaction's regular (execution) gas, which binds the
/// intrinsic and floor gas on Profile 1: `MAX_TX_GAS_LIMIT_OSAKA`, 2^24.
const EXECUTION_GAS_CAP: u64 = 1 << 24;
/// The EIP-7702 delegation designator's prefix.
const DELEGATION_PREFIX: [u8; 3] = [0xef, 0x01, 0x00];

/// The check ids in the draft's evaluation order.
const CHECK_ORDER: &[&str] = &[
    // Stage H: the header alone, against its parent, and bound to the body.
    "block_size",
    "payload_header",
    "header_form",
    "header_link",
    "committee_evidence",
    "deferred_fields",
    "tx_root",
    "rewards_root",
    "rewards_body",
    "body_verifiers",
    // The body's fifth slot, present at all (round 3: absent-only).
    "body_zkproof",
    // Stage 0: the envelope, per transaction in block order.
    "tx_decode",
    "tx_type",
    "chain_id",
    "signature",
    // Stage 1: the transaction alone, per transaction in block order.
    "priority_fee_above_fee_cap",
    "fee_cap_below_base_fee",
    "empty_authorization_list",
    "initcode_size",
    "nonce_max",
    "intrinsic_gas",
    "floor_gas",
    "execution_gas_cap",
    // Stage 2 and 3: the block, no state.
    "block_gas",
    "authority_is_sender",
    // Stage 4: the parent state, per transaction in block order.
    "sender_code",
    "nonce",
    // Stage 5: the parent state, per sender.
    "balance",
];

fn version() -> Version {
    Version::new(SpecId::AMSTERDAM)
}

// ---------------------------------------------------------------------------
// Keys and transactions
// ---------------------------------------------------------------------------

/// The signer of `label`: `keccak256("n42-p1-includability-key" ‖ label)`.
fn key(label: &str) -> PrivateKeySigner {
    let mut preimage = b"n42-p1-includability-key".to_vec();
    preimage.extend_from_slice(label.as_bytes());
    PrivateKeySigner::from_bytes(&keccak256(&preimage)).expect("a valid secret")
}

fn addr(label: &str) -> Address {
    key(label).address()
}

const LABELS: &[&str] = &["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "contract", "delegate"];

/// An EIP-1559 transaction's fields; the defaults are a 1 wei transfer to
/// `dave` at 2 gwei, tip 1 gwei, gas 21,000.
#[derive(Clone)]
struct T1559 {
    nonce: u64,
    to: Option<Address>,
    value: u128,
    /// A value wider than `u128`, used instead of `value` when set.
    big_value: Option<U256>,
    gas: u64,
    max_fee: u128,
    tip: u128,
    input: Bytes,
    access_list: AccessList,
    chain_id: u64,
}

impl Default for T1559 {
    fn default() -> Self {
        Self {
            nonce: 0,
            to: Some(addr("dave")),
            value: 1,
            big_value: None,
            gas: 21_000,
            max_fee: 2 * GWEI,
            tip: GWEI,
            input: Bytes::new(),
            access_list: AccessList::default(),
            chain_id: CHAIN_ID,
        }
    }
}

fn tx1559(from: &str, t: T1559) -> Bytes {
    let tx = TxEip1559 {
        chain_id: t.chain_id,
        nonce: t.nonce,
        gas_limit: t.gas,
        max_fee_per_gas: t.max_fee,
        max_priority_fee_per_gas: t.tip,
        to: t.to.map_or(TxKind::Create, TxKind::Call),
        value: t.big_value.unwrap_or(U256::from(t.value)),
        access_list: t.access_list,
        input: t.input,
    };
    let signature = key(from).sign_hash_sync(&tx.signature_hash()).expect("signs");
    TxEnvelope::from(tx.into_signed(signature)).encoded_2718().into()
}

/// The RLP encoding of the byte string `bytes`.
fn rlp_string(bytes: &[u8]) -> Vec<u8> {
    use alloy_rlp::Encodable as _;
    let mut out = Vec::new();
    bytes.encode(&mut out);
    out
}

/// The RLP list of already-encoded `items`.
fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload = items.concat();
    let mut out = Vec::new();
    alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
    out.extend_from_slice(&payload);
    out
}

/// The RLP encoding of `value`.
fn rlp_of<T: alloy_rlp::Encodable>(value: T) -> Vec<u8> {
    let mut out = Vec::new();
    value.encode(&mut out);
    out
}

/// The largest scalar `bits` wide (2^bits - 1), as an RLP item.
fn scalar_max(bits: usize) -> Vec<u8> {
    rlp_string(&vec![0xff; bits / 8])
}

/// 2^bits, one more than [`scalar_max`], as an RLP item (minimal bytes).
fn scalar_over(bits: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; bits / 8 + 1];
    bytes[0] = 1;
    rlp_string(&bytes)
}

/// The compressed BLS12-381 G1 generator: a valid 48-byte public key.
const BLS_G1_GENERATOR: [u8; 48] = alloy_primitives::hex!(
    "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
);

/// A typed transaction of `from` with its payload fields given as raw RLP
/// items, signed over exactly those items (the integer-width vectors).
fn raw_typed(from: &str, ty: u8, items: &[Vec<u8>]) -> Bytes {
    raw_typed_signed(from, ty, items, |_| {})
}

/// [`raw_typed`] with the signature's raw items `[yParity, r, s]` changed by
/// `edit` after signing.
fn raw_typed_signed(from: &str, ty: u8, items: &[Vec<u8>], edit: impl FnOnce(&mut [Vec<u8>; 3])) -> Bytes {
    let mut payload = items.concat();
    let signing = {
        let mut out = vec![ty];
        out.extend_from_slice(&rlp_list(&[payload.clone()]));
        out
    };
    let signature = key(from).sign_hash_sync(&keccak256(&signing)).expect("signs");
    let mut vrs = [rlp_of(u8::from(signature.v())), rlp_of(signature.r()), rlp_of(signature.s())];
    edit(&mut vrs);
    payload.extend(vrs.concat());
    let mut out = vec![ty];
    out.extend_from_slice(&rlp_list(&[payload]));
    out.into()
}

/// Type-2 payload items of a 1 wei transfer to `dave` (chainId, nonce, tip,
/// fee cap, gas, to, value, data, access list).
fn items_1559(gas: u64) -> Vec<Vec<u8>> {
    vec![
        rlp_of(CHAIN_ID),
        rlp_of(0u64),
        rlp_of(GWEI),
        rlp_of(2 * GWEI),
        rlp_of(gas),
        rlp_of(addr("dave")),
        rlp_of(U256::from(1)),
        rlp_of(Bytes::new()),
        rlp_list(&[]),
    ]
}

/// One access-list entry from raw address and storage-key bytes.
fn access_item(address: &[u8], key: &[u8]) -> Vec<u8> {
    rlp_list(&[rlp_string(address), rlp_list(&[rlp_string(key)])])
}

/// bob's authorization at nonce 0 delegating to `delegate`, as its six raw
/// items (chainId, address, nonce, yParity, r, s).
fn auth_items() -> Vec<Vec<u8>> {
    let signed = auth("bob", 0);
    vec![
        rlp_of(signed.chain_id),
        rlp_of(signed.address),
        rlp_of(signed.nonce),
        rlp_of(signed.y_parity()),
        rlp_of(signed.r()),
        rlp_of(signed.s()),
    ]
}

/// A type-4 transaction of `from` to `dave` carrying one authorization given
/// as raw items.
fn raw_7702(from: &str, auth: &[Vec<u8>]) -> Bytes {
    let mut items = items_1559(100_000);
    items.push(rlp_list(&[rlp_list(auth)]));
    raw_typed(from, 0x04, &items)
}

/// `count` EIP-1559 transactions from `from`, transaction `i` being `t` with
/// nonce `t.nonce + i`, and the template that describes them in the vector
/// file (`body.transactionTemplate`; the harness expands it, the header's
/// transactions root binds the expansion).
fn templated(from: &str, count: u64, t: T1559) -> (Vec<Bytes>, Value) {
    assert!(t.big_value.is_none() && t.access_list.0.is_empty(), "the template carries none of these");
    let txs: Vec<Bytes> =
        (0..count).map(|i| tx1559(from, T1559 { nonce: t.nonce + i, ..t.clone() })).collect();
    let template = json!({
        "rule": "transaction i, for i = 0 .. count - 1 in this order, is the EIP-1559 (type 2) transaction with these fields and nonce = nonceStart + i, signed by keys[from].secret over its EIP-1559 signing hash with RFC 6979 deterministic ECDSA, s low (EIP-2); the header's transactionsRoot binds the expansion, and first / last are transactions 0 and count - 1",
        "from": from,
        "count": count,
        "type": "0x2",
        "chainId": format!("{:#x}", t.chain_id),
        "nonceStart": format!("{:#x}", t.nonce),
        "to": t.to.map(|to| to.to_checksum(None)),
        "value": format!("{:#x}", t.value),
        "gas": format!("{:#x}", t.gas),
        "maxFeePerGas": format!("{:#x}", t.max_fee),
        "maxPriorityFeePerGas": format!("{:#x}", t.tip),
        "input": hex(&t.input),
        "accessList": [],
        "first": hex(&txs[0]),
        "last": hex(&txs[txs.len() - 1]),
    });
    (txs, template)
}

fn tx_legacy(from: &str, nonce: u64, gas: u64, gas_price: u128) -> Bytes {
    tx_legacy_on(from, nonce, gas, gas_price, Some(CHAIN_ID))
}

fn tx_legacy_on(from: &str, nonce: u64, gas: u64, gas_price: u128, chain_id: Option<u64>) -> Bytes {
    let tx = TxLegacy {
        chain_id,
        nonce,
        gas_price,
        gas_limit: gas,
        to: TxKind::Call(addr("dave")),
        value: U256::from(1),
        input: Bytes::new(),
    };
    let signature = key(from).sign_hash_sync(&tx.signature_hash()).expect("signs");
    TxEnvelope::from(tx.into_signed(signature)).encoded_2718().into()
}

/// A set-code transaction of `from` to `dave` carrying `auths`.
fn tx7702(from: &str, nonce: u64, gas: u64, auths: Vec<SignedAuthorization>) -> Bytes {
    tx7702_to(from, nonce, gas, addr("dave"), 0, auths)
}

/// A set-code transaction of `from` paying `value` to `to`, carrying `auths`.
fn tx7702_to(from: &str, nonce: u64, gas: u64, to: Address, value: u128, auths: Vec<SignedAuthorization>) -> Bytes {
    let tx = TxEip7702 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: gas,
        max_fee_per_gas: 2 * GWEI,
        max_priority_fee_per_gas: GWEI,
        to,
        value: U256::from(value),
        access_list: AccessList::default(),
        authorization_list: auths,
        input: Bytes::new(),
    };
    let signature = key(from).sign_hash_sync(&tx.signature_hash()).expect("signs");
    TxEnvelope::from(tx.into_signed(signature)).encoded_2718().into()
}

fn tx4844(from: &str, nonce: u64) -> Bytes {
    let tx = TxEip4844 {
        chain_id: CHAIN_ID,
        nonce,
        gas_limit: 21_000,
        max_fee_per_gas: 2 * GWEI,
        max_priority_fee_per_gas: GWEI,
        to: addr("dave"),
        value: U256::from(1),
        access_list: AccessList::default(),
        blob_versioned_hashes: vec![B256::with_last_byte(1)],
        max_fee_per_blob_gas: GWEI,
        input: Bytes::new(),
    };
    let signature = key(from).sign_hash_sync(&tx.signature_hash()).expect("signs");
    TxEnvelope::from(tx.into_signed(signature)).encoded_2718().into()
}

/// An authorization by `authority` delegating to `delegate`, at `nonce`.
fn auth(authority: &str, nonce: u64) -> SignedAuthorization {
    let authorization = Authorization { chain_id: U256::from(CHAIN_ID), address: addr("delegate"), nonce };
    let signature = key(authority).sign_hash_sync(&authorization.signature_hash()).expect("signs");
    authorization.into_signed(signature)
}

/// An authorization whose signature recovers no authority (r = 0).
fn unrecoverable_auth() -> SignedAuthorization {
    let authorization = Authorization { chain_id: U256::from(CHAIN_ID), address: addr("delegate"), nonce: 0 };
    SignedAuthorization::new_unchecked(authorization, 0, U256::ZERO, U256::from(1))
}

/// SECP256K1's group order n.
const SECP256K1_N: U256 = U256::from_be_bytes(alloy_primitives::hex!(
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
));

/// `authority`'s authorization at `nonce` with the high-s twin of its
/// signature: plain ECDSA recovers `authority`, EIP-7702's bounds refuse it.
fn high_s_auth(authority: &str, nonce: u64) -> SignedAuthorization {
    let signed = auth(authority, nonce);
    let (inner, y, r, s) = (signed.inner().clone(), signed.y_parity(), signed.r(), signed.s());
    SignedAuthorization::new_unchecked(inner, y ^ 1, r, SECP256K1_N - s)
}

/// `authority`'s authorization at `nonce` with its y-parity set to 2.
fn parity2_auth(authority: &str, nonce: u64) -> SignedAuthorization {
    let signed = auth(authority, nonce);
    let (inner, r, s) = (signed.inner().clone(), signed.r(), signed.s());
    SignedAuthorization::new_unchecked(inner, 2, r, s)
}

/// A type-2 transfer of `from` to `dave` whose fee cap is `max_fee`, encoded
/// by hand: the RLP scalar may be wider than the 128 bits alloy's
/// `TxEip1559` holds.
fn tx1559_wide_fee(from: &str, max_fee: U256) -> Bytes {
    use alloy_rlp::Encodable as _;
    let mut payload = Vec::new();
    CHAIN_ID.encode(&mut payload);
    0u64.encode(&mut payload);
    U256::from(GWEI).encode(&mut payload);
    max_fee.encode(&mut payload);
    21_000u64.encode(&mut payload);
    addr("dave").encode(&mut payload);
    U256::from(1).encode(&mut payload);
    Bytes::new().encode(&mut payload);
    payload.push(alloy_rlp::EMPTY_LIST_CODE);
    let wrap = |payload: &[u8]| {
        let mut out = vec![0x02];
        alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
        out.extend_from_slice(payload);
        out
    };
    let signature = key(from).sign_hash_sync(&keccak256(wrap(&payload))).expect("signs");
    u8::from(signature.v()).encode(&mut payload);
    signature.r().encode(&mut payload);
    signature.s().encode(&mut payload);
    wrap(&payload).into()
}

/// A default type-2 transfer of `from` signed properly, its y-parity then
/// replaced by `parity` (hand-encoded).
fn tx1559_parity(from: &str, parity: u8) -> Bytes {
    use alloy_rlp::Encodable as _;
    let tx = TxEip1559 {
        chain_id: CHAIN_ID,
        nonce: 0,
        gas_limit: 21_000,
        max_fee_per_gas: 2 * GWEI,
        max_priority_fee_per_gas: GWEI,
        to: TxKind::Call(addr("dave")),
        value: U256::from(1),
        access_list: AccessList::default(),
        input: Bytes::new(),
    };
    let signature = key(from).sign_hash_sync(&tx.signature_hash()).expect("signs");
    let mut payload = Vec::new();
    alloy_consensus::transaction::RlpEcdsaEncodableTx::rlp_encode_fields(&tx, &mut payload);
    parity.encode(&mut payload);
    signature.r().encode(&mut payload);
    signature.s().encode(&mut payload);
    let mut out = vec![0x02];
    alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
    out.extend_from_slice(&payload);
    out.into()
}

/// Whether `raw` is a typed transaction whose y-parity item (third from
/// last in its list) is an integer above 1.
fn parity_out_of_range(raw: &[u8]) -> bool {
    use alloy_rlp::Decodable as _;
    let Some((&kind, mut rest)) = raw.split_first() else { return false };
    if kind > 0x7f {
        return false;
    }
    let Ok(header) = alloy_rlp::Header::decode(&mut rest) else { return false };
    if !header.list || header.payload_length != rest.len() {
        return false;
    }
    let mut items = Vec::new();
    while !rest.is_empty() {
        let start = rest;
        let Ok(item) = alloy_rlp::Header::decode(&mut rest) else { return false };
        let Some(after) = rest.get(item.payload_length..) else { return false };
        items.push(&start[..start.len() - after.len()]);
        rest = after;
    }
    items.len() >= 3 && {
        let mut parity = items[items.len() - 3];
        u64::decode(&mut parity).is_ok_and(|value| value > 1)
    }
}

/// `raw` re-signed with the high-s twin of its signature (same key under
/// plain ECDSA, refused by EIP-2).
fn high_s(raw: &Bytes) -> Bytes {
    const N: U256 = SECP256K1_N;
    let TxEnvelope::Eip1559(signed) = TxEnvelope::decode_2718_exact(raw).expect("decodes") else {
        panic!("an EIP-1559 transaction")
    };
    let sig = *signed.signature();
    let twin = Signature::new(sig.r(), N - sig.s(), !sig.v());
    TxEnvelope::from(signed.strip_signature().into_signed(twin)).encoded_2718().into()
}

/// The 0x50 (Ed25519) transaction of `crates/n42/tx-types/testdata/altsig_vectors.json`,
/// entry 0: a well-formed 0x50 transaction, which Profile 1 does not admit.
fn altsig_tx() -> Bytes {
    let vectors: Value =
        serde_json::from_str(include_str!("../../tx-types/testdata/altsig_vectors.json")).expect("altsig vectors");
    let encoded = vectors[0]["encoded"].as_str().expect("encoded");
    alloy_primitives::hex::decode(encoded).expect("hex").into()
}

// ---------------------------------------------------------------------------
// Gas arithmetic (evm2 at Amsterdam: EIP-2780 base, EIP-7623/7976 floor)
// ---------------------------------------------------------------------------

/// `(intrinsic incl. 7702 authorizations, floor)` of a transaction from
/// `caller`, as evm2's Amsterdam version computes them.
fn intrinsic_and_floor(tx: &N42TxEnvelope, caller: Address) -> (u64, u64) {
    let version = version();
    let (accounts, keys) = tx
        .access_list()
        .map(|list| (list.len() as u64, list.iter().map(|item| item.storage_keys.len() as u64).sum::<u64>()))
        .unwrap_or((0, 0));
    let (mut intrinsic, floor) =
        evm2::ethereum::intrinsic_and_floor_gas(&version, caller, tx.kind(), tx.input(), accounts, keys, tx.value());
    if version.feature(evm2::EvmFeatures::EIP7702) {
        // As reth's validation rules and rs's `frame_scan` add it (7,816 a
        // tuple at Amsterdam).
        intrinsic += tx.authorization_list().map_or(0, |list| list.len() as u64)
            * version.gas_params.get(evm2::version::GasId::TxEip7702PerEmptyAccountCost);
    }
    (intrinsic, floor)
}

/// The gas a transaction needs at least: `max(intrinsic, floor)`.
fn required_gas(raw: &Bytes, caller: Address) -> u64 {
    let tx = N42TxEnvelope::decode_2718_exact(raw).expect("decodes");
    let (intrinsic, floor) = intrinsic_and_floor(&tx, caller);
    intrinsic.max(floor)
}

/// `required_gas` of an EIP-1559 transaction of `from` built with `t` (its
/// gas field is ignored).
fn required(from: &str, t: &T1559) -> u64 {
    required_gas(&tx1559(from, t.clone()), addr(from))
}

// ---------------------------------------------------------------------------
// The reference check
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Account {
    nonce: u64,
    balance: U256,
    code: Bytes,
}

/// The execution fields of the block a header carries under deferred
/// execution (depth 1: the parent's).
#[derive(Clone)]
struct Executed {
    state_root: B256,
    receipts_root: B256,
    logs_bloom: Bloom,
    gas_used: u64,
    requests_hash: B256,
}

/// What a voter knows of the parent: its header's fields that the rule reads,
/// its hash, the committee link its evidence gives, and its execution.
#[derive(Clone)]
struct Parent {
    hash: B256,
    number: u64,
    timestamp: u64,
    gas_limit: u64,
    gas_used: u64,
    base_fee: u64,
    committee_link: B256,
    executed: Executed,
}

/// The block under check: its header, its body (transactions and rewards),
/// the parent it is checked against and the size bound.
#[derive(Clone)]
struct Block {
    header: N42Header,
    parent: Parent,
    txs: Vec<Bytes>,
    rewards: Vec<(Address, U256)>,
    /// gov5's `Verifiers` body element, each entry as its raw RLP item (a
    /// gov5 `Verify` is the list `[address (20 bytes), publicKey (48 bytes)]`):
    /// MUST be empty on profile 1.
    verifiers: Vec<Bytes>,
    /// The body's fifth element (gov5's optional `zkproof`, rs's BAL slot):
    /// `None` is absent, `Some(bytes)` is an RLP string, `Some(empty)` the
    /// explicit empty encoding 0x80. MUST be absent on profile 1.
    slot5: Option<Bytes>,
    /// The block hash the proposal names (the votes sign it); the header's
    /// own hash unless a vector says otherwise.
    voted_hash: Option<B256>,
    max_block_bytes: u64,
}

/// `keccak256("n42-p1-includability-" ‖ label)`: the fixed hashes the
/// vectors' parent and header carry where no computation decides them.
fn label_hash(label: &str) -> B256 {
    keccak256(format!("n42-p1-includability-{label}"))
}

fn proposer() -> Address {
    Address::from_word(label_hash("proposer"))
}

fn parent() -> Parent {
    Parent {
        hash: label_hash("parent"),
        number: NUMBER - 1,
        timestamp: TIMESTAMP - INTERVAL_SECS,
        gas_limit: GAS_LIMIT,
        // At the target: the base fee stays 1 gwei (B14).
        gas_used: GAS_LIMIT / 2,
        base_fee: BASE_FEE,
        committee_link: label_hash("committee-link"),
        executed: Executed {
            state_root: label_hash("parent-state-root"),
            receipts_root: label_hash("parent-receipts-root"),
            logs_bloom: Bloom::ZERO,
            gas_used: 21_000,
            requests_hash: alloy_eips::eip7685::EMPTY_REQUESTS_HASH,
        },
    }
}

/// The ordered trie root of the transactions' EIP-2718 bytes, whatever they
/// decode to.
fn tx_root(txs: &[Bytes]) -> B256 {
    alloy_trie::root::ordered_trie_root_with_encoder(txs, |tx, out| out.extend_from_slice(tx))
}

/// B1's extra data: `"N42H" ‖ view u64 LE ‖ QC (absent) ‖ seal (96 bytes)`.
/// The seal is zeros: verifying it needs the proposer schedule and is not
/// part of the rule (section "Stage H").
fn extra(view: u64) -> Bytes {
    let mut out = b"N42H".to_vec();
    out.extend_from_slice(&view.to_le_bytes());
    out.extend_from_slice(&[0u8; 96]);
    out.into()
}

/// The rewards a block whose coinbase is `coinbase` pays (gov5's
/// `Finalize`; rs `HotStuffGenesisConfig::block_rewards`): `devBlockReward`
/// to the coinbase, then to the faucet.
fn expected_rewards(coinbase: Address) -> Vec<(Address, U256)> {
    vec![(coinbase, U256::from(DEV_BLOCK_REWARD)), (FAUCET, U256::from(DEV_BLOCK_REWARD))]
}

/// The consistent block of `txs`: every header field what the rule expects.
fn block_of(txs: Vec<Bytes>) -> Block {
    let parent = parent();
    let rewards = expected_rewards(proposer());
    let inner = alloy_consensus::Header {
        parent_hash: parent.hash,
        ommers_hash: B256::ZERO,
        beneficiary: proposer(),
        state_root: parent.executed.state_root,
        transactions_root: tx_root(&txs),
        receipts_root: parent.executed.receipts_root,
        logs_bloom: parent.executed.logs_bloom,
        difficulty: U256::ZERO,
        number: NUMBER,
        gas_limit: GAS_LIMIT,
        gas_used: parent.executed.gas_used,
        timestamp: TIMESTAMP,
        extra_data: extra(NUMBER),
        mix_hash: B256::ZERO,
        nonce: Default::default(),
        base_fee_per_gas: Some(BASE_FEE),
        withdrawals_root: Some(n42_h2_consensus::gov5_rewards_root(rewards.iter().copied())),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(parent.committee_link),
        requests_hash: Some(parent.executed.requests_hash),
        block_access_list_hash: None,
        slot_number: Some(NUMBER),
    };
    let header = N42Header::new(inner, Some(label_hash("mobile-registry-root")));
    Block { header, parent, txs, rewards, verifiers: Vec::new(), slot5: None, voted_hash: None, max_block_bytes: MAX_BLOCK_BYTES }
}

/// The block on the wire: the RLP list `[header, txs, verifiers, rewards]`,
/// with the fifth element when the block has one, even an empty one (section
/// "Stage H"). An empty verifiers list and no fifth element is exactly what
/// `n42_h2_consensus::encode_block_rlp_raw` writes.
fn wire_block(block: &Block) -> Vec<u8> {
    use alloy_rlp::Encodable as _;
    fn list(items: &[Vec<u8>]) -> Vec<u8> {
        let payload = items.concat();
        let mut out = Vec::new();
        alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
        out.extend_from_slice(&payload);
        out
    }
    let string = |bytes: &[u8]| {
        let mut out = Vec::new();
        bytes.encode(&mut out);
        out
    };
    let mut header = Vec::new();
    block.header.encode(&mut header);
    let txs: Vec<Vec<u8>> = block.txs.iter().map(|tx| string(tx)).collect();
    let verifiers: Vec<Vec<u8>> = block.verifiers.iter().map(|item| item.to_vec()).collect();
    let rewards: Vec<Vec<u8>> = block
        .rewards
        .iter()
        .map(|(address, amount)| {
            let mut a = Vec::new();
            address.encode(&mut a);
            let mut m = Vec::new();
            amount.encode(&mut m);
            list(&[a, m])
        })
        .collect();
    let mut items = vec![header, list(&txs), list(&verifiers), list(&rewards)];
    if let Some(slot5) = &block.slot5 {
        items.push(string(slot5));
    }
    list(&items)
}

/// The block's size: its wire bytes (B15).
fn block_bytes(block: &Block) -> usize {
    let wire = wire_block(block);
    if block.verifiers.is_empty() && block.slot5.is_none() {
        debug_assert_eq!(
            wire,
            n42_h2_consensus::encode_block_rlp_raw(&block.header, &block.txs, &block.rewards, None),
            "rs's encoder"
        );
    }
    wire.len()
}

/// Stage H: the header alone (`header_form`), against the parent
/// (`header_link`, `committee_link`, `deferred_fields`), and bound to the
/// body (`block_size`, `tx_root`, `rewards_root`).
fn binding_check(block: &Block) -> Result<(), Refusal> {
    let found = binding_violations(block);
    match CHECK_ORDER.iter().find(|id| found.contains(*id)) {
        Some(id) => refuse(id, None),
        None => Ok(()),
    }
}

/// The payloads of the items of the RLP list at the start of `buf`.
fn list_items(mut buf: &[u8]) -> Option<Vec<&[u8]>> {
    let header = alloy_rlp::Header::decode(&mut buf).ok()?;
    if !header.list || header.payload_length > buf.len() {
        return None;
    }
    let mut payload = &buf[..header.payload_length];
    let mut out = Vec::new();
    while !payload.is_empty() {
        let item = alloy_rlp::Header::decode(&mut payload).ok()?;
        if item.payload_length > payload.len() {
            return None;
        }
        out.push(&payload[..item.payload_length]);
        payload = &payload[item.payload_length..];
    }
    Some(out)
}

/// The payload items of a typed transaction (after its type byte).
fn typed_items(raw: &[u8]) -> Option<Vec<&[u8]>> {
    raw.first().filter(|ty| **ty < 0x7f).and_then(|_| list_items(&raw[1..]))
}

/// Whether the transaction's chain id is one alloy cannot hold: a typed
/// chainId wider than 64 bits, or a legacy v that is not 27, 28 or
/// 35 + 2 * chainId + parity with chainId below 2^64.
fn chain_id_unreadable(raw: &[u8]) -> bool {
    if raw.first().is_some_and(|byte| *byte >= 0xc0) {
        let Some(items) = list_items(raw) else { return false };
        let Some(v) = items.get(6) else { return false };
        return v.len() > 16
            || alloy_consensus::transaction::from_eip155_value(
                v.iter().fold(0u128, |acc, byte| (acc << 8) | u128::from(*byte)),
            )
            .is_none();
    }
    typed_items(raw).is_some_and(|items| items.first().is_some_and(|chain_id| chain_id.len() > 8))
}

/// Whether `item` is a gov5 `Verify`: an RLP list of exactly a 20-byte and a
/// 48-byte string.
fn is_gov5_verify(item: &[u8]) -> bool {
    let mut buf = item;
    let Ok(header) = alloy_rlp::Header::decode(&mut buf) else { return false };
    if !header.list || header.payload_length != buf.len() {
        return false;
    }
    let mut take = |len: usize| {
        alloy_rlp::Header::decode(&mut buf).is_ok_and(|h| {
            let ok = !h.list && h.payload_length == len && buf.len() >= len;
            if ok {
                buf = &buf[len..];
            }
            ok
        })
    };
    take(20) && take(48) && buf.is_empty()
}

/// Every stage-H condition `block` violates.
fn binding_violations(block: &Block) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    let (header, parent) = (&block.header, &block.parent);
    if block_bytes(block) as u64 > block.max_block_bytes {
        out.insert("block_size");
    }
    if block.voted_hash.is_some_and(|voted| voted != header.hash_slow()) {
        out.insert("payload_header");
    }
    let extra = &header.extra_data;
    let extra_ok = extra.len() >= 4 + 8 + 96 && extra.len() <= 4096 && extra[..4] == *b"N42H";
    let form_ok = extra_ok
        && header.ommers_hash == B256::ZERO
        && header.difficulty.is_zero()
        && header.nonce.is_zero()
        && header.mix_hash == B256::ZERO
        && header.gas_limit == GAS_LIMIT
        && header.withdrawals_root.is_some()
        && header.parent_beacon_block_root.is_some()
        && header.requests_hash.is_some()
        && header.blob_gas_used == Some(0)
        && header.excess_blob_gas == Some(0)
        && header.block_access_list_hash.is_none()
        && header.slot_number == Some(header.number)
        && header.mobile_registry_root.is_some();
    if !form_ok {
        out.insert("header_form");
    }
    let base_fee = alloy_eips::calc_next_block_base_fee(
        parent.gas_used,
        parent.gas_limit,
        parent.base_fee,
        alloy_eips::eip1559::BaseFeeParams::ethereum(),
    );
    let on_grid = header.timestamp >= GENESIS_TIME && (header.timestamp - GENESIS_TIME) % INTERVAL_SECS == 0;
    if header.parent_hash != parent.hash
        || header.number != parent.number + 1
        || !on_grid
        || header.timestamp < parent.timestamp + INTERVAL_SECS
        || header.base_fee_per_gas != Some(base_fee)
    {
        out.insert("header_link");
    }
    if header.parent_beacon_block_root != Some(parent.committee_link) {
        out.insert("committee_evidence");
    }
    let executed = &parent.executed;
    if header.state_root != executed.state_root
        || header.receipts_root != executed.receipts_root
        || header.logs_bloom != executed.logs_bloom
        || header.gas_used != executed.gas_used
        || header.gas_used > parent.gas_limit
        || header.requests_hash != Some(executed.requests_hash)
    {
        out.insert("deferred_fields");
    }
    if header.transactions_root != tx_root(&block.txs) {
        out.insert("tx_root");
    }
    // The rewards the block pays are derived from the header (its coinbase,
    // then the faucet, `devBlockReward` each; whole gwei within u64 by the
    // genesis rules, AM12). `rewards_root`: the header's withdrawalsRoot
    // commits to that list. `rewards_body`: the body carries that list.
    let paid = expected_rewards(header.beneficiary);
    if header.withdrawals_root != Some(n42_h2_consensus::gov5_rewards_root(paid.iter().copied())) {
        out.insert("rewards_root");
    }
    if block.rewards != paid {
        out.insert("rewards_body");
    }
    if !block.verifiers.is_empty() {
        out.insert("body_verifiers");
    }
    // An entry that is not a gov5 `Verify` fails gov5's block decode, which
    // reports it as tx_decode (round 3).
    if block.verifiers.iter().any(|item| !is_gov5_verify(item)) {
        out.insert("tx_decode");
    }
    if block.slot5.is_some() {
        out.insert("body_zkproof");
    }
    out
}

/// A refusal: the check id and the block position it was found at (`None`
/// for a block-level check).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refusal {
    check: &'static str,
    index: Option<usize>,
}

fn refuse(check: &'static str, index: Option<usize>) -> Result<(), Refusal> {
    Err(Refusal { check, index })
}

/// The draft's rule, in its evaluation order (section "Evaluation order").
fn reference_check(block: &Block, state: &BTreeMap<Address, Account>) -> Result<(), Refusal> {
    binding_check(block)?;
    let header = &block.header;
    let raws = &block.txs;
    let version = version();

    // Stage 0: the envelope.
    let mut txs = Vec::with_capacity(raws.len());
    let mut senders = Vec::with_capacity(raws.len());
    for (index, raw) in raws.iter().enumerate() {
        let Ok(tx) = N42TxEnvelope::decode_2718_exact(raw) else { return refuse("tx_decode", Some(index)) };
        // Types 0, 1, 2 and 4; no blob transaction on a native chain (D4),
        // no 0x50 on Profile 1 (altSigTx is refused in its genesis).
        if tx.is_eip4844() || matches!(tx, N42TxEnvelope::AltSig(_)) {
            return refuse("tx_type", Some(index));
        }
        // A transaction without a chain id (pre-EIP-155 legacy) is refused
        // too: replayable across chains, and not every client's signer
        // admits it.
        if tx.chain_id() != Some(CHAIN_ID) {
            return refuse("chain_id", Some(index));
        }
        let Ok(sender) = tx.recover_signer() else { return refuse("signature", Some(index)) };
        txs.push(tx);
        senders.push(sender);
    }

    // Stage 1: each transaction alone.
    for (index, (tx, sender)) in txs.iter().zip(&senders).enumerate() {
        let cap = tx.max_fee_per_gas();
        if tx.max_priority_fee_per_gas().is_some_and(|tip| tip > cap) {
            return refuse("priority_fee_above_fee_cap", Some(index));
        }
        if cap < u128::from(header.base_fee_per_gas.unwrap_or_default()) {
            return refuse("fee_cap_below_base_fee", Some(index));
        }
        if tx.authorization_list().is_some_and(<[SignedAuthorization]>::is_empty) {
            return refuse("empty_authorization_list", Some(index));
        }
        if tx.kind().is_create() && tx.input().len() > version.max_initcode_size {
            return refuse("initcode_size", Some(index));
        }
        if tx.nonce() == u64::MAX {
            return refuse("nonce_max", Some(index));
        }
        let (intrinsic, floor) = intrinsic_and_floor(tx, *sender);
        if tx.gas_limit() < intrinsic {
            return refuse("intrinsic_gas", Some(index));
        }
        if tx.gas_limit() < floor {
            return refuse("floor_gas", Some(index));
        }
        if intrinsic.max(floor) > EXECUTION_GAS_CAP {
            return refuse("execution_gas_cap", Some(index));
        }
    }

    // Stage 2: the declared gas.
    let declared: u128 = txs.iter().map(|tx| u128::from(tx.gas_limit())).sum();
    if declared > u128::from(header.gas_limit) {
        return refuse("block_gas", None);
    }

    // Stage 3: no recovered authority is a sender.
    let sender_set: HashSet<Address> = senders.iter().copied().collect();
    for (index, tx) in txs.iter().enumerate() {
        for authorization in tx.authorization_list().unwrap_or_default() {
            if let Some(authority) = recovers(authorization)
                && sender_set.contains(&authority)
            {
                return refuse("authority_is_sender", Some(index));
            }
        }
    }

    // Stage 4: code and nonces against the parent state, in block order.
    let mut next_nonce: HashMap<Address, u64> = HashMap::new();
    for (index, (tx, sender)) in txs.iter().zip(&senders).enumerate() {
        let account = state.get(sender).cloned().unwrap_or_default();
        let expected = match next_nonce.get(sender) {
            Some(nonce) => *nonce,
            None => {
                if !account.code.is_empty() {
                    return refuse("sender_code", Some(index));
                }
                account.nonce
            }
        };
        if tx.nonce() != expected {
            return refuse("nonce", Some(index));
        }
        next_nonce.insert(*sender, expected + 1);
    }

    // Stage 5: each sender's worst case against its parent balance, no
    // credit from the block; the sender of the lowest first index decides.
    // Computed without wrap: a sum or product past 2^256 - 1 is `None`, which
    // no balance covers.
    let mut cost: Vec<(Address, usize, Option<U256>)> = Vec::new();
    for (index, (tx, sender)) in txs.iter().zip(&senders).enumerate() {
        let worst = worst_case(tx);
        match cost.iter_mut().find(|(held, _, _)| held == sender) {
            Some((_, _, total)) => *total = total.and_then(|total| worst.and_then(|worst| total.checked_add(worst))),
            None => cost.push((*sender, index, worst)),
        }
    }
    for (sender, first, total) in cost {
        let balance = state.get(&sender).map_or(U256::ZERO, |account| account.balance);
        if total.is_none_or(|total| total > balance) {
            return refuse("balance", Some(first));
        }
    }
    Ok(())
}

/// A transaction's worst-case cost, `None` past 2^256 - 1.
fn worst_case(tx: &N42TxEnvelope) -> Option<U256> {
    U256::from(tx.gas_limit())
        .checked_mul(U256::from(tx.max_fee_per_gas()))
        .and_then(|gas| gas.checked_add(tx.value()))
        .and_then(|sum| {
            U256::from(tx.blob_gas_used().unwrap_or(0))
                .checked_mul(U256::from(tx.max_fee_per_blob_gas().unwrap_or(0)))
                .and_then(|blob| sum.checked_add(blob))
        })
}

/// F3: the authority an authorization recovers to under EIP-7702's bounds
/// (y-parity 0 or 1, 0 < r < n, 0 < s <= n/2, ecrecover succeeds).
fn recovers(authorization: &SignedAuthorization) -> Option<Address> {
    let (r, s) = (authorization.r(), authorization.s());
    let bounded = authorization.y_parity() <= 1
        && !r.is_zero()
        && r < SECP256K1_N
        && !s.is_zero()
        && s <= SECP256K1_N >> 1;
    if !bounded {
        return None;
    }
    authorization.recover_authority().ok()
}

/// Every condition of the rule the block violates, whatever the order: the
/// ids a conforming check may report ("the outcome binds", section 3.3).
/// A transaction that fails stage 0 takes no part in the later stages (no
/// client evaluates a transaction it could not decode, type or recover);
/// every other condition is evaluated on its own.
fn violations(block: &Block, state: &BTreeMap<Address, Account>) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    let header = &block.header;
    // Stage H, each condition on its own.
    out.extend(binding_violations(block));

    let version = version();
    let mut txs = Vec::new();
    let mut senders = Vec::new();
    for raw in &block.txs {
        let Ok(tx) = N42TxEnvelope::decode_2718_exact(raw) else {
            out.insert("tx_decode");
            // A y-parity outside {0, 1}: tx_decode or signature.
            if parity_out_of_range(raw) {
                out.insert("signature");
            }
            // Id-only width differences (round 3 ruling): a chain id of 2^64
            // or more, or a legacy v alloy cannot read, may be reported as
            // tx_decode, chain_id or signature; a blob fee of 2^128 or more as
            // tx_decode or tx_type.
            if chain_id_unreadable(raw) {
                out.insert("chain_id");
                out.insert("signature");
            }
            if raw.first() == Some(&0x03) && typed_items(raw).is_some_and(|items| items.get(9).is_some_and(|fee| fee.len() > 16)) {
                out.insert("tx_type");
            }
            // An unknown type byte may be reported as either (ruling 2).
            if raw.first().is_some_and(|byte| *byte < 0x7f && ![0, 1, 2, 3, 4].contains(byte)) {
                out.insert("tx_type");
            }
            continue;
        };
        let mut passes = true;
        if tx.is_eip4844() || matches!(tx, N42TxEnvelope::AltSig(_)) {
            out.insert("tx_type");
            if matches!(tx, N42TxEnvelope::AltSig(_)) {
                // A client without the 0x50 codec cannot decode it.
                out.insert("tx_decode");
            }
            passes = false;
        }
        if tx.chain_id() != Some(CHAIN_ID) {
            out.insert("chain_id");
            passes = false;
        }
        let sender = tx.recover_signer();
        if sender.is_err() {
            out.insert("signature");
            passes = false;
        }
        if let (true, Ok(sender)) = (passes, sender) {
            txs.push(tx);
            senders.push(sender);
        }
    }
    for (tx, sender) in txs.iter().zip(&senders) {
        let cap = tx.max_fee_per_gas();
        if tx.max_priority_fee_per_gas().is_some_and(|tip| tip > cap) {
            out.insert("priority_fee_above_fee_cap");
        }
        if cap < u128::from(header.base_fee_per_gas.unwrap_or_default()) {
            out.insert("fee_cap_below_base_fee");
        }
        if tx.authorization_list().is_some_and(<[SignedAuthorization]>::is_empty) {
            out.insert("empty_authorization_list");
        }
        if tx.kind().is_create() && tx.input().len() > version.max_initcode_size {
            out.insert("initcode_size");
        }
        if tx.nonce() == u64::MAX {
            out.insert("nonce_max");
        }
        let (intrinsic, floor) = intrinsic_and_floor(tx, *sender);
        if tx.gas_limit() < intrinsic {
            out.insert("intrinsic_gas");
        }
        if tx.gas_limit() < floor {
            out.insert("floor_gas");
        }
        if intrinsic.max(floor) > EXECUTION_GAS_CAP {
            out.insert("execution_gas_cap");
        }
    }
    let declared: u128 = txs.iter().map(|tx| u128::from(tx.gas_limit())).sum();
    if declared > u128::from(header.gas_limit) {
        out.insert("block_gas");
    }
    let sender_set: HashSet<Address> = senders.iter().copied().collect();
    for tx in &txs {
        for authorization in tx.authorization_list().unwrap_or_default() {
            if recovers(authorization).is_some_and(|authority| sender_set.contains(&authority)) {
                out.insert("authority_is_sender");
            }
        }
    }
    let mut next_nonce: HashMap<Address, u64> = HashMap::new();
    for (tx, sender) in txs.iter().zip(&senders) {
        let account = state.get(sender).cloned().unwrap_or_default();
        let expected = *next_nonce.entry(*sender).or_insert_with(|| {
            if !account.code.is_empty() {
                out.insert("sender_code");
            }
            account.nonce
        });
        if tx.nonce() != expected {
            out.insert("nonce");
        }
        next_nonce.insert(*sender, expected.saturating_add(1));
    }
    let mut cost: BTreeMap<Address, Option<U256>> = BTreeMap::new();
    for (tx, sender) in txs.iter().zip(&senders) {
        let worst = worst_case(tx);
        let total = cost.entry(*sender).or_insert(Some(U256::ZERO));
        *total = total.and_then(|total| worst.and_then(|worst| total.checked_add(worst)));
    }
    for (sender, total) in cost {
        let balance = state.get(&sender).map_or(U256::ZERO, |account| account.balance);
        if total.is_none_or(|total| total > balance) {
            out.insert("balance");
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------

/// The IMPORT outcome of a block, derived from the draft's import rule (the
/// vote/import split), not from the vote rule's ids. Import is decided by
/// exactly: the binding stage, decode and width rules, the transaction type,
/// slot 5 / verifiers, the rewards rule, the deferred-field comparison, and
/// execution validity under P1 semantics. The includability rules proper
/// (unprotected legacy under `chain_id`, `block_gas` by declared limits,
/// `authority_is_sender`, `sender_code`, and parent-balance solvency) are vote
/// rules and take no part here. Returns the reason for a refusal.
///
/// Execution validity is modelled on the parent state, in block order, for
/// what the vectors exercise: a transaction's chain id (when it carries one),
/// signature and its own fields, the sender's nonce and code (empty or an
/// EIP-7702 delegation) as the block has left them, the running balance
/// against the transaction's worst case, the authorizations as EIP-7702
/// applies them, value credits (a transfer to a dead account halts without the
/// EIP-8037 new-account state gas), and the block's actual gas against its
/// limit. A transaction's actual gas is its intrinsic or floor gas, or all its
/// gas when it halts (no vector's execution consumes more).
fn import_refusal(block: &Block, state: &BTreeMap<Address, Account>) -> Option<String> {
    // The binding stage (it holds the rewards rule, slot 5, verifiers and
    // the deferred fields).
    if let Some(id) = binding_violations(block).into_iter().next() {
        return Some(format!("binding: {id}"));
    }
    let header = &block.header;
    let version = version();
    let mut txs = Vec::new();
    let mut senders = Vec::new();
    for raw in &block.txs {
        let Ok(tx) = N42TxEnvelope::decode_2718_exact(raw) else { return Some("decode".into()) };
        if tx.is_eip4844() || matches!(tx, N42TxEnvelope::AltSig(_)) {
            return Some("tx type".into());
        }
        // Execution refuses a chain id that is not the chain's; a transaction
        // without one (unprotected legacy) is a vote rule only.
        if tx.chain_id().is_some_and(|id| id != CHAIN_ID) {
            return Some("execution: chain id".into());
        }
        let Ok(sender) = tx.recover_signer() else { return Some("execution: signature".into()) };
        txs.push(tx);
        senders.push(sender);
    }
    let base_fee = u128::from(header.base_fee_per_gas.unwrap_or_default());
    // The parent state as a running state: (nonce, balance, code).
    let mut run: HashMap<Address, (u64, U256, Bytes)> =
        state.iter().map(|(who, account)| (*who, (account.nonce, account.balance, account.code.clone()))).collect();
    let delegation = |code: &Bytes| code.is_empty() || (code.len() == 23 && code[..3] == DELEGATION_PREFIX);
    let mut block_gas: u64 = 0;
    for (tx, sender) in txs.iter().zip(&senders) {
        let cap = tx.max_fee_per_gas();
        if tx.max_priority_fee_per_gas().is_some_and(|tip| tip > cap) || cap < base_fee {
            return Some("execution: fee".into());
        }
        if tx.authorization_list().is_some_and(<[SignedAuthorization]>::is_empty)
            || (tx.kind().is_create() && tx.input().len() > version.max_initcode_size)
            || tx.nonce() == u64::MAX
        {
            return Some("execution: transaction".into());
        }
        let (intrinsic, floor) = intrinsic_and_floor(tx, *sender);
        if tx.gas_limit() < intrinsic || tx.gas_limit() < floor || intrinsic.max(floor) > EXECUTION_GAS_CAP {
            return Some("execution: gas".into());
        }
        let (nonce, balance, code) = run.get(sender).cloned().unwrap_or_default();
        if !delegation(&code) {
            return Some("execution: sender has code".into());
        }
        if tx.nonce() != nonce {
            return Some("execution: nonce".into());
        }
        let Some(worst) = worst_case(tx) else { return Some("execution: cost overflow".into()) };
        if worst > balance {
            return Some("execution: balance".into());
        }
        // EIP-8037: a value transfer to a dead account, and an authorization
        // whose authority is dead, each cost new-account state gas beyond the
        // intrinsic gas. A transaction that cannot pay it halts: it uses all
        // its gas and delivers nothing (gov5's shapes 1 and 2).
        let dead = |run: &HashMap<Address, (u64, U256, Bytes)>, who: &Address| {
            run.get(who).is_none_or(|account| account.0 == 0 && account.1.is_zero() && account.2.is_empty())
        };
        let applies = |run: &HashMap<Address, (u64, U256, Bytes)>, authorization: &SignedAuthorization| {
            let authority = recovers(authorization)?;
            let chain_ok = authorization.chain_id == U256::ZERO || authorization.chain_id == U256::from(CHAIN_ID);
            let account = run.get(&authority).cloned().unwrap_or_default();
            (chain_ok && authorization.nonce != u64::MAX && delegation(&account.2) && account.0 == authorization.nonce)
                .then_some(authority)
        };
        let new_account = version.gas_params.new_account_state_gas();
        let mut extra = 0;
        if !tx.value().is_zero() && tx.to().is_some_and(|to| dead(&run, &to)) {
            extra += new_account;
        }
        for authorization in tx.authorization_list().unwrap_or_default() {
            if applies(&run, authorization).is_some_and(|authority| dead(&run, &authority)) {
                extra += new_account;
            }
        }
        let halted = tx.gas_limit() < intrinsic.max(floor) + extra;
        let used = if halted { tx.gas_limit() } else { intrinsic.max(floor) };
        block_gas = block_gas.saturating_add(used);
        if block_gas > header.gas_limit {
            return Some("execution: block gas used".into());
        }
        let price = cap.min(base_fee + tx.max_priority_fee_per_gas().unwrap_or(cap));
        let value = if halted { U256::ZERO } else { tx.value() };
        let spent = U256::from(used) * U256::from(price) + value;
        let entry = run.entry(*sender).or_default();
        entry.0 = nonce + 1;
        entry.1 = balance - spent;
        if halted {
            continue;
        }
        if let Some(to) = tx.to() {
            let credit = run.entry(to).or_default();
            credit.1 = credit.1.saturating_add(value);
        }
        // EIP-7702: each authorization applies when valid for the account as
        // the block has left it, and is skipped otherwise.
        for authorization in tx.authorization_list().unwrap_or_default() {
            let Some(authority) = applies(&run, authorization) else { continue };
            let account = run.entry(authority).or_default();
            account.0 += 1;
            account.2 = if authorization.address.is_zero() {
                Bytes::new()
            } else {
                let mut code = DELEGATION_PREFIX.to_vec();
                code.extend_from_slice(authorization.address.as_slice());
                code.into()
            };
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Vectors
// ---------------------------------------------------------------------------

struct Vector {
    name: &'static str,
    description: &'static str,
    state: BTreeMap<Address, Account>,
    block: Block,
    /// The expected result, written by hand: `None` accept, else the check id.
    expect: Option<&'static str>,
    /// A body too large to commit, written as a template the harness expands
    /// (`body.transactionTemplate`); `block.txs` holds the expansion.
    template: Option<Value>,
}

/// A parent state: `(label, nonce, balance)`; every account has no code.
fn state(accounts: &[(&str, u64, U256)]) -> BTreeMap<Address, Account> {
    accounts
        .iter()
        .map(|(label, nonce, balance)| (addr(label), Account { nonce: *nonce, balance: *balance, code: Bytes::new() }))
        .collect()
}

fn eth(n: u128) -> U256 {
    U256::from(n * ETH)
}

/// The worst-case cost of a default-priced transaction: `gas * 2 gwei + value`.
fn cost(gas: u64, value: u128) -> U256 {
    U256::from(u128::from(gas) * 2 * GWEI + value)
}

fn v(name: &'static str, description: &'static str, state: BTreeMap<Address, Account>, txs: Vec<Bytes>, expect: Option<&'static str>) -> Vector {
    Vector { name, description, state, block: block_of(txs), expect, template: None }
}

/// [`v`] with the consistent block changed by `mutate`.
fn vm(
    name: &'static str,
    description: &'static str,
    state: BTreeMap<Address, Account>,
    txs: Vec<Bytes>,
    mutate: impl FnOnce(&mut Block),
    expect: Option<&'static str>,
) -> Vector {
    let mut block = block_of(txs);
    mutate(&mut block);
    Vector { name, description, state, block, expect, template: None }
}

/// Accept-shaped vectors whose import outcome is open (draft section "Open: balance credits past 2^256 - 1"): a
/// balance credit past 2^256 - 1. evm2 saturates the credited balance
/// (`State::transfer`, `create_account`; upstream #1096, closed unmerged);
/// geth's `uint256.Add`, which gov5 uses, wraps. The parent states are
/// synthetic: the balances sum past 2^256 - 1, which no real issuance reaches,
/// so the vectors test the arithmetic, not a reachable history.
fn open_vectors() -> Vec<Vector> {
    let max = U256::MAX;
    let mut transfer_state = state(&[("alice", 0, eth(100))]);
    transfer_state.insert(addr("bob"), Account { nonce: 0, balance: max, code: Bytes::new() });
    let mut reward_state = state(&[]);
    reward_state.insert(proposer(), Account { nonce: 0, balance: max, code: Bytes::new() });
    vec![
        v(
            "open_transfer_to_max_balance",
            "OPEN: alice (100 ETH) sends bob 1 wei; bob holds 2^256 - 1 (a synthetic parent state: the balances sum past 2^256 - 1). evm2 saturates bob at 2^256 - 1, geth's uint256 add wraps him to 0",
            transfer_state,
            vec![tx1559("alice", T1559 { to: Some(addr("bob")), value: 1, ..Default::default() })],
            None,
        ),
        v(
            "open_reward_to_max_balance",
            "OPEN: an empty block whose coinbase (the proposer) holds 2^256 - 1 receives its devBlockReward as a P1 withdrawal (a synthetic parent state). evm2 saturates, geth's uint256 add wraps",
            reward_state,
            vec![],
            None,
        ),
    ]
}

#[allow(clippy::too_many_lines)]
fn vectors() -> Vec<Vector> {
    let rich = |labels: &[&str]| state(&labels.iter().map(|l| (*l, 0u64, eth(100))).collect::<Vec<_>>());
    let mut out = Vec::new();

    // --- accept baselines ---
    out.push(v("accept_empty_block", "no transactions", rich(&[]), vec![], None));
    out.push(v(
        "accept_one_transfer",
        "one funded 1559 transfer",
        rich(&["alice"]),
        vec![tx1559("alice", T1559::default())],
        None,
    ));
    out.push(v(
        "accept_legacy_eip155",
        "a type-0 transaction with chain id 1144 (EIP-155)",
        rich(&["alice"]),
        vec![tx_legacy("alice", 0, 21_000, 2 * GWEI)],
        None,
    ));

    // --- stage 0 ---
    out.push(v(
        "refuse_tx_decode",
        "a type-2 byte followed by an empty RLP list",
        rich(&["alice"]),
        vec![Bytes::from_static(&[0x02, 0xc0])],
        Some("tx_decode"),
    ));
    out.push(v(
        "refuse_tx_type_blob",
        "a type-3 blob transaction (invalid on a native chain, D4)",
        rich(&["alice"]),
        vec![tx4844("alice", 0)],
        Some("tx_type"),
    ));
    out.push(v(
        "refuse_tx_type_altsig",
        "a well-formed 0x50 transaction (chain 94); Profile 1 has no altSigTx, and the type check precedes the chain id",
        rich(&["alice"]),
        vec![altsig_tx()],
        Some("tx_type"),
    ));
    out.push(v(
        "refuse_signature_y_parity_2",
        "a type-2 transfer whose signature's y-parity is 2: a decoder that holds the parity as a bool refuses it (tx_decode), one that holds the byte refuses the signature",
        rich(&["alice"]),
        vec![tx1559_parity("alice", 2)],
        Some("tx_decode"),
    ));
    out.push(v(
        "refuse_tx_unknown_type_byte",
        "type byte 0x05 followed by a type-2 payload: no client decodes it; tx_decode or tx_type",
        rich(&["alice"]),
        vec![{
            let mut raw = tx1559("alice", T1559::default()).to_vec();
            raw[0] = 0x05;
            raw.into()
        }],
        Some("tx_decode"),
    ));
    out.push(v(
        "refuse_chain_id",
        "chain id 1143 on chain 1144",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { chain_id: 1143, ..Default::default() })],
        Some("chain_id"),
    ));
    out.push(v(
        "refuse_legacy_without_chain_id",
        "a pre-EIP-155 type-0 transaction (no chain id)",
        rich(&["alice"]),
        vec![tx_legacy_on("alice", 0, 21_000, 2 * GWEI, None)],
        Some("chain_id"),
    ));
    out.push(v(
        "refuse_signature_high_s",
        "the high-s twin of a valid signature (EIP-2)",
        rich(&["alice"]),
        vec![high_s(&tx1559("alice", T1559::default()))],
        Some("signature"),
    ));

    // --- stage 1 ---
    out.push(v(
        "accept_priority_fee_equal_fee_cap",
        "tip = fee cap",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { tip: 2 * GWEI, ..Default::default() })],
        None,
    ));
    out.push(v(
        "refuse_priority_fee_above_fee_cap",
        "tip = fee cap + 1",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { tip: 2 * GWEI + 1, ..Default::default() })],
        Some("priority_fee_above_fee_cap"),
    ));
    out.push(v(
        "accept_fee_cap_equal_base_fee",
        "fee cap = base fee",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { max_fee: GWEI, tip: 0, ..Default::default() })],
        None,
    ));
    out.push(v(
        "refuse_fee_cap_below_base_fee",
        "fee cap = base fee - 1",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { max_fee: GWEI - 1, tip: 0, ..Default::default() })],
        Some("fee_cap_below_base_fee"),
    ));
    out.push(v(
        "refuse_empty_authorization_list",
        "a set-code transaction with no authorization",
        rich(&["bob"]),
        vec![tx7702("bob", 0, 100_000, vec![])],
        Some("empty_authorization_list"),
    ));
    let max_initcode = version().max_initcode_size;
    let create = |size: usize| T1559 { to: None, value: 0, input: Bytes::from(vec![0u8; size]), ..Default::default() };
    let at_cap = create(max_initcode);
    let over_cap = create(max_initcode + 1);
    out.push(v(
        "accept_initcode_at_cap",
        "a creation with initcode of exactly the Amsterdam cap (EIP-7954, 131,072 bytes), gas = its required gas",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: required("alice", &at_cap), ..at_cap })],
        None,
    ));
    out.push(v(
        "refuse_initcode_over_cap",
        "a creation with initcode one byte over the cap, gas = its required gas",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: required("alice", &over_cap), ..over_cap })],
        Some("initcode_size"),
    ));
    out.push(v(
        "refuse_nonce_max",
        "a transaction with nonce 2^64-1 from an account at nonce 2^64-1 (EIP-2681)",
        state(&[("alice", u64::MAX, eth(100))]),
        vec![tx1559("alice", T1559 { nonce: u64::MAX, ..Default::default() })],
        Some("nonce_max"),
    ));
    // Intrinsic gas, EIP-2780 at Amsterdam: a transfer with value to another
    // account (12,000 + 3,000 + 6,000).
    let transfer = T1559::default();
    let need = required("alice", &transfer);
    out.push(v(
        "accept_intrinsic_transfer_exact",
        "a value transfer to another account with gas = its intrinsic gas (EIP-2780: 21,000)",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need, ..transfer.clone() })],
        None,
    ));
    out.push(v(
        "refuse_intrinsic_transfer_short",
        "the same with gas = intrinsic - 1",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need - 1, ..transfer })],
        Some("intrinsic_gas"),
    ));
    let self_transfer = T1559 { to: Some(addr("alice")), value: 0, ..Default::default() };
    let need = required("alice", &self_transfer);
    out.push(v(
        "accept_intrinsic_self_transfer_exact",
        "a zero-value self-transfer with gas = its intrinsic gas (EIP-2780: 12,000)",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need, ..self_transfer.clone() })],
        None,
    ));
    out.push(v(
        "refuse_intrinsic_self_transfer_short",
        "the same with gas = intrinsic - 1",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need - 1, ..self_transfer })],
        Some("intrinsic_gas"),
    ));
    let calldata = T1559 { value: 0, input: Bytes::from(vec![0xab; 256]), ..Default::default() };
    let need = required("alice", &calldata);
    out.push(v(
        "accept_floor_gas_exact",
        "256 non-zero calldata bytes, whose EIP-7623/7976 floor exceeds the intrinsic gas; gas = floor",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need, ..calldata.clone() })],
        None,
    ));
    out.push(v(
        "refuse_floor_gas_short",
        "the same with gas = floor - 1 (above the intrinsic gas without the floor)",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need - 1, ..calldata })],
        Some("floor_gas"),
    ));
    let listed = T1559 {
        access_list: AccessList(vec![AccessListItem { address: addr("erin"), storage_keys: vec![B256::ZERO] }]),
        ..Default::default()
    };
    let need = required("alice", &listed);
    out.push(v(
        "accept_intrinsic_access_list_exact",
        "a transfer with one access-list address and one key (EIP-8038 and EIP-7981 prices), gas = intrinsic",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need, ..listed.clone() })],
        None,
    ));
    out.push(v(
        "refuse_intrinsic_access_list_short",
        "the same with gas = intrinsic - 1",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: need - 1, ..listed })],
        Some("intrinsic_gas"),
    ));
    let need = required_gas(&tx7702("bob", 0, 0, vec![auth("carol", 0)]), addr("bob"));
    out.push(v(
        "accept_intrinsic_authorization_exact",
        "a set-code transaction of bob with one authorization by carol (not a sender), gas = intrinsic (per authorization 7,816 at Amsterdam)",
        rich(&["bob", "carol"]),
        vec![tx7702("bob", 0, need, vec![auth("carol", 0)])],
        None,
    ));
    out.push(v(
        "refuse_intrinsic_authorization_short",
        "the same with gas = intrinsic - 1",
        rich(&["bob", "carol"]),
        vec![tx7702("bob", 0, need - 1, vec![auth("carol", 0)])],
        Some("intrinsic_gas"),
    ));
    // The execution-gas cap: the largest calldata whose floor fits 2^24, and
    // one byte more.
    let fits = |bytes: usize| required("alice", &T1559 { value: 0, input: Bytes::from(vec![0xab; bytes]), ..Default::default() }) <= EXECUTION_GAS_CAP;
    let (mut lo, mut hi) = (0usize, 4 << 20);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let at = T1559 { value: 0, input: Bytes::from(vec![0xab; lo]), ..Default::default() };
    let over = T1559 { value: 0, input: Bytes::from(vec![0xab; hi]), ..Default::default() };
    out.push(v(
        "accept_execution_gas_at_cap",
        "the largest non-zero calldata whose floor gas is at most 2^24, gas = floor",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: required("alice", &at), ..at })],
        None,
    ));
    out.push(v(
        "refuse_execution_gas_over_cap",
        "one calldata byte more: the floor gas exceeds 2^24 (EIP-8037's regular-gas cap), gas = floor",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: required("alice", &over), ..over })],
        Some("execution_gas_cap"),
    ));

    // --- stage 2: declared gas ---
    let big = |gases: &[u64]| -> Vec<Bytes> {
        gases
            .iter()
            .enumerate()
            .map(|(nonce, gas)| tx1559("alice", T1559 { nonce: nonce as u64, gas: *gas, ..Default::default() }))
            .collect()
    };
    out.push(v(
        "accept_block_gas_at_limit",
        "three transfers of 160,000,000 gas: the sum is exactly the 480,000,000 limit",
        rich(&["alice"]),
        big(&[160_000_000; 3]),
        None,
    ));
    out.push(v(
        "refuse_block_gas_over_by_one",
        "the same with the last at 160,000,001",
        rich(&["alice"]),
        big(&[160_000_000, 160_000_000, 160_000_001]),
        Some("block_gas"),
    ));
    out.push(v(
        "refuse_three_170m_transfers",
        "three transfers of 170,000,000 gas (510,000,000 declared); each alone is valid on Profile 1 (EIP-8037's total cap is 2^32-1)",
        rich(&["alice"]),
        big(&[170_000_000; 3]),
        Some("block_gas"),
    ));
    out.push(v(
        "accept_two_170m_one_140m",
        "170,000,000 + 170,000,000 + 140,000,000 = the limit",
        rich(&["alice"]),
        big(&[170_000_000, 170_000_000, 140_000_000]),
        None,
    ));

    // --- stage 3: authorities ---
    out.push(v(
        "accept_relayed_authorization",
        "bob relays carol's authorization; carol sends nothing",
        rich(&["bob", "carol"]),
        vec![tx7702("bob", 0, 100_000, vec![auth("carol", 0)])],
        None,
    ));
    out.push(v(
        "refuse_authority_then_sender",
        "tx0: bob relays alice's authorization at alice's parent nonce; tx1: alice at her parent nonce. Execution: tx0 bumps alice's nonce, tx1 fails",
        rich(&["alice", "bob"]),
        vec![tx7702("bob", 0, 100_000, vec![auth("alice", 0)]), tx1559("alice", T1559::default())],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "refuse_sender_then_authority",
        "tx0: alice at her parent nonce; tx1: bob relays alice's authorization at alice's parent nonce (execution would skip it, the rule refuses the block)",
        rich(&["alice", "bob"]),
        vec![tx1559("alice", T1559::default()), tx7702("bob", 0, 100_000, vec![auth("alice", 0)])],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "refuse_sender_then_authority_next_nonce",
        "tx0: alice at nonce 0; tx1: bob relays alice's authorization at nonce 1, which execution applies (alice is delegated after her own transaction)",
        rich(&["alice", "bob"]),
        vec![tx1559("alice", T1559::default()), tx7702("bob", 0, 100_000, vec![auth("alice", 1)])],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "refuse_self_sponsored_authorization",
        "bob's set-code transaction carries bob's own authorization (nonce + 1), then bob's next transaction: execution bumps bob's nonce twice",
        rich(&["bob"]),
        vec![tx7702("bob", 0, 100_000, vec![auth("bob", 1)]), tx1559("bob", T1559 { nonce: 1, ..Default::default() })],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "refuse_self_sponsored_authorization_alone",
        "bob's one set-code transaction carries bob's own authorization: refused too (Profile 1 sets a delegation only by relay)",
        rich(&["bob"]),
        vec![tx7702("bob", 0, 100_000, vec![auth("bob", 1)])],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "accept_unrecoverable_authorization_ignored",
        "bob relays an authorization whose signature recovers nothing (r = 0); alice sends. Execution skips it, so the rule ignores it",
        rich(&["alice", "bob"]),
        vec![tx7702("bob", 0, 100_000, vec![unrecoverable_auth()]), tx1559("alice", T1559::default())],
        None,
    ));

    // --- stage 4: code and nonces ---
    let with_code = |label: &str, code: Bytes| {
        let mut s = rich(&["alice", "bob"]);
        s.insert(addr(label), Account { nonce: 0, balance: eth(100), code });
        s
    };
    out.push(v(
        "refuse_sender_with_code",
        "alice's parent-state code is PUSH0 STOP (0x5f00)",
        with_code("alice", Bytes::from_static(&[0x5f, 0x00])),
        vec![tx1559("alice", T1559::default())],
        Some("sender_code"),
    ));
    let mut designator = DELEGATION_PREFIX.to_vec();
    designator.extend_from_slice(addr("delegate").as_slice());
    out.push(v(
        "refuse_delegated_sender",
        "alice's parent-state code is an EIP-7702 delegation designator (0xef0100 ‖ delegate)",
        with_code("alice", Bytes::from(designator.clone())),
        vec![tx1559("alice", T1559::default())],
        Some("sender_code"),
    ));
    out.push(v(
        "refuse_delegated_sender_second",
        "bob sends first; alice, delegated, sends second",
        with_code("alice", Bytes::from(designator)),
        vec![tx1559("bob", T1559::default()), tx1559("alice", T1559::default())],
        Some("sender_code"),
    ));
    let at5 = state(&[("alice", 5, eth(100)), ("bob", 0, eth(100))]);
    let a = |nonce: u64| tx1559("alice", T1559 { nonce, ..Default::default() });
    let b = |nonce: u64| tx1559("bob", T1559 { nonce, ..Default::default() });
    out.push(v("accept_nonces_contiguous", "alice at 5 sends 5, 6, 7", at5.clone(), vec![a(5), a(6), a(7)], None));
    out.push(v("accept_nonces_interleaved", "alice 5, bob 0, alice 6", at5.clone(), vec![a(5), b(0), a(6)], None));
    out.push(v("refuse_nonce_gap_first", "alice at 5 sends 6", at5.clone(), vec![a(6)], Some("nonce")));
    out.push(v("refuse_nonce_too_low", "alice at 5 sends 4", at5.clone(), vec![a(4)], Some("nonce")));
    out.push(v("refuse_nonce_duplicate", "alice at 5 sends 5, 5", at5.clone(), vec![a(5), a(5)], Some("nonce")));
    out.push(v("refuse_nonce_gap_later", "alice 5, bob 0, alice 7", at5.clone(), vec![a(5), b(0), a(7)], Some("nonce")));
    out.push(v(
        "refuse_nonce_unknown_sender",
        "frank, absent from the state (nonce 0, balance 0), sends nonce 1",
        at5,
        vec![tx1559("frank", T1559 { nonce: 1, ..Default::default() })],
        Some("nonce"),
    ));

    // --- stage 5: balance ---
    let one = cost(21_000, 1);
    out.push(v(
        "accept_balance_exact",
        "alice's balance is exactly gas * fee cap + value",
        state(&[("alice", 0, one)]),
        vec![tx1559("alice", T1559::default())],
        None,
    ));
    out.push(v(
        "refuse_balance_one_wei_short",
        "one wei less",
        state(&[("alice", 0, one - U256::from(1))]),
        vec![tx1559("alice", T1559::default())],
        Some("balance"),
    ));
    out.push(v(
        "accept_balance_two_transactions_exact",
        "two transactions whose summed worst case is exactly the balance",
        state(&[("alice", 0, one + one)]),
        vec![a(0), a(1)],
        None,
    ));
    out.push(v(
        "refuse_balance_two_transactions_one_wei_short",
        "one wei less",
        state(&[("alice", 0, one + one - U256::from(1))]),
        vec![a(0), a(1)],
        Some("balance"),
    ));
    out.push(v(
        "accept_balance_worst_case_at_fee_cap",
        "the worst case is at the fee cap (10 gwei), not the effective price (base fee + tip = 2 gwei)",
        state(&[("alice", 0, U256::from(21_000u128 * 10 * GWEI + 1))]),
        vec![tx1559("alice", T1559 { max_fee: 10 * GWEI, ..Default::default() })],
        None,
    ));
    out.push(v(
        "refuse_balance_worst_case_at_fee_cap",
        "one wei less than gas * fee cap + value, though gas * effective price + value is covered",
        state(&[("alice", 0, U256::from(21_000u128 * 10 * GWEI))]),
        vec![tx1559("alice", T1559 { max_fee: 10 * GWEI, ..Default::default() })],
        Some("balance"),
    ));
    out.push(v(
        "refuse_fund_then_spend",
        "tx0: alice pays carol 1 ETH; tx1: carol (parent balance 0) spends from it. No in-block credit",
        state(&[("alice", 0, eth(100)), ("carol", 0, U256::ZERO)]),
        vec![
            tx1559("alice", T1559 { to: Some(addr("carol")), value: ETH, ..Default::default() }),
            tx1559("carol", T1559 { value: ETH / 2, ..Default::default() }),
        ],
        Some("balance"),
    ));
    out.push(v(
        "refuse_fund_then_spend_partial",
        "carol holds half her worst case at the parent; alice's earlier payment would cover the rest",
        state(&[("alice", 0, eth(100)), ("carol", 0, cost(21_000, ETH) / U256::from(2))]),
        vec![
            tx1559("alice", T1559 { to: Some(addr("carol")), value: ETH, ..Default::default() }),
            tx1559("carol", T1559 { value: ETH, ..Default::default() }),
        ],
        Some("balance"),
    ));
    out.push(v(
        "accept_spend_then_receive",
        "carol spends what she holds, then alice pays her: credits after are irrelevant",
        state(&[("alice", 0, eth(100)), ("carol", 0, cost(21_000, 1))]),
        vec![
            tx1559("carol", T1559::default()),
            tx1559("alice", T1559 { to: Some(addr("carol")), value: ETH, ..Default::default() }),
        ],
        None,
    ));

    // --- Stage H: the header and its binding to the body ---
    let one = || vec![tx1559("alice", T1559::default())];
    let two = || vec![tx1559("alice", T1559::default()), tx1559("bob", T1559::default())];
    let ab = || rich(&["alice", "bob"]);
    out.push(v("accept_binding_consistent", "the baseline block of two transfers: every header field as the rule expects", ab(), two(), None));
    out.push(v("accept_binding_empty_block", "no transactions: the transactions root is the empty trie root", ab(), vec![], None));
    // block_size
    out.push(vm(
        "accept_block_size_at_cap",
        "maxBlockBytes set to the block's own size (a small cap keeps the file small; the rule is the same at 64 MiB)",
        ab(),
        two(),
        |b| b.max_block_bytes = block_bytes(b) as u64,
        None,
    ));
    out.push(vm(
        "refuse_block_size_one_over",
        "maxBlockBytes one byte under the block's size",
        ab(),
        two(),
        |b| b.max_block_bytes = block_bytes(b) as u64 - 1,
        Some("block_size"),
    ));
    // header_form
    let forms: [(&'static str, &'static str, fn(&mut Block)); 11] = [
        ("refuse_header_form_ommers_hash_empty_list", "ommersHash is the empty-list hash, not zero (B3)", |b| {
            b.header.inner.ommers_hash = alloy_consensus::EMPTY_OMMER_ROOT_HASH;
        }),
        ("refuse_header_form_difficulty", "difficulty 1 (B3)", |b| b.header.inner.difficulty = U256::from(1)),
        ("refuse_header_form_gas_limit", "gasLimit 480,000,001 (A23)", |b| b.header.inner.gas_limit = GAS_LIMIT + 1),
        ("refuse_header_form_blob_gas_used", "blobGasUsed 131072 (B9)", |b| b.header.inner.blob_gas_used = Some(131_072)),
        ("refuse_header_form_excess_blob_gas", "excessBlobGas 1 (B9)", |b| b.header.inner.excess_blob_gas = Some(1)),
        ("refuse_header_form_access_list_hash", "element 22 present (B12)", |b| {
            b.header.inner.block_access_list_hash = Some(label_hash("bal"));
        }),
        ("refuse_header_form_slot_number", "slotNumber 3 at number 2 (B10)", |b| b.header.inner.slot_number = Some(NUMBER + 1)),
        ("refuse_header_form_no_registry_root", "mobileRegistryRoot absent (B11)", |b| b.header.mobile_registry_root = None),
        ("refuse_header_form_no_requests_hash", "requestsHash absent (B8)", |b| b.header.inner.requests_hash = None),
        ("refuse_header_form_no_withdrawals_root", "withdrawalsRoot absent (B6)", |b| b.header.inner.withdrawals_root = None),
        ("refuse_header_form_legacy_extra", "extra data without the 96-byte seal (B1)", |b| {
            b.header.inner.extra_data = Bytes::from([&b"N42H"[..], &NUMBER.to_le_bytes()].concat());
        }),
    ];
    for (name, description, mutate) in forms {
        out.push(vm(name, description, ab(), one(), mutate, Some("header_form")));
    }
    // header_link
    let links: [(&'static str, &'static str, fn(&mut Block)); 5] = [
        ("refuse_header_link_parent_hash", "parentHash is not the parent's hash", |b| b.header.inner.parent_hash = label_hash("other-parent")),
        ("refuse_header_link_number", "number 3 over a parent at 1 (slotNumber follows)", |b| {
            b.header.inner.number = NUMBER + 1;
            b.header.inner.slot_number = Some(NUMBER + 1);
        }),
        ("refuse_header_link_timestamp_same_slot", "timestamp equal to the parent's (B4: at least one interval later)", |b| {
            b.header.inner.timestamp = b.parent.timestamp;
        }),
        ("refuse_header_link_timestamp_off_grid", "timestamp one second past the slot boundary (B4)", |b| b.header.inner.timestamp += 1),
        ("refuse_header_link_base_fee", "base fee 2 gwei where EIP-1559 from the parent gives 1 gwei (B14)", |b| {
            b.header.inner.base_fee_per_gas = Some(2 * BASE_FEE);
        }),
    ];
    for (name, description, mutate) in links {
        out.push(vm(name, description, ab(), one(), mutate, Some("header_link")));
    }
    // payload_header: the header the body arrives with is not the one voted
    out.push(vm(
        "refuse_payload_header",
        "the proposal names another block hash than the header's (keccak256 of its RLP): the header rebuilt from the payload is not the block voted on",
        ab(),
        one(),
        |b| b.voted_hash = Some(label_hash("other-block")),
        Some("payload_header"),
    ));
    // committee_evidence
    out.push(vm(
        "refuse_committee_evidence",
        "parentBeaconRoot is not the parent's committee link (B5)",
        ab(),
        one(),
        |b| b.header.inner.parent_beacon_block_root = Some(label_hash("other-committee-link")),
        Some("committee_evidence"),
    ));
    // deferred_fields
    let deferred: [(&'static str, &'static str, fn(&mut Block)); 5] = [
        ("refuse_deferred_state_root", "stateRoot is not the parent's post-state root", |b| b.header.inner.state_root = label_hash("other-state-root")),
        ("refuse_deferred_receipts_root", "receiptsRoot is not the parent's", |b| b.header.inner.receipts_root = label_hash("other-receipts-root")),
        ("refuse_deferred_logs_bloom", "logsBloom is not the parent's", |b| b.header.inner.logs_bloom = Bloom::repeat_byte(0x01)),
        ("refuse_deferred_gas_used", "gasUsed is not the parent's", |b| b.header.inner.gas_used += 1),
        ("refuse_deferred_requests_hash", "requestsHash is not the parent's execution's (AM25)", |b| {
            b.header.inner.requests_hash = Some(label_hash("other-requests-hash"));
        }),
    ];
    for (name, description, mutate) in deferred {
        out.push(vm(name, description, ab(), one(), mutate, Some("deferred_fields")));
    }
    // tx_root
    let tx_roots: [(&'static str, &'static str, fn(&mut Block)); 4] = [
        ("refuse_tx_root_dropped_tx", "the header commits to two transfers, the body carries the first", |b| {
            b.txs.truncate(1);
        }),
        ("refuse_tx_root_added_tx", "the header commits to two transfers, the body adds a third", |b| {
            b.txs.push(tx1559("alice", T1559 { nonce: 1, ..Default::default() }));
        }),
        ("refuse_tx_root_reordered", "the body carries the two transfers in the other order", |b| b.txs.swap(0, 1)),
        ("refuse_tx_root_swapped_body", "a passing body under a header that commits to a different one: the header is the two transfers', the body is carol's", |b| {
            b.txs = vec![tx1559("carol", T1559::default())];
        }),
    ];
    for (name, description, mutate) in tx_roots {
        out.push(vm(name, description, rich(&["alice", "bob", "carol"]), two(), mutate, Some("tx_root")));
    }
    // rewards_root (the header's commitment) and rewards_body (the body's
    // list), both against the rewards the block pays.
    let rewards: [(&'static str, &'static str, fn(&mut Block), &'static str); 10] = [
        ("refuse_rewards_root_header_only", "the header's withdrawalsRoot is another hash; the body's list is the one paid", |b| {
            b.header.inner.withdrawals_root = Some(label_hash("other-rewards-root"));
        }, "rewards_root"),
        ("refuse_rewards_body_amount", "the body's coinbase reward is 2 ETH; the header commits to the list paid", |b| b.rewards[0].1 = U256::from(2 * DEV_BLOCK_REWARD), "rewards_body"),
        ("refuse_rewards_body_dropped", "the body carries no rewards; the header commits to the list paid", |b| b.rewards.clear(), "rewards_body"),
        ("refuse_rewards_body_added", "the body adds a reward to bob; the header commits to the list paid", |b| b.rewards.push((addr("bob"), U256::from(DEV_BLOCK_REWARD))), "rewards_body"),
        ("refuse_rewards_root_minted", "the coinbase's reward is 1,000 ETH and the header commits to that list: consistent with each other, but not what the block pays (a leader minting)", |b| {
            b.rewards[0].1 = U256::from(1000 * DEV_BLOCK_REWARD);
            b.header.inner.withdrawals_root = Some(n42_h2_consensus::gov5_rewards_root(b.rewards.iter().copied()));
        }, "rewards_root"),
        ("refuse_rewards_root_order", "the coinbase's and the faucet's rewards in the other order, the root following them", |b| {
            b.rewards.swap(0, 1);
            b.header.inner.withdrawals_root = Some(n42_h2_consensus::gov5_rewards_root(b.rewards.iter().copied()));
        }, "rewards_root"),
        ("refuse_rewards_root_none_paid", "an empty rewards list under keccak256(\"\"), consistent with itself, where the block pays 1 ETH to its coinbase and to the faucet (B6)", |b| {
            b.rewards.clear();
            b.header.inner.withdrawals_root = Some(keccak256([]));
        }, "rewards_root"),
        ("refuse_rewards_root_empty_trie_spelling", "no rewards under the empty trie root (profile 1 has one spelling, keccak256(\"\"), B6)", |b| {
            b.rewards.clear();
            b.header.inner.withdrawals_root = Some(alloy_consensus::EMPTY_ROOT_HASH);
        }, "rewards_root"),
        ("refuse_rewards_root_not_whole_gwei", "the coinbase's reward 1 ETH + 1 wei, the root following it: not paid, and no withdrawal can pay it", |b| {
            b.rewards[0].1 = U256::from(DEV_BLOCK_REWARD + 1);
            b.header.inner.withdrawals_root = Some(n42_h2_consensus::gov5_rewards_root(b.rewards.iter().copied()));
        }, "rewards_root"),
        ("refuse_rewards_root_over_u64_gwei", "the coinbase's reward 2^64 gwei, the root following it: past a withdrawal's u64 amount", |b| {
            b.rewards[0].1 = U256::from(u64::MAX) * U256::from(GWEI) + U256::from(GWEI);
            b.header.inner.withdrawals_root = Some(n42_h2_consensus::gov5_rewards_root(b.rewards.iter().copied()));
        }, "rewards_root"),
    ];
    for (name, description, mutate, id) in rewards {
        out.push(vm(name, description, ab(), one(), mutate, Some(id)));
    }
    // No transaction-count bound: gas and bytes bound a block (B16).
    {
        let (txs, template) = templated("alice", 22_858, T1559 { to: Some(addr("alice")), gas: 12_000, value: 0, ..Default::default() });
        let mut vector = v(
            "accept_more_transactions_than_gas_limit_over_21000",
            "22,858 self-transfers of 12,000 gas (EIP-2780): 274,296,000 gas, one more transaction than 480,000,000 / 21,000; no count bound applies (B16); the body is body.transactionTemplate, expanded by the harness",
            state(&[("alice", 0, eth(100))]),
            txs,
            None,
        );
        vector.template = Some(template);
        out.push(vector);
    }

    // body_verifiers MUST be empty and the fifth slot (body_zkproof) MUST be
    // absent on profile 1, an explicit empty encoding included.
    out.push(vm(
        "refuse_body_verifiers",
        "the body's verifiers list carries one 48-byte string (a BLS public key's length, not a gov5 Verify, so gov5's decode fails: tx_decode is in the set); no header field binds it",
        ab(),
        one(),
        |b| b.verifiers = vec![rlp_string(&[0x11u8; 48]).into()],
        Some("body_verifiers"),
    ));
    out.push(vm(
        "refuse_body_verifiers_well_formed",
        "the body's verifiers list carries one well-formed gov5 Verify, [erin's address, the BLS12-381 G1 generator (a valid public key)]: decodable, but non-empty",
        ab(),
        one(),
        |b| b.verifiers = vec![rlp_list(&[rlp_string(addr("erin").as_slice()), rlp_string(&BLS_G1_GENERATOR)]).into()],
        Some("body_verifiers"),
    ));
    out.push(vm(
        "refuse_body_zkproof",
        "the body carries a fifth element, a 4-byte string (gov5's zkproof slot); no header field binds it",
        ab(),
        one(),
        |b| b.slot5 = Some(Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef])),
        Some("body_zkproof"),
    ));
    out.push(vm(
        "refuse_body_zkproof_explicit_empty",
        "the body carries a fifth element encoded as the empty string 0x80; the slot must be absent, so the body bytes are unique",
        ab(),
        one(),
        |b| b.slot5 = Some(Bytes::new()),
        Some("body_zkproof"),
    ));

    // Stage H before stage 0, and the header before the body.
    out.push(vm(
        "order_binding_before_envelope",
        "the body differs from the header's commitment and its transaction carries the wrong chain id: tx_root",
        ab(),
        one(),
        |b| b.txs = vec![tx1559("alice", T1559 { chain_id: CHAIN_ID + 1, ..Default::default() })],
        Some("tx_root"),
    ));
    out.push(vm(
        "order_header_before_body",
        "a wrong parent hash and a dropped transaction: header_link",
        ab(),
        two(),
        |b| {
            b.header.inner.parent_hash = label_hash("other-parent");
            b.txs.truncate(1);
        },
        Some("header_link"),
    ));

    // --- F3: what "recovers" means for an authorization (EIP-7702 bounds) ---
    out.push(v(
        "accept_high_s_authorization_of_a_sender",
        "bob relays alice's authorization with the high-s twin of its signature (plain ECDSA recovers alice); alice sends. The tuple does not recover under EIP-7702's bounds, execution skips it, so the block is ACCEPTED",
        rich(&["alice", "bob"]),
        vec![tx7702("bob", 0, 100_000, vec![high_s_auth("alice", 0)]), tx1559("alice", T1559::default())],
        None,
    ));
    out.push(v(
        "accept_parity_2_authorization_of_a_sender",
        "bob relays alice's authorization with y-parity 2; alice sends. Not recoverable, ignored: accepted",
        rich(&["alice", "bob"]),
        vec![tx7702("bob", 0, 100_000, vec![parity2_auth("alice", 0)]), tx1559("alice", T1559::default())],
        None,
    ));
    out.push(v(
        "accept_r_zero_authorization",
        "bob relays a tuple with r = 0 (and s = 1); alice sends. Not recoverable, ignored: accepted",
        rich(&["alice", "bob"]),
        vec![tx7702("bob", 0, 100_000, vec![unrecoverable_auth()]), tx1559("alice", T1559::default())],
        None,
    ));

    // --- arithmetic: no wrap ---
    out.push(v(
        "refuse_balance_value_overflow",
        "value 2^256 - 1 plus gas at the fee cap: the worst case exceeds 2^256 - 1, so no balance covers it (balance 2^256 - 1)",
        state(&[("alice", 0, U256::MAX)]),
        vec![tx1559("alice", T1559 { big_value: Some(U256::MAX), ..Default::default() })],
        Some("balance"),
    ));
    out.push(v(
        "refuse_balance_sum_overflow",
        "two transactions of value 2^255 each: their sum is 2^256 (balance 2^256 - 1)",
        state(&[("alice", 0, U256::MAX)]),
        vec![
            tx1559("alice", T1559 { big_value: Some(U256::from(1) << 255), ..Default::default() }),
            tx1559("alice", T1559 { nonce: 1, big_value: Some(U256::from(1) << 255), ..Default::default() }),
        ],
        Some("balance"),
    ));
    out.push(v(
        "accept_balance_max_fee_u128_max",
        "fee cap 2^128 - 1 (the widest any client decodes), gas 21,000, a balance that covers exactly gas * fee cap + value",
        state(&[("alice", 0, U256::from(21_000u64) * U256::from(u128::MAX) + U256::from(1))]),
        vec![tx1559("alice", T1559 { max_fee: u128::MAX, ..Default::default() })],
        None,
    ));
    out.push(v(
        "refuse_balance_max_fee_u128_max",
        "the same, one wei short",
        state(&[("alice", 0, U256::from(21_000u64) * U256::from(u128::MAX))]),
        vec![tx1559("alice", T1559 { max_fee: u128::MAX, ..Default::default() })],
        Some("balance"),
    ));
    out.push(v(
        "refuse_tx_decode_fee_wider_than_128_bits",
        "fee cap 2^128 (hand-encoded): wider than the 128 bits a fee field may hold, refused as tx_decode",
        state(&[("alice", 0, U256::MAX)]),
        vec![tx1559_wide_fee("alice", U256::from(1) << 128)],
        Some("tx_decode"),
    ));
    out.push(v(
        "refuse_tx_decode_fee_near_2_256_over_gas",
        "fee cap floor((2^256 - 1) / 21,000), hand-encoded as the 2^256 / gasLimit case: refused as tx_decode (fee wider than 128 bits) before any product is formed",
        state(&[("alice", 0, U256::MAX)]),
        vec![tx1559_wide_fee("alice", U256::MAX / U256::from(21_000u64))],
        Some("tx_decode"),
    ));

    // --- integer widths (round 3): every field's maximum decodes, one more
    // is refused as tx_decode; section 3.2, "Integer widths" ---
    let wide = |field: usize, item: Vec<u8>| {
        let mut items = items_1559(21_000);
        items[field] = item;
        raw_typed("alice", 0x02, &items)
    };
    let tx_widths: [(&str, &str, usize, usize, Option<&str>); 6] = [
        ("nonce", "nonce", 1, 64, Some("nonce_max")),
        ("gas", "gasLimit", 4, 64, Some("block_gas")),
        ("chain_id", "chainId", 0, 64, Some("chain_id")),
        ("value", "value", 6, 256, Some("balance")),
        ("tip", "maxPriorityFeePerGas", 2, 128, Some("balance")),
        ("fee", "maxFeePerGas", 3, 128, Some("balance")),
    ];
    for (name, field, index, bits, at_max) in tx_widths {
        let max_name: &'static str = Box::leak(format!("width_{name}_max").into_boxed_str());
        let max_desc: &'static str = Box::leak(
            format!("type 2, {field} = 2^{bits} - 1 (hand-encoded): the widest value the field holds decodes; the check that refuses it, if any, is not tx_decode").into_boxed_str(),
        );
        let over_name: &'static str = Box::leak(format!("width_{name}_over").into_boxed_str());
        let over_desc: &'static str =
            Box::leak(format!("type 2, {field} = 2^{bits} (hand-encoded): one bit wider than the field, refused as tx_decode").into_boxed_str());
        // A tip at its maximum needs a fee cap at least as large.
        let max_tx = if name == "tip" {
            let mut items = items_1559(21_000);
            items[2] = scalar_max(bits);
            items[3] = scalar_max(bits);
            raw_typed("alice", 0x02, &items)
        } else {
            wide(index, scalar_max(bits))
        };
        out.push(v(max_name, max_desc, state(&[("alice", 0, eth(100))]), vec![max_tx], at_max));
        out.push(v(over_name, over_desc, state(&[("alice", 0, eth(100))]), vec![wide(index, scalar_over(bits))], Some("tx_decode")));
    }
    let price = |item: Vec<u8>| {
        let items = vec![
            rlp_of(CHAIN_ID),
            rlp_of(0u64),
            item,
            rlp_of(21_000u64),
            rlp_of(addr("dave")),
            rlp_of(U256::from(1)),
            rlp_of(Bytes::new()),
            rlp_list(&[]),
        ];
        raw_typed("alice", 0x01, &items)
    };
    out.push(v(
        "width_gas_price_max",
        "type 1, gasPrice = 2^128 - 1 (hand-encoded): decodes; refused for the balance",
        state(&[("alice", 0, eth(100))]),
        vec![price(scalar_max(128))],
        Some("balance"),
    ));
    out.push(v(
        "width_gas_price_over",
        "type 1, gasPrice = 2^128 (hand-encoded): one bit wider than the field, refused as tx_decode",
        state(&[("alice", 0, eth(100))]),
        vec![price(scalar_over(128))],
        Some("tx_decode"),
    ));
    for (name, index) in [("r", 1usize), ("s", 2usize)] {
        let with = |item: Vec<u8>| raw_typed_signed("alice", 0x02, &items_1559(21_000), |vrs| vrs[index] = item);
        let max_name: &'static str = Box::leak(format!("width_tx_{name}_max").into_boxed_str());
        let max_desc: &'static str = Box::leak(
            format!("type 2, the signature's {name} = 2^256 - 1 (hand-encoded): decodes; the sender does not recover").into_boxed_str(),
        );
        let over_name: &'static str = Box::leak(format!("width_tx_{name}_over").into_boxed_str());
        let over_desc: &'static str =
            Box::leak(format!("type 2, the signature's {name} = 2^256 (hand-encoded, 33 bytes): refused as tx_decode").into_boxed_str());
        out.push(v(max_name, max_desc, state(&[("alice", 0, eth(100))]), vec![with(scalar_max(256))], Some("signature")));
        out.push(v(over_name, over_desc, state(&[("alice", 0, eth(100))]), vec![with(scalar_over(256))], Some("tx_decode")));
    }
    out.push(v(
        "width_legacy_v_chain_id_max",
        "a legacy transaction whose v is 35 + 2 * (2^64 - 1) + 1 (chain id 2^64 - 1, the widest alloy holds, hand-encoded): decodes; refused for its chain id",
        state(&[("alice", 0, eth(100))]),
        vec![{
            // 35 + 2 * (2^64 - 1) + 1 = 2^65 + 34.
            let mut v_bytes = vec![0u8; 9];
            v_bytes[0] = 2;
            v_bytes[8] = 34;
            let items = vec![
                rlp_of(0u64),
                rlp_of(2 * GWEI),
                rlp_of(21_000u64),
                rlp_of(addr("dave")),
                rlp_of(U256::from(1)),
                rlp_of(Bytes::new()),
                rlp_string(&v_bytes),
                rlp_of(U256::from(1)),
                rlp_of(U256::from(1)),
            ];
            rlp_list(&items).into()
        }],
        Some("chain_id"),
    ));
    out.push(v(
        "width_blob_fee_max",
        "a type-3 transaction whose maxFeePerBlobGas is 2^128 - 1 (hand-encoded): decodes; refused for its type on P1",
        state(&[("alice", 0, eth(100))]),
        vec![{
            let mut items = items_1559(21_000);
            items.push(scalar_max(128));
            items.push(rlp_list(&[rlp_of(B256::with_last_byte(1))]));
            raw_typed("alice", 0x03, &items)
        }],
        Some("tx_type"),
    ));
    out.push(v(
        "width_legacy_v_chain_id_over",
        "a legacy transaction whose v is 35 + 2 * 2^64 (chain id 2^64, hand-encoded): alloy cannot hold the chain id; tx_decode, chain_id or signature (round 3 ruling)",
        state(&[("alice", 0, eth(100))]),
        vec![{
            let mut v_bytes = vec![0u8; 9];
            v_bytes[0] = 2;
            v_bytes[8] = 35;
            let items = vec![
                rlp_of(0u64),
                rlp_of(2 * GWEI),
                rlp_of(21_000u64),
                rlp_of(addr("dave")),
                rlp_of(U256::from(1)),
                rlp_of(Bytes::new()),
                rlp_string(&v_bytes),
                rlp_of(U256::from(1)),
                rlp_of(U256::from(1)),
            ];
            rlp_list(&items).into()
        }],
        Some("tx_decode"),
    ));
    out.push(v(
        "width_blob_fee_over",
        "a type-3 transaction whose maxFeePerBlobGas is 2^128 (hand-encoded): one bit wider than the field; tx_decode or tx_type (round 3 ruling)",
        state(&[("alice", 0, eth(100))]),
        vec![{
            let mut items = items_1559(21_000);
            items.push(scalar_over(128));
            items.push(rlp_list(&[rlp_of(B256::with_last_byte(1))]));
            raw_typed("alice", 0x03, &items)
        }],
        Some("tx_decode"),
    ));
    let listed = |entry: Vec<u8>| {
        let mut items = items_1559(100_000);
        items[8] = rlp_list(&[entry]);
        raw_typed("alice", 0x02, &items)
    };
    out.push(v(
        "width_access_list_exact",
        "type 2 with one access-list entry, a 20-byte address 0xff..ff and a 32-byte storage key 0xff..ff: the exact widths decode",
        state(&[("alice", 0, eth(100))]),
        vec![listed(access_item(&[0xff; 20], &[0xff; 32]))],
        None,
    ));
    out.push(v(
        "width_access_list_address_over",
        "type 2 with an access-list address of 21 bytes: refused as tx_decode (an address is exactly 20 bytes)",
        state(&[("alice", 0, eth(100))]),
        vec![listed(access_item(&[0xff; 21], &[0xff; 32]))],
        Some("tx_decode"),
    ));
    out.push(v(
        "width_access_list_key_over",
        "type 2 with a storage key of 33 bytes: refused as tx_decode (a storage key is exactly 32 bytes)",
        state(&[("alice", 0, eth(100))]),
        vec![listed(access_item(&[0xff; 20], &[0xff; 33]))],
        Some("tx_decode"),
    ));
    let auth_widths: [(&str, &str, usize, usize, Option<&str>); 5] = [
        ("chain_id", "chainId", 0, 256, None),
        ("nonce", "nonce", 2, 64, None),
        ("y_parity", "yParity", 3, 8, None),
        ("r", "r", 4, 256, None),
        ("s", "s", 5, 256, None),
    ];
    for (name, field, index, bits, at_max) in auth_widths {
        let with = |item: Vec<u8>| {
            let mut auth = auth_items();
            auth[index] = item;
            raw_7702("alice", &auth)
        };
        let max_name: &'static str = Box::leak(format!("width_auth_{name}_max").into_boxed_str());
        let max_desc: &'static str = Box::leak(
            format!("type 4 from alice with bob's authorization, its {field} = 2^{bits} - 1 (hand-encoded): decodes; the tuple is not valid, so execution skips it").into_boxed_str(),
        );
        let over_name: &'static str = Box::leak(format!("width_auth_{name}_over").into_boxed_str());
        let over_desc: &'static str = Box::leak(
            format!("type 4 from alice with bob's authorization, its {field} = 2^{bits} (hand-encoded): one bit wider than the field, refused as tx_decode").into_boxed_str(),
        );
        out.push(v(max_name, max_desc, state(&[("alice", 0, eth(100)), ("bob", 0, eth(100))]), vec![with(scalar_max(bits))], at_max));
        out.push(v(
            over_name,
            over_desc,
            state(&[("alice", 0, eth(100)), ("bob", 0, eth(100))]),
            vec![with(scalar_over(bits))],
            Some("tx_decode"),
        ));
    }
    out.push(v(
        "width_auth_address_over",
        "type 4 from alice with bob's authorization, its address 21 bytes (hand-encoded): refused as tx_decode (an address is exactly 20 bytes)",
        state(&[("alice", 0, eth(100)), ("bob", 0, eth(100))]),
        vec![{
            let mut auth = auth_items();
            auth[1] = rlp_string(&[0xff; 21]);
            raw_7702("alice", &auth)
        }],
        Some("tx_decode"),
    ));

    // --- gov5's five shapes that break "passes => importable" at its pin ---
    out.push(v(
        "gov5_shape1_credit_to_fresh_account",
        "gov5 shape 1: tx0 alice pays carol (absent from the state) 1 ETH at gas 21,000, valid intrinsically under EIP-2780, but carol's new-account state gas (EIP-8037) halts it and the value is not delivered; tx1 carol spends it",
        state(&[("alice", 0, eth(100))]),
        vec![
            tx1559("alice", T1559 { to: Some(addr("carol")), value: ETH, ..Default::default() }),
            tx1559("carol", T1559 { value: ETH / 2, ..Default::default() }),
        ],
        Some("balance"),
    ));
    let shape2_gas = required_gas(&tx7702_to("bob", 0, 0, addr("carol"), ETH, vec![auth("erin", 0)]), addr("bob"));
    out.push(v(
        "gov5_shape2_credit_from_underfunded_type4",
        "gov5 shape 2: tx0 bob's set-code transaction pays carol 1 ETH with gas = its intrinsic gas, which does not cover erin's authorization's runtime gas, so the value is not delivered; tx1 carol spends it",
        state(&[("bob", 0, eth(100)), ("erin", 0, U256::ZERO)]),
        vec![
            tx7702_to("bob", 0, shape2_gas, addr("carol"), ETH, vec![auth("erin", 0)]),
            tx1559("carol", T1559 { value: ETH / 2, ..Default::default() }),
        ],
        Some("balance"),
    ));
    let mut reverting = state(&[("alice", 0, eth(100)), ("bob", 0, eth(100))]);
    reverting.insert(addr("delegate"), Account { nonce: 1, balance: U256::ZERO, code: Bytes::from_static(&[0x5f, 0x5f, 0xfd]) });
    out.push(v(
        "gov5_shape3_credit_to_payee_delegated_in_block",
        "gov5 shape 3: tx0 bob relays carol's authorization to a contract that reverts (PUSH0 PUSH0 REVERT); tx1 alice pays carol 1 ETH, which reverts in carol's new code; tx2 carol spends it. Refused because carol is an authority and a sender",
        reverting,
        vec![
            tx7702("bob", 0, 100_000, vec![auth("carol", 0)]),
            tx1559("alice", T1559 { to: Some(addr("carol")), value: ETH, gas: 100_000, ..Default::default() }),
            tx1559("carol", T1559 { value: ETH / 2, ..Default::default() }),
        ],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "gov5_shape4_authority_then_sender",
        "gov5 shape 4: B's set-code transaction with auth(A, n), then A's transaction n",
        rich(&["alice", "bob"]),
        vec![tx7702("bob", 0, 100_000, vec![auth("alice", 0)]), tx1559("alice", T1559::default())],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "gov5_shape4_self_sponsored",
        "gov5 shape 4, self-sponsored: bob's set-code transaction with auth(bob, n + 1), then bob's transaction n + 1",
        rich(&["bob"]),
        vec![tx7702("bob", 0, 100_000, vec![auth("bob", 1)]), tx1559("bob", T1559 { nonce: 1, ..Default::default() })],
        Some("authority_is_sender"),
    ));
    let floor_case = T1559 { value: 0, input: Bytes::from(vec![0xab; 1024]), ..Default::default() };
    let floor_tx = N42TxEnvelope::decode_2718_exact(&tx1559("alice", floor_case.clone())).expect("decodes");
    let (intrinsic, floor) = intrinsic_and_floor(&floor_tx, addr("alice"));
    assert!(floor > intrinsic + 1);
    out.push(v(
        "gov5_shape5_gas_between_intrinsic_and_floor",
        "gov5 shape 5: 1,024 non-zero calldata bytes with gas halfway between the intrinsic gas and the floor",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: (intrinsic + floor) / 2, ..floor_case })],
        Some("floor_gas"),
    ));
    let over_floor = T1559 { value: 0, input: Bytes::from(vec![0xab; hi + 4096]), ..Default::default() };
    out.push(v(
        "gov5_shape5_floor_over_cap",
        "gov5 shape 5: calldata whose floor exceeds 2^24, gas = floor",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { gas: required("alice", &over_floor), ..over_floor })],
        Some("execution_gas_cap"),
    ));

    // --- evaluation order ---
    out.push(v(
        "order_envelope_before_transaction",
        "tx0 (alice): fee cap under the base fee; tx1 (bob): chain id 1143. Stage 0 outranks stage 1 at any index",
        rich(&["alice", "bob"]),
        vec![
            tx1559("alice", T1559 { max_fee: GWEI - 1, tip: 0, ..Default::default() }),
            tx1559("bob", T1559 { chain_id: 1143, ..Default::default() }),
        ],
        Some("chain_id"),
    ));
    out.push(v(
        "order_transaction_lowest_index",
        "tx0 (alice): gas one under the intrinsic; tx1 (bob): fee cap under the base fee. Within stage 1 the lowest index decides",
        rich(&["alice", "bob"]),
        vec![
            tx1559("alice", T1559 { gas: 20_999, ..Default::default() }),
            tx1559("bob", T1559 { max_fee: GWEI - 1, tip: 0, ..Default::default() }),
        ],
        Some("intrinsic_gas"),
    ));
    out.push(v(
        "order_within_transaction",
        "one transaction with tip over the fee cap AND the fee cap under the base fee: the priority check is first",
        rich(&["alice"]),
        vec![tx1559("alice", T1559 { max_fee: GWEI - 1, tip: GWEI, ..Default::default() })],
        Some("priority_fee_above_fee_cap"),
    ));
    out.push(v(
        "order_transaction_before_block_gas",
        "three 170M transfers, the last also with tip over its fee cap: stage 1 outranks the declared gas",
        rich(&["alice"]),
        vec![
            tx1559("alice", T1559 { nonce: 0, gas: 170_000_000, ..Default::default() }),
            tx1559("alice", T1559 { nonce: 1, gas: 170_000_000, ..Default::default() }),
            tx1559("alice", T1559 { nonce: 2, gas: 170_000_000, tip: 3 * GWEI, ..Default::default() }),
        ],
        Some("priority_fee_above_fee_cap"),
    ));
    out.push(v(
        "order_block_gas_before_state",
        "three 170M transfers whose nonces also skip: the declared gas outranks the nonces",
        rich(&["alice"]),
        vec![
            tx1559("alice", T1559 { nonce: 0, gas: 170_000_000, ..Default::default() }),
            tx1559("alice", T1559 { nonce: 2, gas: 170_000_000, ..Default::default() }),
            tx1559("alice", T1559 { nonce: 3, gas: 170_000_000, ..Default::default() }),
        ],
        Some("block_gas"),
    ));
    out.push(v(
        "order_authority_before_state",
        "tx0: erin with a nonce gap; tx1: bob relays alice's authorization; tx2: alice. The authority check outranks every state check",
        rich(&["alice", "bob", "erin"]),
        vec![
            tx1559("erin", T1559 { nonce: 3, ..Default::default() }),
            tx7702("bob", 0, 100_000, vec![auth("alice", 0)]),
            tx1559("alice", T1559::default()),
        ],
        Some("authority_is_sender"),
    ));
    out.push(v(
        "order_code_before_nonce",
        "alice has code AND sends a wrong nonce: the code check is first at her first transaction",
        with_code("alice", Bytes::from_static(&[0x5f, 0x00])),
        vec![tx1559("alice", T1559 { nonce: 9, ..Default::default() })],
        Some("sender_code"),
    ));
    out.push(v(
        "order_state_before_balance",
        "tx0: grace cannot pay; tx1: heidi with a nonce gap. Every code and nonce check outranks every balance check",
        state(&[("grace", 0, U256::from(1)), ("heidi", 0, eth(100))]),
        vec![tx1559("grace", T1559::default()), tx1559("heidi", T1559 { nonce: 1, ..Default::default() })],
        Some("nonce"),
    ));
    out
}

/// The largest profile-1 block the gas rules allow, recomputed from evm2's
/// intrinsic and floor gas (the functions the reference uses), and the caps
/// every carrier must stay above (section 9.6 of the draft).
fn derived_block_bound() -> Value {
    // The calldata byte value does not matter on Amsterdam (EIP-7976: four
    // tokens a byte); 0xff is the worst case before it.
    // The cheapest shape: a zero-value call to the sender itself (EIP-2780's
    // base 12,000, nothing for another account or for value).
    let with_calldata = |nonce: u64, bytes: usize, gas: u64| T1559 {
        nonce,
        to: Some(addr("alice")),
        value: 0,
        input: Bytes::from(vec![0xffu8; bytes]),
        gas,
        ..Default::default()
    };
    let largest_under = |budget: u64| {
        let (mut lo, mut hi) = (0usize, 1usize << 22);
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            if required("alice", &with_calldata(0, mid, 0)) <= budget { lo = mid } else { hi = mid }
        }
        lo
    };
    let per_tx_bytes = largest_under(EXECUTION_GAS_CAP);
    let per_tx_gas = required("alice", &with_calldata(0, per_tx_bytes, 0));
    let full = GAS_LIMIT / per_tx_gas;
    let rest = GAS_LIMIT - full * per_tx_gas;
    let last_bytes = largest_under(rest);
    let mut txs: Vec<Bytes> =
        (0..full).map(|nonce| tx1559("alice", with_calldata(nonce, per_tx_bytes, per_tx_gas))).collect();
    if required("alice", &with_calldata(full, last_bytes, 0)) <= rest {
        txs.push(tx1559("alice", with_calldata(full, last_bytes, rest)));
    }
    let gas: u64 = txs.iter().map(|raw| N42TxEnvelope::decode_2718_exact(raw).expect("decodes").gas_limit()).sum();
    assert!(gas <= GAS_LIMIT);
    let block = block_of(txs);
    let bytes = block_bytes(&block) as u64;
    // Gas per encoded byte of the other byte-bearing fields: the extra gas
    // and the extra bytes one more item adds.
    let delta = |small: T1559, large: T1559| {
        let gas = required("alice", &large) - required("alice", &small);
        let bytes = tx1559("alice", large).len() - tx1559("alice", small).len();
        gas as f64 / bytes as f64
    };
    let item = |keys: usize| AccessListItem { address: addr("erin"), storage_keys: vec![B256::repeat_byte(7); keys] };
    let address_gas_per_byte = delta(
        T1559 { access_list: AccessList(vec![item(0)]), ..Default::default() },
        T1559 { access_list: AccessList(vec![item(0), AccessListItem { address: addr("frank"), storage_keys: vec![] }]), ..Default::default() },
    );
    let key_gas_per_byte = delta(
        T1559 { access_list: AccessList(vec![item(1)]), ..Default::default() },
        T1559 { access_list: AccessList(vec![item(2)]), ..Default::default() },
    );
    let auth_gas = |n: u64| {
        let raw = tx7702("bob", 0, 1_000_000, (0..n).map(|i| auth("carol", i)).collect());
        (required_gas(&raw, addr("bob")), raw.len())
    };
    let ((g1, b1), (g2, b2)) = (auth_gas(1), auth_gas(2));
    let auth_gas_per_byte = (g2 - g1) as f64 / (b2 - b1) as f64;
    let calldata_gas_per_byte = per_tx_gas as f64 / per_tx_bytes as f64;
    assert!(address_gas_per_byte > calldata_gas_per_byte && key_gas_per_byte > calldata_gas_per_byte && auth_gas_per_byte > calldata_gas_per_byte);
    // Every carrier's cap must hold the bound. rs's caps on profile 1:
    // gossip and every req/resp chunk = maxBlockBytes (`h2-net` `config.rs`
    // `set_max_block_bytes`, `max_gossip_size`, `max_block_chunk`); the
    // Engine API request limit is reth's 128 MiB (`rpc-builder` `auth.rs`),
    // which carries the transactions as hex (twice the bytes, plus framing).
    const ENGINE_API_REQUEST: u64 = 128 << 20;
    assert!(bytes < MAX_BLOCK_BYTES, "{bytes} bytes is past maxBlockBytes");
    assert!(2 * bytes + (1 << 20) < ENGINE_API_REQUEST, "{bytes} bytes does not fit the Engine API request as hex");
    let round = |x: f64| (x * 10.0).round() / 10.0;
    json!({
        "perTxCalldataMax": per_tx_bytes,
        "perTxGas": per_tx_gas,
        "fullTxs": full,
        "lastTxCalldata": last_bytes,
        "blockGas": gas,
        "blockBytes": bytes,
        "gasPerByte": {
            "calldata": round(calldata_gas_per_byte),
            "accessListAddress": round(address_gas_per_byte),
            "accessListStorageKey": round(key_gas_per_byte),
            "authorization": round(auth_gas_per_byte),
        },
        "rsCaps": {
            "maxBlockBytes (B15, gossip, req/resp chunks)": MAX_BLOCK_BYTES,
            "engineApiRequest (reth auth server, hex body)": ENGINE_API_REQUEST,
        },
    })
}

fn parent_json(parent: &Parent) -> Value {
    json!({
        "hash": parent.hash,
        "number": parent.number,
        "timestamp": parent.timestamp,
        "gasLimit": parent.gas_limit,
        "gasUsed": parent.gas_used,
        "baseFeePerGas": parent.base_fee,
        "committeeLink": parent.committee_link,
        "executed": {
            "stateRoot": parent.executed.state_root,
            "receiptsRoot": parent.executed.receipts_root,
            "logsBloom": parent.executed.logs_bloom,
            "gasUsed": parent.executed.gas_used,
            "requestsHash": parent.executed.requests_hash,
        },
    })
}

/// The header's fields (alloy's JSON names), its RLP and its hash.
fn header_json(header: &N42Header) -> Value {
    use alloy_rlp::Encodable as _;
    let mut fields = serde_json::to_value(header).expect("header json");
    let mut rlp = Vec::new();
    header.encode(&mut rlp);
    fields["rlp"] = Value::String(hex(&rlp));
    fields["hash"] = Value::String(format!("{:#x}", keccak256(&rlp)));
    fields
}

fn hex(bytes: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(bytes))
}

fn quantity(value: U256) -> String {
    format!("{value:#x}")
}

fn main() {
    let mut keys = Map::new();
    for label in LABELS {
        let mut preimage = b"n42-p1-includability-key".to_vec();
        preimage.extend_from_slice(label.as_bytes());
        keys.insert(
            (*label).to_owned(),
            json!({"secret": hex(keccak256(&preimage).as_slice()), "address": addr(label).to_checksum(None)}),
        );
    }
    let mut names = HashSet::new();
    let mut entries = Vec::new();
    let mut ids_seen: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let all = vectors().into_iter().map(|vector| (vector, false)).chain(open_vectors().into_iter().map(|vector| (vector, true)));
    for (vector, open) in all {
        assert!(names.insert(vector.name), "duplicate vector {}", vector.name);
        let computed = reference_check(&vector.block, &vector.state);
        let computed_id = computed.as_ref().err().map(|refusal| refusal.check);
        assert_eq!(computed_id, vector.expect, "{}: the reference disagrees with the hand-written expectation", vector.name);
        assert!(
            vector.expect.is_none_or(|id| CHECK_ORDER.contains(&id)),
            "{}: unknown check id",
            vector.name
        );
        // The outcome binds: the ordered reference's id is one the block
        // really violates, and a block that violates nothing is accepted.
        let found = violations(&vector.block, &vector.state);
        match &computed {
            Ok(()) => assert!(found.is_empty(), "{}: accepted, yet violates {found:?}", vector.name),
            Err(refusal) => assert!(found.contains(refusal.check), "{}: {} is not among {found:?}", vector.name, refusal.check),
        }
        let acceptable: Vec<&str> = CHECK_ORDER.iter().copied().filter(|id| found.contains(id)).collect();
        let check = if acceptable.len() == 1 { json!(acceptable[0]) } else { json!(acceptable) };
        // An open vector passes the vote rule; its outcome is the open
        // question, so a harness reports it and asserts nothing.
        assert!(!open || computed.is_ok(), "{}: an open vector must pass the vote rule", vector.name);
        let import_reason = import_refusal(&vector.block, &vector.state);
        // A block the vote accepts is a block the import accepts.
        assert!(computed.is_err() || import_reason.is_none() || open, "{}: the vote accepts, the import refuses", vector.name);
        let import = if open {
            json!({"result": "open"})
        } else if import_reason.is_some() {
            json!({"result": "refuse"})
        } else {
            json!({"result": "accept"})
        };
        let expected = match &computed {
            Ok(()) if open => json!({"result": "open"}),
            Ok(()) => json!({"result": "accept"}),
            Err(refusal) => json!({"result": "refuse", "check": check, "orderedCheck": refusal.check, "index": refusal.index}),
        };
        if let Err(refusal) = &computed {
            ids_seen.entry(refusal.check).or_default().1 += 1;
        }
        let state: Map<String, Value> = vector
            .state
            .iter()
            .map(|(address, account)| {
                (
                    address.to_checksum(None),
                    json!({
                        "nonce": format!("{:#x}", account.nonce),
                        "balance": quantity(account.balance),
                        "code": hex(&account.code),
                    }),
                )
            })
            .collect();
        let block = &vector.block;
        let mut entry = json!({
            "name": vector.name,
            "description": vector.description,
            "parent": parent_json(&block.parent),
            "votedBlockHash": format!("{:#x}", block.voted_hash.unwrap_or_else(|| block.header.hash_slow())),
            "header": header_json(&block.header),
            "body": {
                "transactions": if vector.template.is_some() { Value::Null } else { json!(block.txs.iter().map(|raw| hex(raw)).collect::<Vec<_>>()) },
                "transactionTemplate": vector.template,
                "rewards": block.rewards.iter().map(|(address, amount)| json!({
                    "address": address.to_checksum(None),
                    "amount": quantity(*amount),
                })).collect::<Vec<_>>(),
                "verifiers": block.verifiers.iter().map(|item| hex(item)).collect::<Vec<_>>(),
                "zkproof": block.slot5.as_ref().map(|slot5| hex(slot5)),
            },
            "maxBlockBytes": block.max_block_bytes,
            "blockBytes": block_bytes(block),
            "parentState": state,
            "expected": expected,
            "import": import,
        });
        if open {
            entry["open"] = json!("the outcome is not ruled (draft section \"Open: balance credits past 2^256 - 1\"): a harness reports its client's import outcome, the credited account's post-state balance and the state root, and asserts nothing");
        }
        entries.push(entry);
    }
    // Every check id has a refuse vector.
    for id in CHECK_ORDER {
        assert!(ids_seen.contains_key(id), "no refuse vector for {id}");
    }
    let version = version();
    let file = json!({
        "schema": SCHEMA,
        "status": "docs/P1_INCLUDABILITY_DRAFT.md; rule content FINAL (n42-90), schema 2 adds the O1, F3 and arithmetic rulings; schema 3 (round 3): body.zkproof null = absent, body.verifiers as raw RLP items, body.transactionTemplate, integer widths; schema 4 (round 4): every vector carries `import`, the expected IMPORT outcome (accept / refuse only, no id), beside the vote `expected`; two vectors are OPEN (`expected` and `import` are `open`, with an `open` note)",
        "generator": "cargo run -p n42-engine-types --example p1_includability_vectors",
        "chain": {
            "chainId": CHAIN_ID,
            "fork": "Profile 1: every fork through Osaka at 0, plus gov5's Amsterdam execution set (amsterdamTime 0); evm2 SpecId::AMSTERDAM",
            "maxInitcodeSize": version.max_initcode_size,
            "executionGasCap": EXECUTION_GAS_CAP,
            "altSigTx": false,
            "gasLimit": GAS_LIMIT,
            "genesisTimestamp": GENESIS_TIME,
            "blockIntervalMs": INTERVAL_SECS * 1000,
            "maxBlockBytes": MAX_BLOCK_BYTES,
            "deferredExecutionDepth": 1,
            "devBlockReward": DEV_BLOCK_REWARD.to_string(),
        },
        "fixedHashes": "the parent's hash, committee link and executed roots, the proposer (its low 20 bytes) and the mobile registry root are keccak256(\"n42-p1-includability-\" ‖ label) for the labels parent, committee-link, parent-state-root, parent-receipts-root, proposer, mobile-registry-root; the seal in the extra data is 96 zero bytes and is not checked (stage H, arguments)",
        "derivedBlockBound": derived_block_bound(),
        "keys": keys,
        "keyDerivation": "secret = keccak256(\"n42-p1-includability-key\" ‖ utf8(label))",
        "checkOrder": CHECK_ORDER,
        "compare": "per vector: the IMPORT outcome `import.result` (accept / refuse, no id) binds for every certified block; the vote `expected` as follows. An `open` vector binds nothing: report. For the vote: the result (accept / refuse) and, for a refusal, the check id: `check` is the id, or the array of every id the block violates (the outcome binds: a conforming check reports one of them); `orderedCheck` (the id section 3.3 order gives) and `index` (where the reference found it, null for a block-level check) are informative",
        "vectors": entries,
    });
    println!("{}", serde_json::to_string_pretty(&file).expect("json"));
}
