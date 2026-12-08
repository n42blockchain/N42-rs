// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The deterministic generator of the light client proof v1 vectors
//! (`docs/spec/LIGHT_CLIENT_PROOF_V1.md` §6). Shared by the example that
//! writes `testdata/light_client_proof_v1.json`,
//! `testdata/light_client_phone_v1.json` and `testdata/SHA256SUMS`, and by
//! the test that regenerates them in memory and compares bytes.
//!
//! Everything is real: seeded BLS keys, 24-element Profile-1 headers with
//! `N42H ‖ view ‖ parent QC ‖ seal` extra data and a leader seal, Commit
//! QCs aggregated over the 120-byte H2-v4 preimage, and QMDB v2 proofs out
//! of a small twig-core tree whose root is the anchor header's stateRoot.

#![allow(dead_code, unreachable_pub)]

use alloy_consensus::Header;
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use n42_h2_consensus::commit_qc_chain::CommitQcResponse;
use n42_h2_consensus::header_profile::{seal_header, HeaderExtra, N42Header, GOV5_NIL_HASH};
use n42_h2_consensus::light_client::{encode_light_client_proof_v1, StateEntry, StateKind};
use n42_h2_consensus::PROFILE1_REQUESTS_HASH;
use n42_h2_primitives::bls::{AggregateSignature, BlsSecretKey, BlsSignature};
use n42_h2_wire::h2_v4::{commit_signing_message, vote_signing_message, H2V4ChainIdentity};
use n42_twig_core::qmdb_compat::{
    encode_gov5_account_value, gov5_account_key, gov5_storage_key, twig_leaf_tree, QmdbCompatTree, QmdbProof,
};
use n42_twig_core::{hash_leaf, TWIG_SIZE};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// The proof vectors' file name.
pub const PROOF_FILE: &str = "light_client_proof_v1.json";
/// The phone vectors' file name.
pub const PHONE_FILE: &str = "light_client_phone_v1.json";
/// The checksum file's name.
pub const SUMS_FILE: &str = "SHA256SUMS";

/// The pinned chain id.
pub const CHAIN_ID: u64 = 1143;
const SEED_DOMAIN: &str = "n42-light-client-proof-v1";

/// The pinned genesis hash: keccak256 of a fixed label.
pub fn genesis_hash() -> B256 {
    keccak256(format!("{SEED_DOMAIN}/genesis"))
}

fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity { chain_id: CHAIN_ID, genesis_hash: genesis_hash() }
}

/// The three files, bytes as written.
pub struct Generated {
    /// `light_client_proof_v1.json`.
    pub proof_json: Vec<u8>,
    /// `light_client_phone_v1.json`.
    pub phone_json: Vec<u8>,
    /// `SHA256SUMS` over the two (`sha256sum` format, sorted by name).
    pub sums: Vec<u8>,
}

/// A seeded validator set.
struct KeySet {
    seeds: Vec<[u8; 32]>,
    keys: Vec<BlsSecretKey>,
}

impl KeySet {
    /// Seed `i` is `sha256("n42-light-client-proof-v1/<label>/<i>")`.
    fn new(label: &str, n: usize) -> Self {
        let seeds: Vec<[u8; 32]> =
            (0..n).map(|i| Sha256::digest(format!("{SEED_DOMAIN}/{label}/{i}").as_bytes()).into()).collect();
        let keys = seeds.iter().map(|seed| BlsSecretKey::key_gen(seed).expect("seeded key")).collect();
        Self { seeds, keys }
    }

    fn n(&self) -> usize {
        self.keys.len()
    }

    fn public_hex(&self) -> Vec<String> {
        self.keys.iter().map(|k| hex0x(&k.public_key().to_bytes())).collect()
    }

    fn seeds_hex(&self) -> Vec<String> {
        self.seeds.iter().map(|s| hex0x(s)).collect()
    }

    /// The aggregate of `signers` over `message` (H2-v4 POP).
    fn aggregate(&self, signers: &[usize], message: &[u8]) -> BlsSignature {
        let sigs: Vec<BlsSignature> = signers.iter().map(|&i| self.keys[i].sign_h2_v4(message)).collect();
        AggregateSignature::aggregate(&sigs.iter().collect::<Vec<_>>()).expect("aggregate")
    }
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// gov5's bitmap: `count u16 ‖ ceil(count/8)` bytes, validator i at bit
/// `i % 8` of byte `2 + i/8`.
fn bitmap(count: usize, bits: &[usize]) -> Vec<u8> {
    let mut out = (count as u16).to_le_bytes().to_vec();
    out.resize(2 + count.div_ceil(8), 0);
    for &i in bits {
        out[2 + i / 8] |= 1 << (i % 8);
    }
    out
}

/// A QC's wire form, written field by field so malformed ones can be made:
/// `view u64 ‖ len u32 ‖ block_hash ‖ len u32 ‖ aggregate ‖ len u32 ‖ bitmap`.
fn qc_wire(view: u64, block_hash: B256, signature: &[u8], bitmap: &[u8]) -> Vec<u8> {
    let mut out = view.to_le_bytes().to_vec();
    for field in [block_hash.as_slice(), signature, bitmap] {
        out.extend_from_slice(&(field.len() as u32).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// A Commit QC on `(view, hash)` signed by `signers` of `set`.
fn commit_qc(set: &KeySet, signers: &[usize], view: u64, hash: B256) -> Vec<u8> {
    let message = commit_signing_message(identity(), view, hash, B256::ZERO);
    let signature = set.aggregate(signers, &message);
    let wire = qc_wire(view, hash, &signature.to_bytes(), &bitmap(set.n(), signers));
    // The hand-written form is the codec's.
    let decoded = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("decodes");
    assert_eq!(n42_h2_wire::h2_wire::encode_h2_qc(&decoded).expect("encodes"), wire);
    wire
}

/// The view the generated chains give block `number`.
fn view_of(number: u64) -> u64 {
    4_000 + 2 * (number - 1_000) + 1
}

/// What a generated header differs in.
#[derive(Clone, Copy)]
struct HeaderSpec {
    number: u64,
    parent: B256,
    view: u64,
    /// The block its extra data's QC names: `(view, hash)`.
    parent_qc: (u64, B256),
    state_root: B256,
    /// Element 24; `false` leaves a 23-element header.
    registry_root: bool,
    salt: u8,
}

/// A sealed 24-element Profile-1 header.
fn make_header(set: &KeySet, spec: HeaderSpec) -> N42Header {
    make_header_with_tx_root(set, spec, alloy_consensus::EMPTY_ROOT_HASH)
}

/// `make_header` with a chosen transactionsRoot.
fn make_header_with_tx_root(set: &KeySet, spec: HeaderSpec, transactions_root: B256) -> N42Header {
    let n = spec.number;
    let inner = Header {
        parent_hash: spec.parent,
        ommers_hash: B256::ZERO,
        beneficiary: Address::with_last_byte((spec.view % set.n() as u64) as u8 + 1),
        state_root: spec.state_root,
        transactions_root,
        receipts_root: receipts_root(n, spec.salt),
        logs_bloom: Default::default(),
        difficulty: U256::ZERO,
        number: n,
        gas_limit: 2_000_000_000,
        gas_used: 21_000 * (n % 5),
        timestamp: 1_765_000_000 + n,
        extra_data: Bytes::new(),
        mix_hash: B256::ZERO,
        nonce: Default::default(),
        base_fee_per_gas: Some(7),
        withdrawals_root: Some(GOV5_NIL_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(keccak256(format!("{SEED_DOMAIN}/evidence/{n}"))),
        requests_hash: Some(PROFILE1_REQUESTS_HASH),
        block_access_list_hash: None,
        slot_number: Some(n),
    };
    let registry = spec.registry_root.then(|| keccak256(format!("{SEED_DOMAIN}/registry/{n}")));
    let mut header = N42Header::new(inner, registry);
    let qc = commit_qc(set, &[0, 1, 2], spec.parent_qc.0, spec.parent_qc.1);
    header.extra_data = HeaderExtra::with_committed_qc(spec.view, qc).encode();
    let leader = (spec.view % set.n() as u64) as usize;
    seal_header(&mut header, &set.keys[leader]).expect("a seal");
    header
}

/// The receipts root generated block `number` carries (`salt` 0 on the
/// main chain).
fn receipts_root(number: u64, salt: u8) -> B256 {
    keccak256(format!("{SEED_DOMAIN}/receipts/{number}/{salt}"))
}

/// A fixed, deterministic signature (the ordered root depends on the
/// encoded bytes, not on the signature being from a funded key).
fn fixed_signature(tag: u8) -> alloy_primitives::Signature {
    let r = U256::from_be_bytes(keccak256([b'r', tag]).0);
    let s = U256::from_be_bytes(keccak256([b's', tag]).0) >> 2;
    alloy_primitives::Signature::new(r, s, tag.is_multiple_of(2))
}

fn type4(authorizations: Vec<alloy_eips::eip7702::SignedAuthorization>) -> alloy_consensus::TxEnvelope {
    alloy_consensus::TxEnvelope::Eip7702(alloy_consensus::Signed::new_unhashed(
        alloy_consensus::TxEip7702 {
            chain_id: CHAIN_ID,
            nonce: 9,
            gas_limit: 120_000,
            max_fee_per_gas: 3_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: Address::with_last_byte(0x44),
            value: U256::from(5u64),
            input: Bytes::from_static(&[0xde, 0xad]),
            access_list: Default::default(),
            authorization_list: authorizations,
        },
        fixed_signature(3),
    ))
}

/// The phone vectors' transaction list: a legacy, an EIP-1559 and a type-4
/// with one authorization, each as its canonical EIP-2718 bytes.
fn phone_transactions() -> Vec<alloy_consensus::TxEnvelope> {
    use alloy_eips::eip7702::{Authorization, SignedAuthorization};
    let legacy = alloy_consensus::TxEnvelope::Legacy(alloy_consensus::Signed::new_unhashed(
        alloy_consensus::TxLegacy {
            chain_id: Some(CHAIN_ID),
            nonce: 1,
            gas_price: 2_000_000_000,
            gas_limit: 21_000,
            to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x11)),
            value: U256::from(1_000u64),
            input: Bytes::new(),
        },
        fixed_signature(1),
    ));
    let eip1559 = alloy_consensus::TxEnvelope::Eip1559(alloy_consensus::Signed::new_unhashed(
        alloy_consensus::TxEip1559 {
            chain_id: CHAIN_ID,
            nonce: 2,
            gas_limit: 50_000,
            max_fee_per_gas: 3_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x22)),
            value: U256::from(2_000u64),
            access_list: Default::default(),
            input: Bytes::from_static(&[1, 2, 3]),
        },
        fixed_signature(2),
    ));
    let auth = SignedAuthorization::new_unchecked(
        Authorization { chain_id: U256::from(CHAIN_ID), address: Address::with_last_byte(0x33), nonce: 4 },
        1,
        U256::from_be_bytes(keccak256(b"auth-r").0),
        U256::from_be_bytes(keccak256(b"auth-s").0) >> 2,
    );
    vec![legacy, eip1559, type4(vec![auth])]
}

fn canonical_bytes(txs: &[alloy_consensus::TxEnvelope]) -> Vec<Vec<u8>> {
    use alloy_eips::eip2718::Encodable2718;
    txs.iter().map(|t| t.encoded_2718()).collect()
}

fn rlp(header: &N42Header) -> Bytes {
    alloy_rlp::encode(header).into()
}

/// A linked chain of headers `low..=high`, ascending.
fn build_chain(set: &KeySet, low: u64, high: u64, state_root: impl Fn(u64) -> B256) -> Vec<N42Header> {
    let mut parent = keccak256(format!("{SEED_DOMAIN}/parent-of/{low}"));
    let mut parent_view = view_of(low) - 2;
    let mut out = Vec::new();
    for number in low..=high {
        let header = make_header(
            set,
            HeaderSpec {
                number,
                parent,
                view: view_of(number),
                parent_qc: (parent_view, parent),
                state_root: state_root(number),
                registry_root: true,
                salt: 0,
            },
        );
        parent = header.hash_slow();
        parent_view = view_of(number);
        out.push(header);
    }
    out
}

/// A commit_qc/1 payload: the QC wire and the headers (the QC's block first).
fn payload(qc: &[u8], headers: &[&N42Header]) -> Vec<u8> {
    CommitQcResponse { qc: qc.to_vec(), headers: headers.iter().map(|h| rlp(h)).collect() }
        .encode()
        .expect("payload")
}

fn proof(chain: &[u8], entries: &[StateEntry]) -> Vec<u8> {
    encode_light_client_proof_v1(CHAIN_ID, genesis_hash(), B256::ZERO, chain, entries)
}

/// The state the vectors prove: a few accounts and a slot.
struct World {
    tree: QmdbCompatTree,
    /// Every leaf in slot order: `(key, value)`.
    leaves: Vec<([u8; 32], Vec<u8>)>,
    alice: Address,
    bob: Address,
    contract: Address,
    slot: B256,
    /// Alice's first leaf, deactivated by her second.
    alice_old_slot: u64,
}

fn eth(milli: u64) -> [u8; 32] {
    (U256::from(milli) * U256::from(1_000_000_000_000_000u64)).to_be_bytes::<32>()
}

impl World {
    fn new() -> Self {
        let alice = Address::repeat_byte(0xa1);
        let bob = Address::repeat_byte(0xb0);
        let contract = Address::repeat_byte(0xc0);
        let slot = B256::with_last_byte(1);
        let code_hash = keccak256(format!("{SEED_DOMAIN}/code")).0;
        let mut tree = QmdbCompatTree::new();
        let mut leaves = Vec::new();
        let mut set = |key: [u8; 32], value: Vec<u8>| {
            tree.set(key, value.clone()).expect("set");
            leaves.push((key, value));
        };
        set(gov5_account_key(&alice.0 .0), encode_gov5_account_value(7, &eth(1_500), &[0; 32]));
        set(gov5_account_key(&contract.0 .0), encode_gov5_account_value(1, &[0; 32], &code_hash));
        set(gov5_storage_key(&contract.0 .0, &slot.0), B256::with_last_byte(0x2a).0.to_vec());
        set(gov5_account_key(&bob.0 .0), encode_gov5_account_value(0, &eth(250), &[0; 32]));
        set(gov5_account_key(&alice.0 .0), encode_gov5_account_value(8, &eth(1_400), &[0; 32]));
        Self { tree, leaves, alice, bob, contract, slot, alice_old_slot: 0 }
    }

    fn root(&self) -> B256 {
        B256::from(self.tree.root())
    }

    fn prove(&self, key: [u8; 32]) -> QmdbProof {
        let proof = self.tree.prove(&key).expect("a live key");
        assert!(proof.verify_for_key(&self.tree.root(), &key));
        proof
    }

    fn account_proof(&self, address: Address) -> Vec<u8> {
        self.prove(gov5_account_key(&address.0 .0)).encode().expect("encodes")
    }

    fn slot_proof(&self) -> Vec<u8> {
        self.prove(gov5_storage_key(&self.contract.0 .0, &self.slot.0)).encode().expect("encodes")
    }

    /// A proof of Alice's deactivated first leaf: a correct twig path to a
    /// frozen leaf whose active bit is clear.
    fn inactive_proof(&self) -> Vec<u8> {
        let live = self.prove(gov5_account_key(&self.alice.0 .0));
        let hashes: Vec<[u8; 32]> = self.leaves.iter().map(|(k, v)| hash_leaf(k, v)).collect();
        let nodes = twig_leaf_tree(&hashes);
        let path = |slot: u64| {
            let mut node = TWIG_SIZE + slot as usize;
            let mut path = [[0u8; 32]; n42_twig_core::TWIG_HEIGHT];
            for sibling in &mut path {
                *sibling = nodes[node ^ 1];
                node >>= 1;
            }
            path
        };
        // The recomputed twig is the tree's: the live leaf's path matches.
        assert_eq!(path(live.slot), live.twig_path);
        let (key, value) = self.leaves[self.alice_old_slot as usize].clone();
        let old = self.alice_old_slot as usize;
        assert_eq!(live.active_bits[old / 8] & (1 << (old % 8)), 0, "the old leaf is inactive");
        QmdbProof { key, value, slot: self.alice_old_slot, twig_path: path(self.alice_old_slot), ..live }
            .encode()
            .expect("encodes")
    }
}

/// A state with leaves whose values break their encodings: a 31-byte
/// storage value and a non-minimal MarshalV2 account.
struct OddWorld {
    tree: QmdbCompatTree,
    contract: Address,
    slot: B256,
    account: Address,
}

impl OddWorld {
    fn new() -> Self {
        let contract = Address::repeat_byte(0xc1);
        let slot = B256::with_last_byte(2);
        let account = Address::repeat_byte(0xd0);
        let mut tree = QmdbCompatTree::new();
        tree.set(gov5_account_key(&Address::repeat_byte(0xa1).0 .0), encode_gov5_account_value(1, &eth(1), &[0; 32]))
            .expect("set");
        tree.set(gov5_storage_key(&contract.0 .0, &slot.0), vec![0x2a; 31]).expect("set");
        // Balance 10 written with a leading zero byte: the encoder writes 02 01 0a.
        tree.set(gov5_account_key(&account.0 .0), vec![0x02, 0x02, 0x00, 0x0a]).expect("set");
        Self { tree, contract, slot, account }
    }

    fn prove(&self, key: [u8; 32]) -> Vec<u8> {
        let proof = self.tree.prove(&key).expect("a live key");
        assert!(proof.verify_for_key(&self.tree.root(), &key));
        proof.encode().expect("encodes")
    }
}

#[derive(Serialize)]
struct StateJson {
    anchor: u16,
    anchor_number: u64,
    kind: &'static str,
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    balance: Option<String>,
    /// `null` for an account without code.
    #[serde(skip_serializing_if = "Option::is_none")]
    code_hash: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    raw_value: String,
}

#[derive(Serialize)]
struct CaseJson {
    name: String,
    description: String,
    pins: &'static str,
    proof_hex: String,
    expect: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_hashes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_numbers: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<Vec<StateJson>>,
}

#[derive(Serialize)]
struct SetJson {
    n: usize,
    f: usize,
    q: usize,
    seed_rule: String,
    seeds: Vec<String>,
    validator_public_keys: Vec<String>,
}

impl SetJson {
    fn of(label: &str, set: &KeySet) -> Self {
        let n = set.n();
        let f = (n - 1) / 3;
        Self {
            n,
            f,
            q: n - f,
            seed_rule: format!("sha256(\"{SEED_DOMAIN}/{label}/<i>\"); BLS key = KeyGen(seed) (IKM, blst key_gen)"),
            seeds: set.seeds_hex(),
            validator_public_keys: set.public_hex(),
        }
    }
}

#[derive(Serialize)]
struct ProofFileJson {
    schema: &'static str,
    spec: &'static str,
    generator: &'static str,
    chain_id: u64,
    genesis_hash: String,
    genesis_hash_rule: String,
    /// The n = 4 pins (`pins: "n4"`).
    validator_public_keys: Vec<String>,
    validator_sets: std::collections::BTreeMap<&'static str, SetJson>,
    notes: Vec<&'static str>,
    cases: Vec<CaseJson>,
}

struct OkData {
    hashes: Vec<String>,
    numbers: Vec<u64>,
    state: Vec<StateJson>,
}

fn chain_ok(headers: &[&N42Header]) -> OkData {
    OkData {
        hashes: headers.iter().map(|h| hex0x(h.hash_slow().as_slice())).collect(),
        numbers: headers.iter().map(|h| h.number).collect(),
        state: Vec::new(),
    }
}

fn case(name: &str, description: &str, pins: &'static str, bytes: Vec<u8>, expect: &'static str, ok: Option<OkData>) -> CaseJson {
    let (final_hashes, final_numbers, state) = match ok {
        Some(ok) => (Some(ok.hashes), Some(ok.numbers), Some(ok.state)),
        None => (None, None, None),
    };
    CaseJson {
        name: name.to_owned(),
        description: description.to_owned(),
        pins,
        proof_hex: hex0x(&bytes),
        expect,
        final_hashes,
        final_numbers,
        state,
    }
}

/// A point on the G2 twist outside the subgroup: x = (k, 0) for the first
/// k on the curve; the cofactor makes it all but certainly not in G2.
fn non_subgroup_signature() -> [u8; 96] {
    (1u8..=255)
        .map(|k| {
            let mut bytes = [0u8; 96];
            bytes[0] = 0x80;
            bytes[95] = k;
            bytes
        })
        .find(|bytes| BlsSignature::from_bytes(bytes).is_ok())
        .inspect(|bytes| assert!(BlsSignature::from_bytes_validated(bytes).is_err(), "outside the subgroup"))
        .expect("a point on the curve")
}

/// Generates the three files.
pub fn generate() -> Generated {
    let n4 = KeySet::new("n4", 4);
    let n6 = KeySet::new("n6", 6);
    let other = KeySet::new("other-n4", 4);
    let world = World::new();
    let world_root = world.root();
    let state_root = |number: u64| {
        if number == 1_001 {
            world_root
        } else {
            keccak256(format!("{SEED_DOMAIN}/state/{number}"))
        }
    };
    // The main chain, 1000..=1003; T = 1000.
    let chain = build_chain(&n4, 1_000, 1_003, state_root);
    let [h0, h1, h2, h3] = [&chain[0], &chain[1], &chain[2], &chain[3]];
    let hash = |h: &N42Header| h.hash_slow();
    let all = [0usize, 1, 2, 3];
    let three = [0usize, 1, 2];

    let direct_qc = commit_qc(&n4, &three, view_of(1_000), hash(h0));
    let direct = payload(&direct_qc, &[h0]);
    let mut cases = Vec::new();

    // ---- ok ----
    cases.push(case(
        "valid_direct",
        "D = T = 1000, a Commit QC signed by 3 of 4",
        "n4",
        proof(&direct, &[]),
        "ok",
        Some(chain_ok(&[h0])),
    ));
    let chain_qc = commit_qc(&n4, &all, view_of(1_003), hash(h3));
    cases.push(case(
        "valid_chain",
        "D = T+3 = 1003 signed by 4 of 4, headers 1003 down to 1000",
        "n4",
        proof(&payload(&chain_qc, &[h3, h2, h1, h0]), &[]),
        "ok",
        Some(chain_ok(&[h3, h2, h1, h0])),
    ));
    let state_qc = commit_qc(&n4, &[0, 2, 3], view_of(1_002), hash(h2));
    let state_chain = payload(&state_qc, &[h2, h1, h0]);
    let account = StateEntry { anchor: 1, address: world.alice, kind: StateKind::Account, proof: world.account_proof(world.alice) };
    let contract = StateEntry {
        anchor: 1,
        address: world.contract,
        kind: StateKind::Account,
        proof: world.account_proof(world.contract),
    };
    let storage = StateEntry {
        anchor: 1,
        address: world.contract,
        kind: StateKind::Storage(world.slot),
        proof: world.slot_proof(),
    };
    let mut ok = chain_ok(&[h2, h1, h0]);
    ok.state = vec![
        StateJson {
            anchor: 1,
            anchor_number: 1_001,
            kind: "account",
            address: world.alice.to_string(),
            slot: None,
            nonce: Some(8),
            balance: Some(hex0x(&eth(1_400))),
            code_hash: Some(None),
            value: None,
            raw_value: hex0x(&encode_gov5_account_value(8, &eth(1_400), &[0; 32])),
        },
        StateJson {
            anchor: 1,
            anchor_number: 1_001,
            kind: "account",
            address: world.contract.to_string(),
            slot: None,
            nonce: Some(1),
            balance: Some(hex0x(&[0; 32])),
            code_hash: Some(Some(hex0x(keccak256(format!("{SEED_DOMAIN}/code")).as_slice()))),
            value: None,
            raw_value: hex0x(&encode_gov5_account_value(1, &[0; 32], &keccak256(format!("{SEED_DOMAIN}/code")).0)),
        },
        StateJson {
            anchor: 1,
            anchor_number: 1_001,
            kind: "storage",
            address: world.contract.to_string(),
            slot: Some(hex0x(world.slot.as_slice())),
            nonce: None,
            balance: None,
            code_hash: None,
            value: Some(hex0x(B256::with_last_byte(0x2a).as_slice())),
            raw_value: hex0x(B256::with_last_byte(0x2a).as_slice()),
        },
    ];
    cases.push(case(
        "valid_state",
        "D = T+2 = 1002 (signers 0, 2, 3); two accounts and a storage slot anchored at T+1 = 1001 (index 1), \
         whose stateRoot is the state after block 1000",
        "n4",
        proof(&state_chain, &[account.clone(), contract.clone(), storage.clone()]),
        "ok",
        Some(ok),
    ));
    let reproposed = commit_qc(&n4, &three, view_of(1_000) + 3, hash(h0));
    cases.push(case(
        "header_view_below_qc_view",
        "the QC's view is 3 above the view in header 1000: a re-proposal of a locked block (AM38 item 6)",
        "n4",
        proof(&payload(&reproposed, &[h0]), &[]),
        "ok",
        Some(chain_ok(&[h0])),
    ));
    let n6_chain = build_chain(&n6, 1_000, 1_000, |n| keccak256(format!("{SEED_DOMAIN}/n6-state/{n}")));
    let n6_head = &n6_chain[0];
    cases.push(case(
        "n6_five_of_six",
        "the n = 6 pins (q = 5), a QC signed by 5 of 6",
        "n6",
        proof(&payload(&commit_qc(&n6, &[0, 1, 2, 4, 5], view_of(1_000), hash(n6_head)), &[n6_head]), &[]),
        "ok",
        Some(chain_ok(&[n6_head])),
    ));

    // ---- link: the view bound ----
    cases.push(case(
        "header_view_above_qc_view",
        "a valid QC whose view is one below the view in header 1000",
        "n4",
        proof(&payload(&commit_qc(&n4, &three, view_of(1_000) - 1, hash(h0)), &[h0]), &[]),
        "link",
        None,
    ));

    // ---- signatures in the wrong domain or over the wrong preimage ----
    let vote_sig = n4.aggregate(&three, &vote_signing_message(identity(), view_of(1_000), hash(h0)));
    cases.push(case(
        "wrong_domain_vote",
        "the same QC signed in phase 0x02 (the 88-byte Vote preimage): a PrepareQC",
        "n4",
        proof(&payload(&qc_wire(view_of(1_000), hash(h0), &vote_sig.to_bytes(), &bitmap(4, &three)), &[h0]), &[]),
        "prepare_domain",
        None,
    ));
    let other_identity = |chain_id: u64, genesis: B256| H2V4ChainIdentity { chain_id, genesis_hash: genesis };
    for (name, description, id) in [
        (
            "preimage_wrong_chain_id",
            "the proof's fields match the pins; the signature is over chain id 1144",
            other_identity(CHAIN_ID + 1, genesis_hash()),
        ),
        (
            "preimage_wrong_genesis",
            "the proof's fields match the pins; the signature is over another genesis hash",
            other_identity(CHAIN_ID, keccak256("another genesis")),
        ),
    ] {
        let sig = n4.aggregate(&three, &commit_signing_message(id, view_of(1_000), hash(h0), B256::ZERO));
        cases.push(case(
            name,
            description,
            "n4",
            proof(&payload(&qc_wire(view_of(1_000), hash(h0), &sig.to_bytes(), &bitmap(4, &three)), &[h0]), &[]),
            "bad_signature",
            None,
        ));
    }
    cases.push(case(
        "other_set_same_size",
        "a valid Commit QC from a different 4-key set (seeds other-n4)",
        "n4",
        proof(&payload(&commit_qc(&other, &three, view_of(1_000), hash(h0)), &[h0]), &[]),
        "bad_signature",
        None,
    ));

    // ---- format: the container ----
    let valid = proof(&direct, &[]);
    let with = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = valid.clone();
        edit(&mut bytes);
        bytes
    };
    cases.push(case(
        "wrong_chain_id",
        "valid_direct with the proof's chain id 1144",
        "n4",
        encode_light_client_proof_v1(CHAIN_ID + 1, genesis_hash(), B256::ZERO, &direct, &[]),
        "format",
        None,
    ));
    cases.push(case(
        "wrong_genesis",
        "valid_direct with another genesis hash in the proof",
        "n4",
        encode_light_client_proof_v1(CHAIN_ID, keccak256("another genesis"), B256::ZERO, &direct, &[]),
        "format",
        None,
    ));
    cases.push(case("unknown_scheme", "valid_direct with scheme 0x02", "n4", with(&|b| b[4] = 2), "format", None));
    cases.push(case("scheme_zero", "valid_direct with the reserved scheme 0x00", "n4", with(&|b| b[4] = 0), "format", None));
    cases.push(case("trailing_bytes", "valid_direct and one more byte", "n4", with(&|b| b.push(0)), "format", None));

    // ---- format: the QC ----
    for (name, description, view, block) in [
        ("qc_view_zero", "a QC at view 0, otherwise valid and signed", 0, hash(h0)),
        ("qc_view_max", "a QC at view 2^64-1, otherwise valid and signed", u64::MAX, hash(h0)),
        ("zero_block_hash", "a QC on the zero block hash, signed", view_of(1_000), B256::ZERO),
    ] {
        cases.push(case(
            name,
            description,
            "n4",
            proof(&payload(&commit_qc(&n4, &three, view, block), &[h0]), &[]),
            "format",
            None,
        ));
    }
    cases.push(case(
        "zero_headers",
        "valid_direct's QC with header_count 0: a bare QC",
        "n4",
        proof(&payload(&direct_qc, &[]), &[]),
        "format",
        None,
    ));
    let short = make_header(
        &n4,
        HeaderSpec {
            number: 1_000,
            parent: h0.parent_hash,
            view: view_of(1_000),
            parent_qc: (view_of(1_000) - 2, h0.parent_hash),
            state_root: h0.state_root,
            registry_root: false,
            salt: 0,
        },
    );
    cases.push(case(
        "header_23_fields",
        "a 23-element header (no mobileRegistryRoot) under a valid QC on its hash",
        "n4",
        proof(&payload(&commit_qc(&n4, &three, view_of(1_000), hash(&short)), &[&short]), &[]),
        "format",
        None,
    ));

    // ---- quorum ----
    cases.push(case(
        "under_quorum",
        "a valid aggregate of 2 of 4",
        "n4",
        proof(&payload(&commit_qc(&n4, &[1, 3], view_of(1_000), hash(h0)), &[h0]), &[]),
        "quorum",
        None,
    ));
    cases.push(case(
        "n6_four_of_six",
        "the n = 6 pins, a valid aggregate of 4 of 6",
        "n6",
        proof(&payload(&commit_qc(&n6, &[0, 1, 2, 3], view_of(1_000), hash(n6_head)), &[n6_head]), &[]),
        "quorum",
        None,
    ));
    let direct_sig = n4.aggregate(&three, &commit_signing_message(identity(), view_of(1_000), hash(h0), B256::ZERO));
    let with_bitmap = |bitmap: Vec<u8>| {
        proof(&payload(&qc_wire(view_of(1_000), hash(h0), &direct_sig.to_bytes(), &bitmap), &[h0]), &[])
    };
    cases.push(case("bitmap_all_zero", "count 4, no bit set", "n4", with_bitmap(bitmap(4, &[])), "quorum", None));

    // ---- bitmap ----
    cases.push(case(
        "bitmap_count_mismatch",
        "count 5 over a 4-key set, bits 0-2",
        "n4",
        with_bitmap(bitmap(5, &three)),
        "bitmap",
        None,
    ));
    cases.push(case(
        "bitmap_padding_bit",
        "count 4, bits 0-2 and padding bit 7",
        "n4",
        with_bitmap(bitmap(8, &[0, 1, 2, 7]).iter().enumerate().map(|(i, b)| if i == 0 { 4 } else { *b }).collect()),
        "bitmap",
        None,
    ));
    cases.push(case(
        "bitmap_bit_beyond_n",
        "count 4, bits 0-2 and bit 4 (the first index at n)",
        "n4",
        with_bitmap(bitmap(8, &[0, 1, 2, 4]).iter().enumerate().map(|(i, b)| if i == 0 { 4 } else { *b }).collect()),
        "bitmap",
        None,
    ));

    // ---- format: the signature ----
    let with_signature = |signature: &[u8]| {
        proof(&payload(&qc_wire(view_of(1_000), hash(h0), signature, &bitmap(4, &three)), &[h0]), &[])
    };
    let mut identity_point = [0u8; 96];
    identity_point[0] = 0xc0;
    cases.push(case("sig_identity", "the compressed identity of G2", "n4", with_signature(&identity_point), "format", None));
    cases.push(case(
        "sig_not_in_subgroup",
        "a point on the G2 twist outside the subgroup (x = (k, 0), the first k on the curve)",
        "n4",
        with_signature(&non_subgroup_signature()),
        "format",
        None,
    ));
    let mut non_canonical = [0xffu8; 96];
    non_canonical[0] = 0x9f;
    cases.push(case(
        "sig_non_canonical",
        "compression flag set, x.c1 = 2^381 - 1, not a field element",
        "n4",
        with_signature(&non_canonical),
        "format",
        None,
    ));

    // ---- Rule A ----
    let changes = keccak256("validator changes");
    let rule_a_sig = n4.aggregate(&three, &commit_signing_message(identity(), view_of(1_000), hash(h0), changes));
    cases.push(case(
        "nonzero_changes_hash",
        "changes_hash non-zero and a valid aggregate over the 120-byte preimage carrying it",
        "n4",
        encode_light_client_proof_v1(
            CHAIN_ID,
            genesis_hash(),
            changes,
            &payload(&qc_wire(view_of(1_000), hash(h0), &rule_a_sig.to_bytes(), &bitmap(4, &three)), &[h0]),
            &[],
        ),
        "rule_a",
        None,
    ));

    // ---- link ----
    let stranger = make_header(
        &n4,
        HeaderSpec {
            number: 1_002,
            parent: hash(h1),
            view: view_of(1_002),
            parent_qc: (view_of(1_001), hash(h1)),
            state_root: keccak256("another state"),
            registry_root: true,
            salt: 9,
        },
    );
    cases.push(case(
        "broken_parent_link",
        "headers 1003, 1002', 1001, 1000 where 1002' is a sibling of 1002: 1003's parentHash is not its hash",
        "n4",
        proof(&payload(&chain_qc, &[h3, &stranger, h1, h0]), &[]),
        "link",
        None,
    ));
    cases.push(case(
        "first_header_not_qc_block",
        "a valid QC on 1001 over header 1000 alone",
        "n4",
        proof(&payload(&commit_qc(&n4, &three, view_of(1_001), hash(h1)), &[h0]), &[]),
        "link",
        None,
    ));
    let jumper = make_header(
        &n4,
        HeaderSpec {
            number: 1_003,
            parent: hash(h1),
            view: view_of(1_003),
            parent_qc: (view_of(1_001), hash(h1)),
            state_root: state_root(1_003),
            registry_root: true,
            salt: 0,
        },
    );
    cases.push(case(
        "number_gap",
        "a header numbered 1003 whose parentHash is 1001's, over 1001 and 1000: the parent link holds, the number does not",
        "n4",
        proof(&payload(&commit_qc(&n4, &three, view_of(1_003), hash(&jumper)), &[&jumper, h1, h0]), &[]),
        "link",
        None,
    ));

    // ---- state ----
    let state_case = |entries: &[StateEntry]| proof(&state_chain, entries);
    let mut flipped = QmdbProof::decode(&account.proof).expect("decodes");
    flipped.twig_path[0][0] ^= 1;
    let bad = StateEntry { proof: flipped.encode().expect("encodes"), ..account.clone() };
    cases.push(case(
        "bad_state_proof",
        "valid_state's account proof with one bit of its first twig sibling flipped",
        "n4",
        state_case(&[bad, storage.clone()]),
        "state",
        None,
    ));
    cases.push(case(
        "state_key_mismatch",
        "an entry for another address (0xb0..b0, in the tree) carrying Alice's proof",
        "n4",
        state_case(&[StateEntry { address: world.bob, ..account.clone() }]),
        "state",
        None,
    ));
    cases.push(case(
        "wrong_anchor_root",
        "valid_state's account entry anchored at index 0 (header 1002, another stateRoot)",
        "n4",
        state_case(&[StateEntry { anchor: 0, ..account.clone() }]),
        "state",
        None,
    ));
    cases.push(case(
        "anchor_out_of_range",
        "an anchor equal to header_count (3)",
        "n4",
        state_case(&[StateEntry { anchor: 3, ..account.clone() }]),
        "state",
        None,
    ));
    cases.push(case(
        "inactive_leaf",
        "a correct path to Alice's frozen first leaf, superseded by her second: its active bit is clear",
        "n4",
        state_case(&[StateEntry { proof: world.inactive_proof(), ..account.clone() }]),
        "state",
        None,
    ));

    // ---- follow-ups: one refusal per decode or chain rule ----
    let mut no_view = h0.clone();
    no_view.extra_data = Bytes::from_static(b"no N42H magic: this header names no view");
    cases.push(case(
        "first_header_no_view",
        "a 24-element header whose extra data has no N42H magic, under a valid QC on its hash",
        "n4",
        proof(&payload(&commit_qc(&n4, &three, view_of(1_000), hash(&no_view)), &[&no_view]), &[]),
        "link",
        None,
    ));
    let mut padded_rlp = rlp(h0).to_vec();
    padded_rlp.push(0);
    cases.push(case(
        "header_rlp_trailing_bytes",
        "valid_direct with one byte after header 1000's RLP list, inside its length frame",
        "n4",
        proof(
            &CommitQcResponse { qc: direct_qc.clone(), headers: vec![padded_rlp.into()] }.encode().expect("payload"),
            &[],
        ),
        "format",
        None,
    ));
    let long = build_chain(&n4, 1_000, 1_256, state_root);
    let long_desc: Vec<Bytes> = long.iter().rev().map(rlp).collect();
    let long_top = long.last().expect("a header");
    cases.push(case(
        "header_count_257",
        "a valid QC on block 1256 with the 257 linked headers 1256 down to 1000",
        "n4",
        proof(
            &CommitQcResponse { qc: commit_qc(&n4, &three, view_of(1_256), hash(long_top)), headers: long_desc }
                .encode_capped(257)
                .expect("payload"),
            &[],
        ),
        "format",
        None,
    ));
    let direct_bytes = direct_sig.to_bytes();
    cases.push(case(
        "sig_length_95",
        "valid_direct's aggregate without its last byte",
        "n4",
        with_signature(&direct_bytes[..95]),
        "format",
        None,
    ));
    let mut longer = direct_bytes.to_vec();
    longer.push(0);
    cases.push(case(
        "sig_length_97",
        "valid_direct's aggregate and one more byte",
        "n4",
        with_signature(&longer),
        "format",
        None,
    ));
    let mut padded_qc = direct_qc.clone();
    padded_qc.push(0);
    cases.push(case(
        "qc_trailing_bytes",
        "valid_direct's QC wire and one more byte, counted by qc_len",
        "n4",
        proof(&payload(&padded_qc, &[h0]), &[]),
        "format",
        None,
    ));
    let mut kind_three = Vec::new();
    StateEntry { anchor: 1, address: world.alice, kind: StateKind::Account, proof: world.account_proof(world.alice) }
        .encode_into(&mut kind_three);
    kind_three[2] = 3;
    let mut kind_three_proof = proof(&state_chain, &[]);
    let count_at = kind_three_proof.len() - 2;
    kind_three_proof[count_at..].copy_from_slice(&1u16.to_le_bytes());
    kind_three_proof.extend_from_slice(&kind_three);
    cases.push(case(
        "state_kind_3",
        "valid_state's chain with one entry of kind 3 (an account entry's bytes with the kind changed)",
        "n4",
        kind_three_proof,
        "format",
        None,
    ));
    // A second small state whose leaves break the value encodings; its
    // proofs verify, the values do not decode.
    let odd = OddWorld::new();
    let odd_root = B256::from(odd.tree.root());
    let odd_chain = build_chain(&n4, 1_000, 1_001, |n| {
        if n == 1_001 {
            odd_root
        } else {
            keccak256(format!("{SEED_DOMAIN}/odd-state/{n}"))
        }
    });
    let odd_top = &odd_chain[1];
    let odd_payload = payload(&commit_qc(&n4, &three, view_of(1_001), hash(odd_top)), &[odd_top, &odd_chain[0]]);
    cases.push(case(
        "storage_value_not_32_bytes",
        "a storage slot whose proven leaf value is 31 bytes; the proof verifies under header 1001's stateRoot",
        "n4",
        proof(
            &odd_payload,
            &[StateEntry {
                anchor: 0,
                address: odd.contract,
                kind: StateKind::Storage(odd.slot),
                proof: odd.prove(gov5_storage_key(&odd.contract.0 .0, &odd.slot.0)),
            }],
        ),
        "state",
        None,
    ));
    cases.push(case(
        "account_leaf_non_minimal",
        "an account whose proven MarshalV2 leaf is 02 02 00 0a (a balance with a leading zero byte); the proof verifies",
        "n4",
        proof(
            &odd_payload,
            &[StateEntry {
                anchor: 0,
                address: odd.account,
                kind: StateKind::Account,
                proof: odd.prove(gov5_account_key(&odd.account.0 .0)),
            }],
        ),
        "state",
        None,
    ));
    cases.push(case(
        "bitmap_empty_field",
        "valid_direct with a zero-length bitmap field (the genesis QC's wire spelling)",
        "n4",
        with_bitmap(Vec::new()),
        "bitmap",
        None,
    ));

    let mut sets = std::collections::BTreeMap::new();
    sets.insert("n4", SetJson::of("n4", &n4));
    sets.insert("n6", SetJson::of("n6", &n6));
    sets.insert("other-n4", SetJson::of("other-n4", &other));
    let file = ProofFileJson {
        schema: "n42-light-client-proof-v1",
        spec: "docs/spec/LIGHT_CLIENT_PROOF_V1.md",
        generator: "cargo run -p n42-h2-consensus --example light_client_vectors",
        chain_id: CHAIN_ID,
        genesis_hash: hex0x(genesis_hash().as_slice()),
        genesis_hash_rule: format!("keccak256(\"{SEED_DOMAIN}/genesis\")"),
        validator_public_keys: n4.public_hex(),
        validator_sets: sets,
        notes: vec![
            "A case's pins are chain_id, genesis_hash and validator_sets[pins].validator_public_keys in order.",
            "expect is ok or a section 6 error tag. For ok, final_hashes and final_numbers list every header, the QC's block first; state lists the proven values in entry order.",
            "other-n4 is never pinned: it signs other_set_same_size.",
            "bitmap_padding_bit and bitmap_bit_beyond_n differ only in which padding bit is set (7 and 4); with count == n every bit at or beyond n is a padding bit.",
            "bitmap_all_zero is canonical but has no signer: a quorum refusal, as the section 6 table says.",
        ],
        cases,
    };
    let proof_json = to_json(&file);
    let phone_json = to_json(&phone_vectors(&n4, &chain));
    let mut sums = String::new();
    for (name, bytes) in [(PHONE_FILE, &phone_json), (PROOF_FILE, &proof_json)] {
        sums.push_str(&format!("{}  {name}\n", hex::encode(Sha256::digest(bytes))));
    }
    Generated { proof_json, phone_json, sums: sums.into_bytes() }
}

fn to_json<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(value).expect("serialises");
    out.push(b'\n');
    out
}

#[derive(Serialize)]
struct PhoneRecordJson {
    signed_floor: u64,
    /// Heights signed, with the hash signed at each.
    signed: Vec<(u64, String)>,
    /// Whether the record was read back from durable storage (a restart).
    reloaded: bool,
    /// Whether the key was restored without its record.
    restored: bool,
}

#[derive(Serialize)]
struct PhoneCaseJson {
    name: String,
    description: String,
    rule: &'static str,
    /// Header H's RLP, as the packet carries it.
    header_h_rlp: String,
    /// The packet's block hash.
    packet_block_hash: String,
    /// The proof the packet carries (section 4, n4 pins).
    proof_hex: String,
    /// The receipts root the phone computed re-executing H.
    computed_receipts_root: String,
    /// The phone's durable record before this packet.
    record: PhoneRecordJson,
    /// The packet's transactions as canonical EIP-2718 bytes; absent means
    /// an empty list.
    #[serde(skip_serializing_if = "Option::is_none")]
    transactions: Option<Vec<String>>,
    expect: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Serialize)]
struct PhoneFileJson {
    schema: &'static str,
    spec: &'static str,
    generator: &'static str,
    chain_id: u64,
    genesis_hash: String,
    validator_public_keys: Vec<String>,
    notes: Vec<&'static str>,
    cases: Vec<PhoneCaseJson>,
    receipt_vectors: Vec<ReceiptVectorJson>,
}

/// Section 5's Profile-1 receipt: a BLS min-pk signature under the POP DST
/// over `hash 32 || number u64 LE || receiptsRoot 32`.
#[derive(Serialize)]
struct ReceiptVectorJson {
    id: &'static str,
    description: &'static str,
    /// `KeyGen(ikm)`; the secret scalar is `secret_key_hex`.
    ikm_rule: String,
    secret_key_hex: String,
    public_key_hex: String,
    block_hash: String,
    block_number: u64,
    block_number_hex: &'static str,
    receipts_root: String,
    dst: &'static str,
    message_hex: String,
    signature_hex: String,
}

/// The fixed receipt vector, signed here with h2-primitives' BLS (the POP
/// ciphersuite); `n42-mobileverify` has a test that its own signer
/// reproduces `signature_hex` byte for byte.
fn receipt_vectors() -> Vec<ReceiptVectorJson> {
    let rule = format!("sha256(\"{SEED_DOMAIN}/receipt-v1/key\")");
    let ikm: [u8; 32] = Sha256::digest(format!("{SEED_DOMAIN}/receipt-v1/key").as_bytes()).into();
    let sk = BlsSecretKey::key_gen(&ikm).expect("seeded key");
    let block_hash = keccak256(format!("{SEED_DOMAIN}/receipt-v1/block-hash"));
    let receipts_root = keccak256(format!("{SEED_DOMAIN}/receipt-v1/receipts-root"));
    let number: u64 = 0x0102030405060708;
    let mut message = Vec::with_capacity(72);
    message.extend_from_slice(block_hash.as_slice());
    message.extend_from_slice(&number.to_le_bytes());
    message.extend_from_slice(receipts_root.as_slice());
    let sig = sk.sign_h2_v4(&message);
    vec![ReceiptVectorJson {
        id: "receipt_v1_fixed",
        description: "one Profile-1 receipt; timestamp_ms is not signed. The number's bytes are 08 07 .. 01 in the message.",
        ikm_rule: format!("{rule}; BLS key = KeyGen(ikm)"),
        secret_key_hex: hex0x(&sk.to_bytes()),
        public_key_hex: hex0x(&sk.public_key().to_bytes()),
        block_hash: hex0x(block_hash.as_slice()),
        block_number: number,
        block_number_hex: "0x0102030405060708",
        receipts_root: hex0x(receipts_root.as_slice()),
        dst: "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_",
        message_hex: hex0x(&message),
        signature_hex: hex0x(&sig.to_bytes()),
    }]
}

/// Section 5's vectors, as data: a packet for H = 1000 and what the phone
/// must do with it. `chain` is the main chain 1000..=1003.
fn phone_vectors(n4: &KeySet, chain: &[N42Header]) -> PhoneFileJson {
    let [h, h1, h2] = [&chain[0], &chain[1], &chain[2]];
    let hash = |h: &N42Header| h.hash_slow();
    let three = [0usize, 1, 2];
    let proof_for = |top: &N42Header, below: &[&N42Header]| {
        let mut headers = vec![top];
        headers.extend_from_slice(below);
        hex0x(&proof(&payload(&commit_qc(n4, &three, view_of(top.number), hash(top)), &headers), &[]))
    };
    let fresh = || PhoneRecordJson { signed_floor: 0, signed: Vec::new(), reloaded: false, restored: false };
    let base = |name: &str, description: &str, rule: &'static str, proof_hex: String, expect: &'static str| PhoneCaseJson {
        name: name.to_owned(),
        description: description.to_owned(),
        rule,
        header_h_rlp: hex0x(&rlp(h)),
        packet_block_hash: hex0x(hash(h).as_slice()),
        proof_hex,
        computed_receipts_root: hex0x(h1.receipts_root.as_slice()),
        record: fresh(),
        transactions: None,
        expect,
        reason: None,
    };
    let mut cases = vec![
        base("proof_for_h_plus_1", "a CommitQC on H+1 with header H+1", "5.1", proof_for(h1, &[]), "ok"),
        base(
            "proof_for_h_plus_2",
            "a CommitQC on H+2 with headers H+2 down to H+1",
            "5.1",
            proof_for(h2, &[h1]),
            "ok",
        ),
        PhoneCaseJson {
            reason: Some("the proof's target is H, not H+1"),
            ..base("proof_target_is_h", "a CommitQC on H+1 with headers H+1 down to H: the target is H", "5.1", proof_for(h1, &[h]), "refuse")
        },
    ];
    // A sibling of H: same number, another hash; H+1's parent is H.
    let sibling = make_header(
        n4,
        HeaderSpec {
            number: h.number,
            parent: h.parent_hash,
            view: view_of(h.number),
            parent_qc: (view_of(h.number) - 2, h.parent_hash),
            state_root: h.state_root,
            registry_root: true,
            salt: 7,
        },
    );
    cases.push(PhoneCaseJson {
        header_h_rlp: hex0x(&rlp(&sibling)),
        packet_block_hash: hex0x(hash(&sibling).as_slice()),
        reason: Some("header(H+1).parentHash is not keccak256(RLP(header H))"),
        ..base("parent_hash_mismatch", "the packet's header H is a sibling of the final H", "5.1", proof_for(h1, &[]), "refuse")
    });
    cases.push(PhoneCaseJson {
        computed_receipts_root: hex0x(h.receipts_root.as_slice()),
        reason: Some("the computed receipts root is header H's, not header(H+1).receiptsRoot"),
        ..base(
            "receipts_root_of_h_not_h_plus_1",
            "the computed receipts root matches header H but not header H+1",
            "5.2",
            proof_for(h1, &[]),
            "refuse",
        )
    });
    cases.push(PhoneCaseJson {
        record: PhoneRecordJson { signed_floor: 0, signed: vec![(h.number, hex0x(hash(h).as_slice()))], reloaded: false, restored: false },
        ..base("resign_same_hash", "H was signed with this hash before: re-signing it is allowed", "5.3", proof_for(h1, &[]), "ok")
    });
    cases.push(PhoneCaseJson {
        record: PhoneRecordJson {
            signed_floor: 0,
            signed: vec![(h.number, hex0x(hash(&sibling).as_slice()))],
            reloaded: true,
            restored: false,
        },
        reason: Some("another hash was signed at H (record read back after a restart)"),
        ..base(
            "second_hash_after_restart",
            "after a simulated restart the durable record holds another hash at H",
            "5.3",
            proof_for(h1, &[]),
            "refuse",
        )
    });
    cases.push(PhoneCaseJson {
        record: PhoneRecordJson { signed_floor: h.number, signed: Vec::new(), reloaded: false, restored: true },
        reason: Some("H is at or below signed_floor"),
        ..base(
            "restored_key_at_or_below_floor",
            "a key restored without its record set signed_floor = H at restore time",
            "5.3",
            proof_for(h1, &[]),
            "refuse",
        )
    });
    // Transaction binding (5.2): a phone-only H' = 1000 whose transactionsRoot
    // is the ordered root of real transactions (the main chain's H has an empty
    // list, so the proof vectors stay as they are), with its child H'+1.
    let txs = phone_transactions();
    let tx_bytes = canonical_bytes(&txs);
    let tx_root = alloy_consensus::proofs::calculate_transaction_root(&txs);
    let spec_h = HeaderSpec {
        number: h.number,
        parent: h.parent_hash,
        view: view_of(h.number),
        parent_qc: (view_of(h.number) - 2, h.parent_hash),
        state_root: h.state_root,
        registry_root: true,
        salt: 0,
    };
    let h_tx = make_header_with_tx_root(n4, spec_h, tx_root);
    let h1_tx = make_header(
        n4,
        HeaderSpec {
            number: h1.number,
            parent: hash(&h_tx),
            view: view_of(h1.number),
            parent_qc: (view_of(h.number), hash(&h_tx)),
            state_root: h1.state_root,
            registry_root: true,
            salt: 0,
        },
    );
    let tx_case = |name: &str, description: &str, list: &[Vec<u8>], expect: &'static str| PhoneCaseJson {
        header_h_rlp: hex0x(&rlp(&h_tx)),
        packet_block_hash: hex0x(hash(&h_tx).as_slice()),
        transactions: Some(list.iter().map(|t| hex0x(t)).collect()),
        ..base(name, description, "5.2", proof_for(&h1_tx, &[]), expect)
    };
    // The same type-4 with its authorization list dropped.
    let mut dropped = tx_bytes.clone();
    dropped[2] = canonical_bytes(&[type4(Vec::new())]).remove(0);
    cases.push(tx_case(
        "accept_tx_root_match",
        "header H's transactionsRoot is the ordered root of the packet's legacy, EIP-1559 and type-4 (one authorization) transactions",
        &tx_bytes,
        "ok",
    ));
    cases.push(PhoneCaseJson {
        reason: Some("tx_root: the recomputed transactions root is not header(H).transactionsRoot"),
        ..tx_case(
            "refuse_tx_root_mismatch",
            "the type-4 transaction is re-encoded without its authorization list: the recomputed root differs from header H's",
            &dropped,
            "refuse",
        )
    });
    PhoneFileJson {
        schema: "n42-light-client-phone-v1",
        spec: "docs/spec/LIGHT_CLIENT_PROOF_V1.md section 5",
        generator: "cargo run -p n42-h2-consensus --example light_client_vectors",
        chain_id: CHAIN_ID,
        genesis_hash: hex0x(genesis_hash().as_slice()),
        validator_public_keys: n4.public_hex(),
        notes: vec![
            "Data only: H = 1000 of the proof vectors' main chain. Every proof_hex passes section 4 under these pins; the refusals are section 5's.",
            "number is header H's; a packet carries no separate number field.",
            "record is the phone's durable per-(chain_id, G) record before the packet; expect is whether the phone signs.",
        ],
        cases,
        receipt_vectors: receipt_vectors(),
    }
}
