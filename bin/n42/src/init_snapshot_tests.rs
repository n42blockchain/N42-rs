// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the snapshot initialiser: the header and dump parsers, the
//! refusals of `init`, and `write_state_v2` against a real (temporary) datadir.

use super::*;
use alloy_primitives::{hex, Bytes};
use reth_db_api::{cursor::DbDupCursorRO, transaction::DbTx};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

thread_local! {
    /// The QMDB storage mode `init` takes off profile 1 on this test's
    /// thread, instead of `N42_QMDB_ENTRY_FILE` (process-wide).
    pub(super) static FILE_MODE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// The genesis accounts beside `0x01` that [`genesis_json`] writes on this
    /// test's thread, as members of its `alloc`.
    static GENESIS_ALLOC: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
    /// Called on this test's thread at each named step of `init`, with the
    /// QMDB directory.
    static AT_STEP: std::cell::RefCell<Option<StepHook>> = const { std::cell::RefCell::new(None) };
}

type StepHook = Box<dyn FnMut(&str, &std::path::Path)>;

pub(super) fn at_step(step: &str, qmdb_dir: &std::path::Path) {
    AT_STEP.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(step, qmdb_dir);
        }
    });
}

/// A unique scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "n42-init-snapshot-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn genesis_json(scheme: Option<&str>) -> String {
    let scheme_field = scheme.map(|s| format!(r#", "stateScheme": "{s}""#)).unwrap_or_default();
    let alloc = GENESIS_ALLOC.with_borrow(Clone::clone);
    format!(
        r#"{{
            "config": {{ "chainId": 1143, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
                         "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0,
                         "petersburgBlock": 0, "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0,
                         "terminalTotalDifficulty": 0, "shanghaiTime": 0, "cancunTime": 0{scheme_field} }},
            "alloc": {{ "0x0000000000000000000000000000000000000001": {{ "balance": "0x64" }}{alloc} }},
            "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0",
            "extraData": "0x", "nonce": "0x0",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "number": "0x0", "gasUsed": "0x0",
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
        }}"#
    )
}

fn header_rlp(header: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    alloy_rlp::Encodable::encode(header, &mut out);
    out
}

fn sample_header() -> Header {
    Header { number: 7, gas_limit: 30_000_000, timestamp: 1_234, ..Default::default() }
}

/// Each test datadir's MDBX map: reth's default reserves 8 TB of address
/// space per open environment, and the tests running in parallel opened
/// enough of them at once to fail an open with ENOMEM.
const TEST_DB_MAX_SIZE: &str = "4GB";

fn init_args(scratch: &Scratch, scheme: Option<&str>) -> InitArgs {
    let genesis = scratch.path("genesis.json");
    fs::write(&genesis, genesis_json(scheme)).unwrap();
    let mut args = InitArgs::parse_from([
        "init".to_owned(),
        "--chain".to_owned(),
        genesis.display().to_string(),
        "--datadir".to_owned(),
        scratch.path("datadir").display().to_string(),
        "--db.max-size".to_owned(),
        TEST_DB_MAX_SIZE.to_owned(),
        "--state".to_owned(),
        scratch.path("state.jsonl").display().to_string(),
        "--header".to_owned(),
        scratch.path("header.rlp").display().to_string(),
        "--qmdb".to_owned(),
        scratch.path("snapshot.bin").display().to_string(),
    ]);
    // Block 1, the one ancestor a snapshot at block 2 has.
    let ancestors = scratch.path("ancestors.hex");
    let mut rlp = Vec::new();
    alloy_rlp::Encodable::encode(&block_one(args.env.chain.genesis_hash()), &mut rlp);
    fs::write(&ancestors, hex::encode(rlp)).unwrap();
    args.ancestors = Some(ancestors);
    args
}

/// The chain's block 1.
fn block_one(genesis_hash: B256) -> n42_header::N42Header {
    Header { number: 1, parent_hash: genesis_hash, ..Default::default() }.into()
}

fn run_init(scratch: &Scratch) -> eyre::Result<()> {
    init(init_args(scratch, Some("qmdb")), reth_tasks::Runtime::test())
}

/// The snapshot's header: `number` and `root` are what the checks read.
fn write_header(scratch: &Scratch, number: u64, root: B256) {
    let parent_hash = block_one(init_args(scratch, Some("qmdb")).env.chain.genesis_hash()).hash_slow();
    let header = Header { number, parent_hash, state_root: root, ..Default::default() };
    fs::write(scratch.path("header.rlp"), header_rlp(&header)).unwrap();
}

fn root_line(root: B256) -> String {
    format!("{{\"root\":\"{root}\"}}\n")
}

#[test]
fn a_header_file_may_hold_raw_rlp() {
    let scratch = Scratch::new();
    let header = sample_header();
    let path = scratch.path("raw.rlp");
    fs::write(&path, header_rlp(&header)).unwrap();
    assert_eq!(read_header_from_file(&path).unwrap(), header.into());
}

#[test]
fn a_header_file_may_hold_hex_with_or_without_the_prefix_and_a_newline() {
    let scratch = Scratch::new();
    let header = sample_header();
    let hex_text = hex::encode(header_rlp(&header));
    for (name, text) in [
        ("prefixed", format!("0x{hex_text}\n")),
        ("bare", hex_text.clone()),
        ("padded", format!("  {hex_text}  \n")),
    ] {
        let path = scratch.path(name);
        fs::write(&path, text).unwrap();
        assert_eq!(read_header_from_file(&path).unwrap(), header.clone().into(), "{name}");
    }
}

#[test]
fn a_header_file_with_trailing_bytes_or_bad_content_is_refused() {
    let scratch = Scratch::new();
    let mut rlp = header_rlp(&sample_header());
    rlp.extend_from_slice(&[0, 0, 0]);
    let trailing = scratch.path("trailing.rlp");
    fs::write(&trailing, &rlp).unwrap();
    let err = read_header_from_file(&trailing).unwrap_err();
    assert!(err.to_string().contains("3 trailing bytes"), "{err}");

    let garbage = scratch.path("garbage.rlp");
    fs::write(&garbage, [0xff, 0x01, 0x02]).unwrap();
    let err = read_header_from_file(&garbage).unwrap_err();
    assert!(format!("{err:#}").contains("header RLP"), "{err:#}");

    let bad_hex = scratch.path("bad.hex");
    fs::write(&bad_hex, "0xzz").unwrap();
    let err = read_header_from_file(&bad_hex).unwrap_err();
    assert!(format!("{err:#}").contains("header hex"), "{err:#}");

    let empty = scratch.path("empty");
    fs::write(&empty, "").unwrap();
    assert!(read_header_from_file(&empty).is_err(), "an empty file is not a header");

    let err = read_header_from_file(&scratch.path("missing")).unwrap_err();
    assert!(format!("{err:#}").contains("header file"), "{err:#}");
}

#[test]
fn the_dump_lines_parse_as_reth_init_state_writes_them() {
    let root: RootLine = serde_json::from_str(&format!(r#"{{"root":"{}"}}"#, B256::repeat_byte(0xAB))).unwrap();
    assert_eq!(root.root, B256::repeat_byte(0xAB));

    let line = format!(
        r#"{{"address":"{}","balance":"0x10","nonce":3,"code":"0x6001","storage":{{"{}":"{}"}}}}"#,
        Address::repeat_byte(5),
        B256::with_last_byte(1),
        B256::with_last_byte(9)
    );
    let parsed: DumpLine = serde_json::from_str(&line).unwrap();
    assert_eq!(parsed.address, Address::repeat_byte(5));
    assert_eq!(parsed.account.balance, U256::from(16));
    assert_eq!(parsed.account.nonce, Some(3));
    assert_eq!(parsed.account.code, Some(Bytes::from_static(&[0x60, 0x01])));
    assert_eq!(parsed.account.storage.unwrap().len(), 1);

    assert!(serde_json::from_str::<DumpLine>(r#"{"balance":"0x1"}"#).is_err(), "an address is required");

    // Slots are spelt out, and none stands twice, whatever else is right.
    let with = |storage: &str| {
        serde_json::from_str::<DumpLine>(&format!(r#"{{"address":"{}","balance":"0x1","storage":{storage}}}"#, Address::repeat_byte(5)))
    };
    let (one, two) = (B256::with_last_byte(1), B256::with_last_byte(2));
    let slots = with(&format!(r#"{{"{one}":"0x09","{two}":"{one}"}}"#)).unwrap().account.storage.unwrap();
    assert_eq!(slots, BTreeMap::from([(one, B256::with_last_byte(9)), (two, one)]), "a short value is a number");
    assert_eq!(with("null").unwrap().account.storage, None);
    for (storage, text) in [
        (format!(r#"{{"{two}":"{one}","{one}":"{one}","{two}":"{one}"}}"#), format!("storage slot {two} stands twice")),
        (format!(r#"{{"{:x}":"{one}"}}"#, U256::from(1)), "storage slot \"1\" is not".to_owned()),
        (r#"{"0x":"0x01"}"#.to_owned(), "storage slot \"0x\" is not".to_owned()),
        (r#"{"0x1":"0x01"}"#.to_owned(), "storage slot \"0x1\" is not".to_owned()),
        (format!(r#"{{"{one}":"0x{}"}}"#, "01".repeat(33)), "a value of 33 bytes".to_owned()),
    ] {
        let err = with(&storage).unwrap_err().to_string();
        assert!(err.contains(&text), "{storage}: {err}");
    }
    assert!(serde_json::from_str::<RootLine>(r#"{"state":"0x1"}"#).is_err());
}

#[test]
fn only_qmdb_chains_pass_the_scheme_check() {
    let scratch = Scratch::new();
    let qmdb = init_args(&scratch, Some("qmdb"));
    require_qmdb(&qmdb.env.chain).expect("a qmdb chain");
    let mpt = init_args(&scratch, None);
    let err = require_qmdb(&mpt.env.chain).unwrap_err();
    assert!(err.to_string().contains("does not use the QMDB state scheme"), "{err}");
}

#[test]
fn init_refuses_a_chain_that_is_not_on_qmdb_before_touching_the_datadir() {
    let scratch = Scratch::new();
    let err = init(init_args(&scratch, None), reth_tasks::Runtime::test()).unwrap_err();
    assert!(err.to_string().contains("does not use the QMDB state scheme"), "{err}");
    assert!(!scratch.path("datadir").exists(), "nothing was created");
}

#[test]
fn init_reports_a_missing_header_file() {
    let scratch = Scratch::new();
    let err = run_init(&scratch).unwrap_err();
    assert!(format!("{err:#}").contains("header file"), "{err:#}");
}

#[test]
fn init_refuses_a_state_dump_with_another_root() {
    let scratch = Scratch::new();
    write_header(&scratch, 2, B256::repeat_byte(1));
    fs::write(scratch.path("state.jsonl"), root_line(B256::repeat_byte(2))).unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(err.to_string().contains("is not the header's state root"), "{err}");
}

#[test]
fn init_refuses_an_empty_malformed_or_missing_state_file() {
    let scratch = Scratch::new();
    write_header(&scratch, 2, B256::repeat_byte(1));
    fs::write(scratch.path("state.jsonl"), "").unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(err.to_string().contains("state file is empty"), "{err}");

    fs::write(scratch.path("state.jsonl"), "not json\n").unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(format!("{err:#}").contains("first line must be"), "{err:#}");

    fs::remove_file(scratch.path("state.jsonl")).unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(format!("{err:#}").contains("state file"), "{err:#}");
}

fn account_line(address: Address, balance: u64, code: Option<&[u8]>, slots: &[(u8, u8)]) -> String {
    let mut storage = BTreeMap::new();
    for (key, value) in slots {
        storage.insert(B256::with_last_byte(*key), B256::with_last_byte(*value));
    }
    let mut account = serde_json::json!({
        "address": address,
        "balance": format!("0x{balance:x}"),
        "nonce": 1,
    });
    if let Some(code) = code {
        account["code"] = serde_json::json!(Bytes::copy_from_slice(code));
    }
    if !storage.is_empty() {
        account["storage"] = serde_json::to_value(&storage).unwrap();
    }
    account.to_string()
}

/// The empty account (nonce 0, balance 0, no code) [`write_snapshot_files`]
/// keeps as a live `[0]` leaf.
const EMPTY: Address = Address::repeat_byte(0xEE);

/// What an exporter that emits empty accounts writes for one.
fn empty_line(address: Address) -> String {
    serde_json::json!({ "address": address, "balance": "0x0" }).to_string()
}

/// The words `init` refuses an empty-account leaf without a dump row with.
const UNROWED: &str = "empty-account leaves that the plain state does not carry; clients may compute different roots when one is touched — do not start; call the coordinator";

/// A provider factory over a fresh temporary datadir, genesis-initialised.
macro_rules! open_factory {
    ($scratch:expr) => {
        init_args(&$scratch, Some("qmdb"))
            .env
            .init::<N42Node>(AccessRights::RW, reth_tasks::Runtime::test())
            .expect("environment")
            .provider_factory
    };
}

#[test]
fn write_state_v2_stores_hashed_accounts_code_and_storage() {
    let scratch = Scratch::new();
    let factory = open_factory!(scratch);
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let lines = vec![
        Ok(account_line(alice, 1_000, None, &[])),
        Ok(String::new()),
        Ok(account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)])),
    ];
    let (accounts, slots) = write_state_v2(&factory, 1, lines.into_iter(), false, |_, _| Ok(())).expect("written");
    assert_eq!((accounts, slots), (2, 2));

    let provider = factory.provider().unwrap();
    let tx = provider.tx_ref();
    let stored = tx.get::<tables::HashedAccounts>(keccak256(alice)).unwrap().expect("alice");
    assert_eq!((stored.nonce, stored.balance, stored.bytecode_hash), (1, U256::from(1_000), None));
    let stored = tx.get::<tables::HashedAccounts>(keccak256(bob)).unwrap().expect("bob");
    let code_hash = keccak256(code);
    assert_eq!(stored.bytecode_hash, Some(code_hash));
    assert_eq!(tx.get::<tables::Bytecodes>(code_hash).unwrap().expect("code").original_byte_slice(), code);
    let mut cursor = tx.cursor_dup_read::<tables::HashedStorages>().unwrap();
    let entries: Vec<_> = cursor.walk_dup(Some(keccak256(bob)), None).unwrap().map(|r| r.unwrap().1).collect();
    assert_eq!(entries.len(), 2);
    for (key, value) in [(1u8, 11u64), (2, 22)] {
        let hashed = keccak256(B256::with_last_byte(key));
        assert!(entries.iter().any(|e| e.key == hashed && e.value == U256::from(value)), "slot {key}");
    }
}

#[test]
fn write_state_v2_names_a_bad_line_and_rejects_invalid_bytecode() {
    // A failed run leaves the changeset writer advanced, so each refusal gets
    // its own datadir.
    let failure = |lines: Vec<std::io::Result<String>>| {
        let scratch = Scratch::new();
        let factory = open_factory!(scratch);
        write_state_v2(&factory, 1, lines.into_iter(), false, |_, _| Ok(())).unwrap_err()
    };
    let err = failure(vec![Ok("{".to_owned())]);
    assert!(format!("{err:#}").contains("account line"), "{err:#}");

    // 0xEF-prefixed code is not valid contract bytecode.
    let line = account_line(Address::repeat_byte(3), 1, Some(&[0xEF, 0x01, 0x02]), &[]);
    let err = failure(vec![Ok(line)]);
    assert!(err.to_string().contains("invalid bytecode for"), "{err}");

    let err = failure(vec![Err(std::io::Error::other("disk gone"))]);
    assert!(err.to_string().contains("disk gone"), "{err}");
}

#[test]
fn write_state_v2_commits_in_chunks_without_losing_accounts() {
    let scratch = Scratch::new();
    let factory = open_factory!(scratch);
    // Two accounts of 60,000 slots overflow COMMIT_UNITS together, so the
    // second one starts a new chunk after the first is committed.
    let big = |address: Address| {
        let mut storage = serde_json::Map::new();
        for i in 0..60_000u32 {
            storage.insert(format!("{:#066x}", i + 1), serde_json::json!(format!("{:#066x}", 1)));
        }
        serde_json::json!({"address": address, "balance": "0x1", "storage": storage}).to_string()
    };
    let (first, second) = (Address::repeat_byte(0xC1), Address::repeat_byte(0xC2));
    let (accounts, slots) =
        write_state_v2(&factory, 1, vec![Ok(big(first)), Ok(big(second))].into_iter(), false, |_, _| Ok(())).expect("written");
    assert_eq!((accounts, slots), (2, 120_000));
    let provider = factory.provider().unwrap();
    for address in [first, second] {
        assert!(provider.tx_ref().get::<tables::HashedAccounts>(keccak256(address)).unwrap().is_some());
    }
    assert_eq!(provider.tx_ref().entries::<tables::HashedStorages>().unwrap(), 120_000);
}

/// The portable snapshot of a tree holding `alice` (nonce 1, 1,000 wei),
/// `bob` (nonce 1, 5 wei, `code`, slots 1 = 11 and 2 = 22) and the EIP-161
/// empty account [`EMPTY`] (leaf `[0]`; its dump row is [`empty_line`]), at
/// block 2 under `header`.
fn write_snapshot_files(scratch: &Scratch, alice: Address, bob: Address, code: &[u8]) -> Header {
    write_snapshot_files_at(scratch, alice, bob, code, None).inner
}

/// [`write_snapshot_files`] with the head optionally carrying gov5's slot
/// number and `mobileRegistryRoot` (header elements 23 and 24).
fn write_snapshot_files_at(
    scratch: &Scratch,
    alice: Address,
    bob: Address,
    code: &[u8],
    registry_root: Option<B256>,
) -> n42_header::N42Header {
    let parent = block_one(init_args(scratch, Some("qmdb")).env.chain.genesis_hash()).hash_slow();
    write_snapshot_files_on(scratch, alice, bob, code, registry_root, 2, parent)
}

/// [`write_snapshot_files_at`] at block `number` on `parent_hash`.
fn write_snapshot_files_on(
    scratch: &Scratch,
    alice: Address,
    bob: Address,
    code: &[u8],
    registry_root: Option<B256>,
    number: u64,
    parent_hash: B256,
) -> n42_header::N42Header {
    write_snapshot_files_with(scratch, alice, bob, code, registry_root, number, parent_hash, &[(EMPTY, vec![0])])
}

/// [`write_snapshot_files_on`] with `extra` as the account leaves beside alice's and bob's.
#[allow(clippy::too_many_arguments)]
fn write_snapshot_files_with(
    scratch: &Scratch,
    alice: Address,
    bob: Address,
    code: &[u8],
    registry_root: Option<B256>,
    number: u64,
    parent_hash: B256,
    extra: &[(Address, Vec<u8>)],
) -> n42_header::N42Header {
    use n42_twig_core::qmdb_compat::{
        encode_gov5_account_value, gov5_account_key, gov5_storage_key, QmdbCompatTree, QmdbPortableSnapshot,
        QmdbSlotEntry, QmdbSlotSnapshot,
    };
    let mut tree = QmdbCompatTree::new();
    let account = |balance: u64, code_hash: B256| {
        encode_gov5_account_value(1, &U256::from(balance).to_be_bytes::<32>(), &code_hash.0)
    };
    tree.set(gov5_account_key(&alice.0 .0), account(1_000, alloy_primitives::KECCAK256_EMPTY)).unwrap();
    tree.set(gov5_account_key(&bob.0 .0), account(5, keccak256(code))).unwrap();
    for (slot, value) in [(1u8, 11u8), (2, 22)] {
        let key = gov5_storage_key(&bob.0 .0, &B256::with_last_byte(slot).0);
        tree.set(key, B256::with_last_byte(value).to_vec()).unwrap();
    }
    for (address, leaf) in extra {
        tree.set(gov5_account_key(&address.0 .0), leaf.clone()).unwrap();
    }
    let header = n42_header::N42Header {
        inner: Header {
            number,
            parent_hash,
            state_root: B256::from(tree.root()),
            slot_number: registry_root.map(|_| number),
            // A root-carrying head is a post-Prague gov5 header: every
            // Prague field is set; the BAL hash is gov5's gap (native chains).
            ..if registry_root.is_some() {
                Header {
                    base_fee_per_gas: Some(7),
                    withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
                    blob_gas_used: Some(0),
                    excess_blob_gas: Some(0),
                    parent_beacon_block_root: Some(B256::repeat_byte(0x42)),
                    requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
                    ..Default::default()
                }
            } else {
                Header::default()
            }
        },
        mobile_registry_root: registry_root,
    };
    let mut rlp = Vec::new();
    alloy_rlp::Encodable::encode(&header, &mut rlp);
    fs::write(scratch.path("header.rlp"), rlp).unwrap();
    let snapshot = tree.snapshot();
    let chain = init_args(scratch, Some("qmdb")).env.chain;
    let portable = QmdbPortableSnapshot {
        chain_id: chain.chain().id(),
        genesis_hash: chain.genesis_hash().0,
        block_number: number,
        block_hash: header.hash_slow().0,
        root: tree.root(),
        slots: QmdbSlotSnapshot {
            next_slot: snapshot.next_slot,
            entries: snapshot
                .entries
                .iter()
                .enumerate()
                .map(|(slot, entry)| QmdbSlotEntry {
                    slot: slot as u64,
                    key: entry.key,
                    value: entry.value.clone(),
                    active: entry.active,
                })
                .collect(),
        },
    };
    fs::write(scratch.path("snapshot.bin"), portable.encode().unwrap()).unwrap();
    header
}

/// Audit 2026-10 round 3 (R3-P1): the dump's own first line was the only
/// check on it -- every account and slot went into the tables the node
/// executes on without being compared with the portable snapshot, so a
/// tampered or incomplete dump beside an honest header and snapshot made a
/// node that runs on the wrong state. Each row must be the snapshot's leaf,
/// and every live leaf but a retained empty account must be in the dump.
#[test]
fn init_refuses_a_dump_the_snapshot_does_not_authenticate() {
    // Both storage modes: the heap's decoded tree and the streamed entry file.
    for file_mode in [false, true] {
        FILE_MODE.set(Some(file_mode));
        refuses_a_dump_the_snapshot_does_not_authenticate(file_mode);
    }
    FILE_MODE.set(None);
}

fn refuses_a_dump_the_snapshot_does_not_authenticate(file_mode: bool) {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let run = |lines: &[String]| {
        let scratch = Scratch::new();
        let header = write_snapshot_files(&scratch, alice, bob, &code);
        let mut dump = root_line(header.state_root);
        for line in lines {
            dump.push_str(line);
            dump.push('\n');
        }
        fs::write(scratch.path("state.jsonl"), dump).unwrap();
        let result = run_init(&scratch);
        let qmdb = scratch.path("datadir").join("qmdb");
        if file_mode {
            // A refusal leaves no entry file or checkpoint, only its reason.
            assert_eq!(qmdb.join("entries.log").exists(), result.is_ok(), "{result:?}");
            assert_eq!(qmdb.join(REFUSED_MARKER).exists(), result.is_err(), "{result:?}");
        }
        result
    };
    let honest_bob = account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]);
    let empty = empty_line(EMPTY);
    run(&[account_line(alice, 1_000, None, &[]), honest_bob.clone(), empty.clone()]).expect("the honest dump");

    let err = run(&[account_line(alice, 1_001, None, &[]), honest_bob.clone(), empty.clone()]).unwrap_err();
    assert!(format!("{err:#}").contains("not authenticated"), "inflated balance: {err:#}");
    let err = run(&[account_line(alice, 1_000, None, &[]), account_line(bob, 5, Some(&code), &[(1, 11), (2, 23)])])
        .unwrap_err();
    assert!(format!("{err:#}").contains("not authenticated"), "changed slot: {err:#}");
    let err = run(&[account_line(alice, 1_000, None, &[]), account_line(bob, 5, Some(&code), &[(1, 11)])]).unwrap_err();
    assert!(format!("{err:#}").contains("incomplete"), "missing slot: {err:#}");
    // A zero-value slot row has no leaf to match but was written and counted.
    let zero_slot = account_line(bob, 5, Some(&code), &[(1, 11), (2, 22), (3, 0)]);
    let err = run(&[account_line(alice, 1_000, None, &[]), zero_slot, empty.clone()]).unwrap_err();
    assert!(format!("{err:#}").contains("is a zero-value row"), "zero slot: {err:#}");
    assert!(format!("{err:#}").contains(&format!("storage {bob} {}", B256::with_last_byte(3))), "names it: {err:#}");
    let err = run(&[honest_bob.clone(), empty]).unwrap_err();
    assert!(format!("{err:#}").contains("incomplete"), "missing account: {err:#}");
    // A repeated row cannot stand in for a missing one.
    let err = run(&[honest_bob.clone(), honest_bob]).unwrap_err();
    assert!(format!("{err:#}").contains("ascending"), "repeated account: {err:#}");
}

/// `HEADER_FIELD_PARITY.md` 7.1: a head sealed under `MobileAnchor` and
/// Glamsterdam carries `mobileRegistryRoot` at element 24. Decoded as
/// Ethereum's header it was refused (alloy stops at `slot_number`); decoded as
/// `N42Header` it keeps the root, so the head hashes to the chain's hash, the
/// portable snapshot (keyed by that hash) authenticates, and the stored head
/// is the one the chain sealed.
#[test]
fn init_starts_at_a_head_that_carries_a_registry_root() {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let registry_root = B256::repeat_byte(0x24);
    let scratch = Scratch::new();
    let header = write_snapshot_files_at(&scratch, alice, bob, &code, Some(registry_root));

    let read = read_header_from_file(&scratch.path("header.rlp")).unwrap();
    assert_eq!(read.mobile_registry_root, Some(registry_root));
    assert_eq!(read.slot_number, Some(2));
    assert_eq!(read.hash_slow(), header.hash_slow());
    assert_ne!(read.hash_slow(), header.inner.hash_slow(), "the root is part of the hash");
    let rlp = fs::read(scratch.path("header.rlp")).unwrap();
    assert!(
        <Header as alloy_rlp::Decodable>::decode(&mut rlp.as_slice()).is_err(),
        "Ethereum's header cannot hold element 24"
    );

    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(header.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    run_init(&scratch).expect("init at a root-carrying head");

    let args = init_args(&scratch, Some("qmdb"));
    let Environment { provider_factory, .. } =
        args.env.init::<N42Node>(AccessRights::RO, reth_tasks::Runtime::test()).unwrap();
    let provider = provider_factory.provider().unwrap();
    let stored = provider.header_by_number(2).unwrap().expect("the head is stored");
    assert_eq!(stored, header);
    assert_eq!(provider.block_hash(2).unwrap(), Some(header.hash_slow()));
}

/// CP1 section 7: H is told from a genesis sync by the stored bodies (genesis
/// and H only), which at H = 1 look like a synced node's first block, so a
/// snapshot below block 2 is refused -- before the datadir is opened, so a
/// refused init leaves no datadir (or an empty one untouched) and a retry with
/// a good snapshot into the same path succeeds.
#[test]
fn init_refuses_a_snapshot_below_block_2() {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    for (number, existing) in [(0u64, false), (1, false), (1, true)] {
        let scratch = Scratch::new();
        let datadir = scratch.path("datadir");
        if existing {
            fs::create_dir_all(&datadir).unwrap();
        }
        // Every input good but the head's number: only the height check refuses.
        let good = write_snapshot_files(&scratch, alice, bob, &code);
        let good_rlp = fs::read(scratch.path("header.rlp")).unwrap();
        let dump = format!(
            "{}{}\n{}\n{}\n",
            root_line(good.state_root),
            account_line(alice, 1_000, None, &[]),
            account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
            empty_line(EMPTY)
        );
        fs::write(scratch.path("state.jsonl"), &dump).unwrap();
        write_header(&scratch, number, good.state_root);
        let err = run_init(&scratch).unwrap_err();
        assert!(err.to_string().contains("must be block 2 or later"), "block {number}: {err}");
        if existing {
            assert_eq!(fs::read_dir(&datadir).unwrap().count(), 0, "block {number}: the empty datadir is untouched");
        } else {
            assert!(!datadir.exists(), "block {number}: no datadir was created");
        }
        // The good snapshot at block 2 into the same path: init succeeds.
        assert_eq!(good.number, 2);
        fs::write(scratch.path("header.rlp"), good_rlp).unwrap();
        run_init(&scratch).expect("the retry at block 2");
    }
    // Block 2 gets past the check (and is refused later, for its dump).
    let scratch = Scratch::new();
    write_header(&scratch, 2, B256::repeat_byte(1));
    fs::write(scratch.path("state.jsonl"), root_line(B256::repeat_byte(2))).unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(err.to_string().contains("is not the header's state root"), "block 2: {err}");
    assert!(!scratch.path("datadir").exists(), "a dump refused by its root line opens no datadir");
}

/// A four-member set, its rules (the `CommitQC` check only: `profile1` off so
/// the plain test headers need no seal) and its secret keys.
fn qc_rules() -> (n42_h2_consensus::HeaderRules, Vec<n42_h2_primitives::BlsSecretKey>) {
    let keys: Vec<_> = (1u8..=4).map(|i| n42_h2_primitives::BlsSecretKey::from_bytes(&[i; 32]).unwrap()).collect();
    let validators = keys
        .iter()
        .enumerate()
        .map(|(i, key)| n42_h2_consensus::ValidatorInfo {
            address: Address::repeat_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let rules = n42_h2_consensus::HeaderRules {
        proposers: Some(n42_h2_consensus::ProposerSchedule { validators, leader_tenure: 1 }),
        chain: Some(n42_h2_primitives::consensus::H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(9) }),
        ..Default::default()
    };
    (rules, keys)
}

/// A commit-domain QC on `block` by the members `signers`, gov5's encoding.
fn commit_qc(rules: &n42_h2_consensus::HeaderRules, keys: &[n42_h2_primitives::BlsSecretKey], view: u64, block: B256, signers: &[usize]) -> Vec<u8> {
    let profile = n42_h2_consensus::protocol::quorum::ConsensusSigningProfile::H2V4(rules.chain.unwrap());
    let message = profile.commit_message(view, block, B256::ZERO);
    let signatures: Vec<_> = signers.iter().map(|i| profile.sign(&keys[*i], &message)).collect();
    let aggregate = n42_h2_primitives::bls::AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>()).unwrap();
    let mut bitmap = vec![4, 0, 0];
    for i in signers {
        bitmap[2] |= 1 << i;
    }
    n42_h2_wire::h2_wire::encode_h2_qc(&n42_h2_wire::h2_wire::H2QuorumCertificate {
        view,
        block_hash: block,
        aggregate_signature: aggregate.to_bytes().to_vec(),
        signers_bitmap: bitmap,
    })
    .unwrap()
}

/// Headers N+1.. after the head `(number, hash)`, linked; `extra(i)` is the
/// i-th one's extra data.
fn anchor_chain(head: (u64, B256), count: usize, extra: impl Fn(usize) -> Vec<u8>) -> Vec<n42_header::N42Header> {
    let mut parent = head.1;
    (0..count)
        .map(|i| {
            let header = n42_header::N42Header::from(Header {
                number: head.0 + 1 + i as u64,
                parent_hash: parent,
                state_root: B256::repeat_byte(0x50 + i as u8),
                extra_data: extra(i).into(),
                ..Default::default()
            });
            parent = header.hash_slow();
            header
        })
        .collect()
}

fn profile1_extra(view: u64, qc: &[u8]) -> Vec<u8> {
    let mut extra = n42_h2_consensus::GOV5_HEADER_EXTRA_MAGIC.to_vec();
    extra.extend_from_slice(&view.to_le_bytes());
    extra.extend_from_slice(qc);
    extra.extend_from_slice(&[0u8; n42_h2_consensus::EXTRA_SEAL_LEN]);
    extra
}

#[test]
fn a_snapshot_anchor_is_trusted_only_under_a_commit_qc_of_the_set() {
    let (rules, keys) = qc_rules();
    let head = (40, B256::repeat_byte(4));
    let headers = anchor_chain(head, 3, |i| profile1_extra(100 + i as u64, &[]));
    let n1 = headers[0].hash_slow();
    // A separate CommitQC on N+1 by a quorum anchors it.
    let qc = commit_qc(&rules, &keys, 101, n1, &[0, 1, 3]);
    assert_eq!(check_anchor_chain(&rules, head, &headers, Some(&qc)).unwrap(), 41);
    // Short of a quorum, or signed in another chain's domain: refused.
    let short = commit_qc(&rules, &keys, 101, n1, &[0, 1]);
    assert!(check_anchor_chain(&rules, head, &headers, Some(&short)).is_err());
    let mut other = rules.clone();
    other.chain = Some(n42_h2_primitives::consensus::H2V4ChainIdentity { chain_id: 1, genesis_hash: B256::ZERO });
    let foreign = commit_qc(&other, &keys, 101, n1, &[0, 1, 2]);
    assert!(check_anchor_chain(&rules, head, &headers, Some(&foreign)).is_err());
    // A QC on a block outside the anchor chain anchors nothing.
    let elsewhere = commit_qc(&rules, &keys, 101, B256::repeat_byte(1), &[0, 1, 2]);
    assert!(check_anchor_chain(&rules, head, &headers, Some(&elsewhere)).unwrap_err().to_string().contains("names no header"));
    // No QC at all: refused, naming what to pass.
    assert!(check_anchor_chain(&rules, head, &headers, None).unwrap_err().to_string().contains("no CommitQC names"));
    // A QC embedded in a later header of the anchor chain, on N+2, anchors N+1 too.
    let embedded = anchor_chain(head, 2, |_| profile1_extra(100, &[]));
    let n2 = embedded[1].hash_slow();
    let qc2 = commit_qc(&rules, &keys, 102, n2, &[1, 2, 3]);
    let mut chain = embedded;
    let third = n42_header::N42Header::from(Header {
        number: 43,
        parent_hash: n2,
        extra_data: profile1_extra(103, &qc2).into(),
        ..Default::default()
    });
    chain.push(third);
    assert_eq!(check_anchor_chain(&rules, head, &chain, None).unwrap(), 42);
    // The anchor must be the head's child, and the chain must link.
    assert!(check_anchor_chain(&rules, (41, head.1), &headers, Some(&qc)).is_err());
    let mut broken = headers;
    broken[1].parent_hash = B256::ZERO;
    assert!(check_anchor_chain(&rules, head, &broken, Some(&qc)).unwrap_err().to_string().contains("does not follow"));
}

#[test]
fn an_anchor_file_holds_headers_as_hex_lines_or_raw_rlp() {
    let scratch = Scratch::new();
    let headers = anchor_chain((40, B256::repeat_byte(4)), 3, |_| Vec::new());
    let mut raw = Vec::new();
    let mut hex = String::new();
    for h in &headers {
        let mut rlp = Vec::new();
        alloy_rlp::Encodable::encode(h, &mut rlp);
        raw.extend_from_slice(&rlp);
        hex.push_str(&format!("0x{}\n", alloy_primitives::hex::encode(&rlp)));
    }
    fs::write(scratch.path("raw"), &raw).unwrap();
    fs::write(scratch.path("hex"), &hex).unwrap();
    assert_eq!(read_headers_from_file(&scratch.path("raw")).unwrap(), headers);
    assert_eq!(read_headers_from_file(&scratch.path("hex")).unwrap(), headers);
}

#[test]
fn init_takes_the_anchor_and_the_commit_qc_as_options() {
    let args = InitArgs::parse_from([
        "init", "--chain", "dev", "--datadir", "/d", "--state", "s", "--header", "h", "--qmdb", "q",
        "--anchor", "a.hex", "--commit-qc", "c.qc",
    ]);
    assert_eq!(args.anchor, Some(PathBuf::from("a.hex")));
    assert_eq!(args.commit_qc, Some(PathBuf::from("c.qc")));
    let args = InitArgs::parse_from(["init", "--chain", "dev", "--datadir", "/d", "--state", "s", "--header", "h", "--qmdb", "q"]);
    assert_eq!((args.anchor, args.commit_qc), (None, None));
}

#[test]
fn profile_1_snapshots_are_0x03_only() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let p1: alloy_genesis::Genesis = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(profile1_format(&p1, None).unwrap(), Some(PortableFormat::V2));
    assert_eq!(profile1_format(&p1, Some(PortableFormat::V2)).unwrap(), Some(PortableFormat::V2));
    assert!(profile1_format(&p1, Some(PortableFormat::V1)).unwrap_err().to_string().contains("0x01"));
    let other: alloy_genesis::Genesis = serde_json::from_str(&genesis_json(Some("qmdb"))).unwrap();
    assert_eq!(profile1_format(&other, None).unwrap(), None);
    assert_eq!(profile1_format(&other, Some(PortableFormat::V1)).unwrap(), Some(PortableFormat::V1));
}

#[test]
fn init_writes_the_real_ancestor_headers_so_blockhash_reads_them() {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let scratch = Scratch::new();
    let genesis_hash = init_args(&scratch, Some("qmdb")).env.chain.genesis_hash();
    // Blocks 1..=4 above the genesis; the snapshot is at 5.
    let mut parent = genesis_hash;
    let chain: Vec<n42_header::N42Header> = (1..=4)
        .map(|number| {
            let h = n42_header::N42Header::from(Header { number, parent_hash: parent, timestamp: number, ..Default::default() });
            parent = h.hash_slow();
            h
        })
        .collect();
    let header = write_snapshot_files_on(&scratch, alice, bob, &code, None, 5, parent);
    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(header.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    let hex: String = chain
        .iter()
        .map(|h| {
            let mut rlp = Vec::new();
            alloy_rlp::Encodable::encode(h, &mut rlp);
            format!("{}\n", hex::encode(rlp))
        })
        .collect();
    fs::write(scratch.path("all.hex"), hex).unwrap();
    // Ancestors that do not end at the head's parent are refused.
    fs::write(scratch.path("bad.hex"), {
        let mut rlp = Vec::new();
        alloy_rlp::Encodable::encode(&chain[1], &mut rlp);
        hex::encode(rlp)
    })
    .unwrap();
    let mut args = init_args(&scratch, Some("qmdb"));
    args.ancestors = Some(scratch.path("bad.hex"));
    assert!(init(args, reth_tasks::Runtime::test()).unwrap_err().to_string().contains("not the parent"));

    // Without block 1 `BLOCKHASH(1)` has no answer; nor with no headers at all.
    let short = fs::read_to_string(scratch.path("all.hex")).unwrap().lines().skip(1).collect::<Vec<_>>().join("\n");
    fs::write(scratch.path("short.hex"), short).unwrap();
    for ancestors in [Some(scratch.path("short.hex")), None] {
        let mut args = init_args(&scratch, Some("qmdb"));
        args.ancestors = ancestors;
        let err = init(args, reth_tasks::Runtime::test()).expect_err("too few ancestors");
        assert!(err.to_string().contains("needs every header from block 1"), "{err}");
        assert!(!scratch.path("datadir").exists(), "a refused init opens no datadir");
    }

    let mut args = init_args(&scratch, Some("qmdb"));
    args.ancestors = Some(scratch.path("all.hex"));
    init(args, reth_tasks::Runtime::test()).expect("init with ancestors");
    let args = init_args(&scratch, Some("qmdb"));
    let Environment { provider_factory, .. } =
        args.env.init::<N42Node>(AccessRights::RO, reth_tasks::Runtime::test()).unwrap();
    let provider = provider_factory.provider().unwrap();
    // What the EVM's BLOCKHASH reads (`BlockHashReader`): the real hashes.
    for h in &chain {
        assert_eq!(provider.block_hash(h.number).unwrap(), Some(h.hash_slow()), "block {}", h.number);
        assert_eq!(provider.header_by_number(h.number).unwrap().as_ref(), Some(h));
        assert_eq!(provider.header(h.hash_slow()).unwrap().as_ref(), Some(h), "found by hash");
    }
    assert_eq!(provider.block_hash(5).unwrap(), Some(header.hash_slow()));
    assert_eq!(provider.last_block_number().unwrap(), 5);
}

#[test]
fn the_dump_leaves_out_empty_accounts_only() {
    let none = BTreeMap::new();
    assert!(dump_account(0, U256::ZERO, None, none.clone()).is_none(), "a zero-balance genesis entry");
    assert!(dump_account(1, U256::ZERO, None, none.clone()).is_some());
    assert!(dump_account(0, U256::from(1), None, none.clone()).is_some());
    assert!(dump_account(0, U256::ZERO, Some(Bytes::from_static(&[0x00])), none).is_some());
    let slots = BTreeMap::from([(B256::with_last_byte(1), B256::with_last_byte(2))]);
    let row = dump_account(0, U256::ZERO, None, slots.clone()).unwrap();
    assert_eq!(row.storage, Some(slots));
}

/// CP1: the streamed import refuses a snapshot whose leaf or trailer is
/// damaged, or whose root is not the header's, and leaves nothing a node
/// could start from: no entry file, no checkpoint, a marker with the reason.
/// The honest one leaves a QMDB that reopens at the head's root.
#[test]
fn the_streamed_init_refuses_a_damaged_snapshot_and_leaves_nothing_usable() {
    FILE_MODE.set(Some(true));
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let run = |damage: &dyn Fn(&mut Vec<u8>)| {
        let scratch = Scratch::new();
        let header = write_snapshot_files(&scratch, alice, bob, &code);
        let dump = format!(
            "{}{}\n{}\n{}\n",
            root_line(header.state_root),
            account_line(alice, 1_000, None, &[]),
            account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
            empty_line(EMPTY)
        );
        fs::write(scratch.path("state.jsonl"), dump).unwrap();
        let mut snapshot = fs::read(scratch.path("snapshot.bin")).unwrap();
        damage(&mut snapshot);
        fs::write(scratch.path("snapshot.bin"), snapshot).unwrap();
        let result = run_init(&scratch);
        let qmdb = scratch.path("datadir").join("qmdb");
        let usable = qmdb.join("entries.log").exists() || qmdb.join("forest.ckpt").exists();
        let marker = qmdb.join(REFUSED_MARKER).exists();
        (scratch, header, result, usable, marker)
    };
    let reseal = |bytes: &mut Vec<u8>| {
        bytes.truncate(bytes.len() - 32);
        let digest = blake3::hash(bytes);
        bytes.extend_from_slice(digest.as_bytes());
    };
    // The first record's value: v1 header (152 bytes), slot 8, flag 1, key 32, len 4.
    let leaf = |bytes: &mut Vec<u8>| {
        bytes[152 + 8 + 1 + 32 + 4] ^= 1;
        reseal(bytes);
    };
    let trailer = |bytes: &mut Vec<u8>| {
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
    };
    // The claimed root (after magic, chain id, genesis, number, hash).
    let root = |bytes: &mut Vec<u8>| {
        bytes[8 + 8 + 32 + 8 + 32] ^= 1;
        reseal(bytes);
    };
    for (case, damage) in [("leaf", &leaf as &dyn Fn(&mut Vec<u8>)), ("trailer", &trailer), ("root", &root)] {
        let (_scratch, _, result, usable, marker) = run(damage);
        let err = result.expect_err(case);
        assert!(format!("{err:#}").contains("portable snapshot"), "{case}: {err:#}");
        assert!(!usable, "{case}: QMDB files left behind");
        assert!(marker, "{case}: no refusal marker");
    }
    let (scratch, header, result, usable, marker) = run(&|_| {});
    result.expect("the honest snapshot");
    assert!(usable && !marker);
    let chain = init_args(&scratch, Some("qmdb")).env.chain;
    let qmdb = QmdbNodeState::new_with_entry_file(chain.inner().clone(), scratch.path("datadir").join("qmdb"), true);
    qmdb.initialize((header.number, header.hash_slow())).expect("the QMDB reopens at the head");
    assert_eq!(qmdb.head(), Some((header.number, header.hash_slow())));
    FILE_MODE.set(None);
}

/// CP1: a snapshot that is consistent in itself (its stream root checks)
/// but whose root is not the trusted header's is refused by the streamed
/// init, with nothing usable left behind.
#[test]
fn the_streamed_init_refuses_a_root_other_than_the_headers() {
    FILE_MODE.set(Some(true));
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let scratch = Scratch::new();
    let header = write_snapshot_files(&scratch, alice, bob, &code);
    // The header names another root; the snapshot is relabelled to its hash.
    let other = Header { state_root: B256::repeat_byte(0x5a), ..header };
    fs::write(scratch.path("header.rlp"), header_rlp(&other)).unwrap();
    let mut snapshot = fs::read(scratch.path("snapshot.bin")).unwrap();
    snapshot[8 + 8 + 32 + 8..8 + 8 + 32 + 8 + 32].copy_from_slice(other.hash_slow().as_slice());
    snapshot.truncate(snapshot.len() - 32);
    let digest = blake3::hash(&snapshot);
    snapshot.extend_from_slice(digest.as_bytes());
    fs::write(scratch.path("snapshot.bin"), snapshot).unwrap();
    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(other.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(format!("{err:#}").contains("is not the header's state root"), "{err:#}");
    let qmdb = scratch.path("datadir").join("qmdb");
    assert!(!qmdb.join("entries.log").exists() && !qmdb.join("forest.ckpt").exists());
    assert!(qmdb.join(REFUSED_MARKER).exists());
    FILE_MODE.set(None);
}

/// CP1 rules 1 and 2: the QC names exactly P+1 (2026-12-22: an anchor on
/// P+2 or later is refused, as gov5 and n42-26 refuse it), `commit-qc.bin`
/// starts at its block and ends at exactly max(P-255, 1); shorter, further,
/// a QC on any other block or a manifest naming another lowest header are
/// refused.
#[test]
fn a_bundle_window_is_exactly_the_blockhash_headers_under_a_p_plus_1_qc() {
    // P = 300: the headers run 301..=45.
    check_bundle_window(300, 301, Some(301), Some(45), 45).expect("the anchor on P+1");
    // A short chain: P = 10 carries 11 down to 1.
    check_bundle_window(10, 11, Some(11), Some(1), 1).expect("down to block 1");
    let refused = |pivot, named, top, bottom, lowest, what: &str| {
        let err = check_bundle_window(pivot, named, top, bottom, lowest).expect_err(what);
        assert!(!err.to_string().is_empty(), "{what}");
        err.to_string()
    };
    for named in [302, 556] {
        let err = refused(300, named, Some(named), Some(45), 45, "an anchor past P+1");
        assert!(err.contains("exactly P+1 = 301"), "{err}");
    }
    refused(300, 301, Some(301), Some(46), 45, "stops short of P-255");
    refused(300, 301, Some(301), Some(44), 45, "goes below P-255");
    refused(300, 301, Some(302), Some(45), 45, "headers above the QC's block");
    refused(300, 557, Some(557), Some(45), 45, "a QC beyond P+256");
    refused(300, 300, Some(300), Some(45), 45, "a QC on P itself");
    refused(300, 301, Some(301), Some(45), 46, "the manifest's lowest header");
    refused(10, 11, Some(11), Some(2), 2, "a short chain that does not reach block 1");
}

/// CP1 rule 3: a bundle header file is raw canonical RLP only.
#[test]
fn a_bundle_header_is_raw_canonical_rlp_only() {
    let scratch = Scratch::new();
    let header = sample_header();
    let raw = header_rlp(&header);
    let path = scratch.path("h.rlp");
    fs::write(&path, &raw).unwrap();
    assert_eq!(read_raw_header(&path).unwrap(), header.clone().into());
    for (case, bytes) in [
        ("hex", hex::encode_prefixed(&raw).into_bytes()),
        ("bare hex", hex::encode(&raw).into_bytes()),
        ("trailing", [raw.clone(), vec![0]].concat()),
        // The list length in a longer form than it needs (0xf9 -> 0xfa 00 ...).
        ("non-canonical", {
            assert_eq!(raw[0], 0xf9);
            [vec![0xfa, 0x00], raw[1..].to_vec()].concat()
        }),
    ] {
        fs::write(&path, &bytes).unwrap();
        assert!(read_raw_header(&path).is_err(), "{case}");
    }
    // The payload's headers too.
    let qc = vec![1, 2, 3];
    let mut payload = n42::snapshot_bundle::encode_commit_qc_payload(&qc, &[header.into()]).unwrap();
    n42::snapshot_bundle::decode_commit_qc_payload(&payload).expect("canonical");
    let at = 4 + qc.len() + 2 + 4;
    assert_eq!(payload[at], 0xf9);
    payload[at] = 0xfa;
    payload.insert(at + 1, 0);
    let len = u32::from_le_bytes(payload[at - 4..at].try_into().unwrap()) + 1;
    payload[at - 4..at].copy_from_slice(&len.to_le_bytes());
    assert!(n42::snapshot_bundle::decode_commit_qc_payload(&payload).is_err());
}

/// CP1 rule 4: init takes only an empty datadir; one already at the
/// snapshot's head is refused like any other.
#[test]
fn init_refuses_a_datadir_already_at_the_head() {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let scratch = Scratch::new();
    let header = write_snapshot_files(&scratch, alice, bob, &code);
    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(header.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    run_init(&scratch).expect("the first init");
    let err = run_init(&scratch).unwrap_err();
    assert!(format!("{err:#}").contains("init needs an empty datadir"), "{err:#}");
    // Nor without its tree; and what was found is left as it was.
    let qmdb = scratch.path("datadir").join("qmdb");
    fs::remove_dir_all(&qmdb).unwrap();
    let err = run_init(&scratch).unwrap_err();
    assert!(format!("{err:#}").contains("the datadir is at block"), "{err:#}");
    assert!(import_sign::check_startable(&qmdb).is_ok());
}

/// CP1 start: the validator's copy of the checked `commit-qc.bin` bytes,
/// byte for byte, under the name the validator reads
/// (`n42_h2_node::cp1_anchor::ANCHOR_QC_FILE`).
#[test]
fn the_consensus_anchor_is_the_bundles_commit_qc_byte_for_byte() {
    let root = std::env::temp_dir().join(format!("cp1-consensus-anchor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let checked: &[u8] = b"\x05\0\0\0qcqcq\0\0";
    let consensus = root.join("consensus");
    write_consensus_file(CONSENSUS_ANCHOR_FILE, checked, &consensus).expect("written");
    assert_eq!(CONSENSUS_ANCHOR_FILE, "cp1-anchor-qc.bin");
    assert_eq!(std::fs::read(consensus.join(CONSENSUS_ANCHOR_FILE)).expect("read"), checked);
    assert!(!consensus.join("cp1-anchor-qc.bin.tmp").exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// A bundle-started node serves its pivot as `safe` and `finalized` from the
/// first start (mixed round mxb3: they read genesis for minutes). A snapshot
/// init without a bundle stores neither tag, as before; with the pivot
/// stored, reth restores both at start.
#[test]
fn a_bundle_pivot_is_restored_as_safe_and_finalized() {
    use reth_provider::{providers::BlockchainProvider, ChainStateBlockReader};
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let scratch = Scratch::new();
    let header = write_snapshot_files(&scratch, alice, bob, &code);
    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(header.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    run_init(&scratch).expect("init");
    let pivot = (header.number, n42_header::N42Header::from(header).hash_slow());

    let args = init_args(&scratch, Some("qmdb"));
    let Environment { provider_factory, .. } =
        args.env.init::<N42Node>(AccessRights::RW, reth_tasks::Runtime::test()).unwrap();
    {
        let provider = provider_factory.provider().unwrap();
        assert_eq!(provider.last_finalized_block_number().unwrap(), None, "a non-bundle init stores no finalized block");
        assert_eq!(provider.last_safe_block_number().unwrap(), None, "a non-bundle init stores no safe block");
    }

    // What `init --bundle` writes beside the head.
    let provider_rw = provider_factory.database_provider_rw().unwrap();
    save_certified_pivot(&provider_rw, pivot.0).unwrap();
    provider_rw.commit().unwrap();

    let blockchain = BlockchainProvider::new(provider_factory).unwrap();
    let state = blockchain.canonical_in_memory_state();
    let safe = state.get_safe_header().map(|h| (h.number, h.hash()));
    let finalized = state.get_finalized_header().map(|h| (h.number, h.hash()));
    assert_eq!((safe, finalized), (Some(pivot), Some(pivot)), "safe = finalized = the pivot at start");
}

/// An empty-account leaf (`[0]`, kept by gov5's QMDB since before EIP-161)
/// without a dump row would be in QMDB but not in the plain state execution
/// reads, so a later touch deletes it on gov5 and nowhere here: init refuses
/// it in both storage modes and leaves nothing a node starts from.
#[test]
fn init_refuses_an_empty_account_leaf_without_a_row() {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    for file_mode in [false, true] {
        FILE_MODE.set(Some(file_mode));
        let scratch = Scratch::new();
        let header = write_snapshot_files(&scratch, alice, bob, &code);
        let dump = format!(
            "{}{}\n{}\n",
            root_line(header.state_root),
            account_line(alice, 1_000, None, &[]),
            account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)])
        );
        fs::write(scratch.path("state.jsonl"), dump).unwrap();
        let err = run_init(&scratch).unwrap_err();
        assert!(format!("{err:#}").contains(&format!("the snapshot holds 1 {UNROWED}")), "file mode {file_mode}: {err:#}");
        let chain = init_args(&scratch, Some("qmdb")).env.chain;
        let dir = scratch.path("datadir").join("qmdb");
        let qmdb = QmdbNodeState::new_with_entry_file(chain.inner().clone(), dir.clone(), file_mode);
        let head = (header.number, n42_header::N42Header::from(header).hash_slow());
        assert!(qmdb.initialize(head).is_err(), "file mode {file_mode}: a QMDB a node could start from");
        assert!(dir.join(REFUSED_MARKER).exists(), "file mode {file_mode}: the refusal leaves its reason");
    }
    FILE_MODE.set(None);
}

/// An empty-account leaf with a dump row becomes a plain-state row
/// (`Account { 0, 0, None }`), so the node's execution of a 0-value transfer
/// touching it finds the account and, under EIP-161, deletes it: the write
/// set deletes the leaf and the QMDB root is the snapshot's with the leaf
/// removed, as gov5 computes it.
#[test]
fn an_empty_account_with_a_row_is_deleted_by_a_zero_value_touch() {
    use n42_twig_core::qmdb_compat::QmdbOps;
    use reth_evm::{execute::Executor as _, ConfigureEvm as _};
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    FILE_MODE.set(Some(false));
    let scratch = Scratch::new();
    let header = write_snapshot_files(&scratch, alice, bob, &code);
    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(header.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    run_init(&scratch).expect("init with the empty account's row");
    FILE_MODE.set(None);

    let args = init_args(&scratch, Some("qmdb"));
    let chain = args.env.chain.clone();
    let Environment { provider_factory, .. } =
        args.env.init::<N42Node>(AccessRights::RO, reth_tasks::Runtime::test()).unwrap();
    let row = provider_factory.provider().unwrap().tx_ref().get::<tables::HashedAccounts>(keccak256(EMPTY)).unwrap();
    assert_eq!(row, Some(Account { nonce: 0, balance: U256::ZERO, bytecode_hash: None }), "the plain-state row");

    // Block 3: alice sends 0 wei to the empty account, at no fee.
    let head_hash = n42_header::N42Header::from(header.clone()).hash_slow();
    let tx = alloy_consensus::TxEip1559 {
        chain_id: 1143,
        nonce: 1,
        gas_limit: 21_000,
        to: alloy_primitives::TxKind::Call(EMPTY),
        ..Default::default()
    };
    let signed = reth_ethereum_primitives::TransactionSigned::from(alloy_consensus::Signed::new_unchecked(
        tx,
        alloy_primitives::Signature::test_signature(),
        B256::ZERO,
    ));
    let block = n42_tx_types::Block {
        header: n42_header::N42Header::from(Header {
            number: 3,
            parent_hash: head_hash,
            timestamp: 1,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        }),
        body: alloy_consensus::BlockBody {
            transactions: vec![n42_tx_types::N42TxEnvelope::from(signed)],
            ommers: Vec::new(),
            withdrawals: Some(Default::default()),
        },
    };
    let block = reth_primitives_traits::RecoveredBlock::new_unhashed(block, vec![alice]);
    let state = provider_factory.latest().unwrap();
    let db = reth_evm::database::StateProviderDatabase::new(reth_provider::StateProvider::into_evm_state_provider(&state));
    let evm_config = n42_engine_types::n42_evm::N42EvmConfig::new(chain.clone());
    let output = evm_config.executor(db).execute(&block).expect("the block executes");
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, false);

    // gov5's write set: alice's nonce bumped, the empty account deleted.
    let alice_leaf = encode_gov5_account_value(2, &U256::from(1_000).to_be_bytes::<32>(), &alloy_primitives::KECCAK256_EMPTY.0);
    let mut expected = QmdbOps::default();
    expected.push(gov5_account_key(&alice.0 .0), Some(alice_leaf.as_slice()));
    expected.push(gov5_account_key(&EMPTY.0 .0), None);
    expected.sort();
    let written: Vec<_> = ops.iter().map(|(key, value)| (*key, value.map(<[u8]>::to_vec))).collect();
    let wanted: Vec<_> = expected.iter().map(|(key, value)| (*key, value.map(<[u8]>::to_vec))).collect();
    assert_eq!(written, wanted, "the write set");

    let portable = fs::read(scratch.path("snapshot.bin")).unwrap();
    let tree = || authenticated_tree(&portable, &chain, (header.number, head_hash), header.state_root).unwrap();
    let root = tree().apply_sorted_ops(ops.to_operations()).expect("the node's operations apply");
    let gov5_root = tree().apply_sorted_ops(expected.to_operations()).expect("gov5's operations apply");
    assert_eq!(root, gov5_root, "the root with the empty account's leaf removed");
    let mut kept = QmdbOps::default();
    kept.push(gov5_account_key(&alice.0 .0), Some(alice_leaf.as_slice()));
    assert_ne!(root, tree().apply_sorted_ops(kept.to_operations()).unwrap(), "the deletion moves the root");
}

/// A bundle manifest's counts must be what `init` counted: `accounts`,
/// `storage_slots` and `qmdb_live_leaves` always (absent is refused, as every
/// bundle carries them); gov5's empty-account counters only under
/// `empty_counts_complete: true`, which then requires all three of them.
#[test]
fn the_manifests_counts_must_be_inits() {
    let counts = InitCounts {
        accounts: 13,
        storage_slots: 13,
        qmdb_live_leaves: 26,
        empty_accounts: 3,
        empty_accounts_with_storage: 1,
        retained_empty: 0,
    };
    let manifest = |pairs: &[(&str, serde_json::Value)]| -> ManifestCounts {
        pairs.iter().map(|(key, value)| ((*key).to_owned(), value.clone())).collect()
    };
    // gov5's vector (cp1_next_block_vector_v2.json): no empty counters.
    let current = manifest(&[
        ("accounts", 13.into()),
        ("storage_slots", 13.into()),
        ("qmdb_live_leaves", 26.into()),
        ("qmdb_next_slot", 42.into()),
        ("root_label", "post_state_root is ...".into()),
    ]);
    check_manifest_counts(&current, counts).expect("no empty counters: not counted, accepted");
    let mut flag_false = current.clone();
    flag_false.insert("empty_counts_complete".to_owned(), false.into());
    check_manifest_counts(&flag_false, counts).expect("flag false is flag absent");
    for key in ["accounts", "storage_slots", "qmdb_live_leaves"] {
        let mut off = current.clone();
        off.insert(key.to_owned(), 12.into());
        let err = check_manifest_counts(&off, counts).unwrap_err();
        assert!(err.to_string().contains(&format!("{key} is 12, the bundle's files have")), "{key}: {err}");
        off.insert(key.to_owned(), "13".into());
        let err = check_manifest_counts(&off, counts).unwrap_err();
        assert!(err.to_string().contains("not a count"), "{key}: {err}");
        off.remove(key);
        let err = check_manifest_counts(&off, counts).unwrap_err();
        assert!(err.to_string().contains(&format!("no {key:?}")), "{key} absent: {err}");
    }

    let mut complete = current;
    complete.insert("empty_counts_complete".to_owned(), true.into());
    complete.insert("empty_accounts".to_owned(), 3.into());
    complete.insert("empty_accounts_with_storage".to_owned(), 1.into());
    complete.insert("retained_empty".to_owned(), 0.into());
    check_manifest_counts(&complete, counts).expect("complete and equal");
    for (key, wrong) in [("empty_accounts", 2u64), ("empty_accounts_with_storage", 0), ("retained_empty", 1)] {
        let mut off = complete.clone();
        off.insert(key.to_owned(), wrong.into());
        let err = check_manifest_counts(&off, counts).unwrap_err();
        assert!(err.to_string().contains(&format!("{key} is {wrong}, the bundle's files have")), "{key}: {err}");
        off.remove(key);
        let err = check_manifest_counts(&off, counts).unwrap_err();
        assert!(err.to_string().contains(&format!("no {key:?}; empty_counts_complete requires it")), "{key}: {err}");
    }
    let mut bad_flag = complete;
    bad_flag.insert("empty_counts_complete".to_owned(), "yes".into());
    assert!(check_manifest_counts(&bad_flag, counts).unwrap_err().to_string().contains("not a boolean"));
}

/// `export` writes a row for every `[0]` leaf it can name -- one the plain
/// state carries and the Prague system caller, which reth's state drops --
/// so `init` takes what `export` wrote; a leaf it cannot name fails the
/// dump with `init`'s words.
#[test]
fn export_names_every_empty_leaf_and_init_takes_the_result() {
    use n42_qmdb_reth::changes::PRAGUE_SYSTEM_CALLER;
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    FILE_MODE.set(Some(false));
    let source = Scratch::new();
    // The genesis allocation's account is in the node's state, so in its
    // snapshot too.
    let allocated = Address::with_last_byte(1);
    let allocated_leaf = encode_gov5_account_value(0, &U256::from(0x64).to_be_bytes::<32>(), &alloy_primitives::KECCAK256_EMPTY.0);
    let extra = [(allocated, allocated_leaf), (EMPTY, vec![0]), (PRAGUE_SYSTEM_CALLER, vec![0])];
    let parent = block_one(init_args(&source, Some("qmdb")).env.chain.genesis_hash()).hash_slow();
    let header = write_snapshot_files_with(&source, alice, bob, &code, None, 2, parent, &extra);
    let dump = format!(
        "{}{}\n{}\n{}\n{}\n{}\n",
        root_line(header.state_root),
        serde_json::json!({ "address": allocated, "balance": "0x64" }),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY),
        empty_line(PRAGUE_SYSTEM_CALLER)
    );
    fs::write(source.path("state.jsonl"), dump).unwrap();
    run_init(&source).expect("the source datadir");
    // The source node's state lacks the system caller, as reth's does.
    {
        let factory = open_factory!(source);
        let provider_rw = factory.database_provider_rw().unwrap();
        provider_rw.tx_ref().delete::<tables::HashedAccounts>(keccak256(PRAGUE_SYSTEM_CALLER), None).unwrap();
        provider_rw.commit().unwrap();
    }

    let target = Scratch::new();
    let args = ExportArgs::parse_from([
        "export".to_owned(),
        "--chain".to_owned(),
        source.path("genesis.json").display().to_string(),
        "--datadir".to_owned(),
        source.path("datadir").display().to_string(),
        "--db.max-size".to_owned(),
        TEST_DB_MAX_SIZE.to_owned(),
        "--out".to_owned(),
        target.path("state.jsonl").display().to_string(),
        "--qmdb-out".to_owned(),
        target.path("snapshot.bin").display().to_string(),
    ]);
    export(args, reth_tasks::Runtime::test()).expect("export");
    let written = fs::read_to_string(target.path("state.jsonl")).unwrap();
    for address in [EMPTY, PRAGUE_SYSTEM_CALLER] {
        assert!(written.to_lowercase().contains(&format!("{address:x}")), "a row for {address}: {written}");
    }
    fs::rename(target.path("state.jsonl.header.rlp"), target.path("header.rlp")).unwrap();
    run_init(&target).expect("init takes what export wrote");
    let factory = open_factory!(target);
    let row = factory.provider().unwrap().tx_ref().get::<tables::HashedAccounts>(keccak256(PRAGUE_SYSTEM_CALLER)).unwrap();
    assert_eq!(row, Some(Account::default()), "the system caller's plain row");

    // A `[0]` leaf no candidate address names fails the dump.
    let factory = open_factory!(source);
    let provider = factory.provider().unwrap();
    let chain = init_args(&source, Some("qmdb")).env.chain;
    let unnamed = std::collections::HashSet::from([gov5_account_key(&EMPTY.0 .0), [0x77; 32]]);
    let err = write_state_dump(&provider, &factory.latest().unwrap(), &chain.genesis, 2, header.state_root, &unnamed, &source.path("x.jsonl"))
        .unwrap_err();
    assert!(err.to_string().contains(&format!("the snapshot holds 1 {UNROWED}")), "{err}");
    FILE_MODE.set(None);
}

/// gov5's CP1 vector v2: a profile-1 genesis and gov5's complete bundle at P.
fn gov5_bundle_vector() -> serde_json::Value {
    serde_json::from_slice(include_bytes!("../../../crates/n42/h2-net/tests/testdata/cp1_next_block_vector_v2.json"))
        .expect("the vector")
}

fn vector_bytes(value: &serde_json::Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("hex")).expect("hex")
}

/// `init --bundle` into `datadir`.
fn init_bundle(genesis: &std::path::Path, datadir: &std::path::Path, bundle_dir: &std::path::Path) -> eyre::Result<()> {
    let args = InitArgs::parse_from([
        "init".to_owned(),
        "--chain".to_owned(),
        genesis.display().to_string(),
        "--datadir".to_owned(),
        datadir.display().to_string(),
        "--db.max-size".to_owned(),
        TEST_DB_MAX_SIZE.to_owned(),
        "--bundle".to_owned(),
        bundle_dir.display().to_string(),
    ]);
    init(args, reth_tasks::Runtime::test())
}

/// The CP1 round: gov5's bundle is imported, the node's state exported
/// (`export --bundle`), anchored on gov5's headers (`anchor`, which writes the
/// empty-account counters only when every `[0]` leaf has its row) and
/// imported again (`init --bundle`), which checks every manifest count --
/// the empty counters too, so a wrong one is refused. An anchor whose dump
/// and leaves disagree writes nothing. Profile 1 takes only the streamed
/// (file) mode, so this round has no heap leg.
#[test]
fn a_bundle_round_trips_through_export_anchor_and_init() {
    let vector = gov5_bundle_vector();
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    fs::write(&genesis, serde_json::to_vec(&vector["genesis"]).unwrap()).unwrap();
    let gov5 = scratch.path("gov5-bundle");
    fs::create_dir_all(&gov5).unwrap();
    for (name, bytes) in vector["bundle_files_hex"].as_object().unwrap() {
        fs::write(gov5.join(name), vector_bytes(bytes)).unwrap();
    }
    init_bundle(&genesis, &scratch.path("datadir-1"), &gov5).expect("gov5's bundle imports");

    let export_into = |dir: &std::path::Path| {
        let args = ExportArgs::parse_from([
            "export".to_owned(),
            "--chain".to_owned(),
            genesis.display().to_string(),
            "--datadir".to_owned(),
            scratch.path("datadir-1").display().to_string(),
            "--db.max-size".to_owned(),
            TEST_DB_MAX_SIZE.to_owned(),
            "--bundle".to_owned(),
            dir.display().to_string(),
        ]);
        export(args, reth_tasks::Runtime::test()).expect("export --bundle");
    };
    // The headers `anchor` reads: gov5's commit-qc.bin window (P+1 down to
    // max(P-255, 1)) and P+2, whose embedded QC certifies P+1.
    let (_, descending) = bundle::decode_commit_qc_payload(&fs::read(gov5.join(bundle::COMMIT_QC)).unwrap()).unwrap();
    let block_p2 = vector_bytes(&vector["block_p2_rlp"]);
    let mut body = block_p2.as_slice();
    alloy_rlp::Header::decode(&mut body).unwrap();
    let p2 = <n42_header::N42Header as alloy_rlp::Decodable>::decode(&mut body).unwrap();
    let headers: String = descending
        .iter()
        .chain(std::iter::once(&p2))
        .map(|h| {
            let mut rlp = Vec::new();
            alloy_rlp::Encodable::encode(h, &mut rlp);
            format!("{}\n", hex::encode(rlp))
        })
        .collect();
    fs::write(scratch.path("headers.hex"), headers).unwrap();
    let anchor_on = |dir: &std::path::Path| {
        let args = AnchorArgs::parse_from([
            "anchor".to_owned(),
            "--chain".to_owned(),
            genesis.display().to_string(),
            "--bundle".to_owned(),
            dir.display().to_string(),
            "--headers".to_owned(),
            scratch.path("headers.hex").display().to_string(),
        ]);
        anchor(args)
    };

    let ours = scratch.path("rs-bundle");
    export_into(&ours);
    anchor_on(&ours).expect("anchor");
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(ours.join(bundle::MANIFEST)).unwrap()).unwrap();
    assert_eq!(manifest["empty_counts_complete"], serde_json::json!(true), "{manifest}");
    assert_eq!(manifest["retained_empty"], serde_json::json!(0), "{manifest}");
    for key in ["accounts", "storage_slots", "qmdb_live_leaves", "empty_accounts", "empty_accounts_with_storage"] {
        assert!(manifest[key].is_u64(), "{key}: {manifest}");
    }
    let genesis_json: serde_json::Value = serde_json::from_slice(&fs::read(&genesis).unwrap()).unwrap();
    let chain_id = genesis_json["config"]["chainId"].as_u64().unwrap();
    let genesis_hash: B256 = serde_json::from_value(manifest["genesis_hash"].clone()).unwrap();
    let snapshot = fs::read(ours.join(bundle::QMDB)).unwrap();
    let position = verify_portable_stream(snapshot.as_slice(), chain_id, &genesis_hash.0).unwrap().next_slot;
    assert_eq!(manifest[NEXT_SLOT], serde_json::json!(position), "anchor writes the append position");
    init_bundle(&genesis, &scratch.path("datadir-2"), &ours).expect("init takes the rs bundle");

    // The counters are checked: one off by one is refused.
    let mut wrong = manifest.clone();
    wrong["empty_accounts"] = serde_json::json!(manifest["empty_accounts"].as_u64().unwrap() + 1);
    fs::write(ours.join(bundle::MANIFEST), serde_json::to_vec_pretty(&wrong).unwrap()).unwrap();
    let err = init_bundle(&genesis, &scratch.path("datadir-3"), &ours).unwrap_err();
    assert!(format!("{err:#}").contains("bundle manifest: empty_accounts is"), "{err:#}");

    // A dump row for an empty account no leaf backs: anchor refuses and
    // writes none of its files.
    let bad = scratch.path("rs-bundle-bad");
    export_into(&bad);
    let mut state = fs::read_to_string(bad.join(bundle::STATE)).unwrap();
    state.push_str(&empty_line(Address::repeat_byte(0xFF)));
    state.push('\n');
    fs::write(bad.join(bundle::STATE), state).unwrap();
    let err = anchor_on(&bad).unwrap_err();
    assert!(err.to_string().contains("empty-account rows for"), "{err}");
    for name in [bundle::MANIFEST, bundle::NEXT_HEADER, bundle::COMMIT_QC] {
        assert!(!bad.join(name).exists(), "anchor wrote {name}");
    }
}

/// A profile-1 chain of this test's own: gov5's vector genesis with four
/// validators whose BLS keys are `[i; 32]` (so this test can seal headers and
/// sign a `CommitQC`) and the config digest recomputed for them.
fn own_profile1_genesis(path: &std::path::Path) -> Vec<n42_h2_primitives::BlsSecretKey> {
    let keys: Vec<_> = (1u8..=4).map(|i| n42_h2_primitives::BlsSecretKey::from_bytes(&[i; 32]).unwrap()).collect();
    let mut genesis = gov5_bundle_vector()["genesis"].clone();
    genesis["config"]["hotstuff"]["validators"] = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            serde_json::json!({
                "address": Address::repeat_byte(0x10 + i as u8),
                "blsKey": format!("0x{}", hex::encode(key.public_key().to_bytes())),
            })
        })
        .collect();
    let parsed: alloy_genesis::Genesis = serde_json::from_value(genesis.clone()).unwrap();
    let (digest, _) = n42_qmdb_reth::profile1_digest::genesis_config_digest(&parsed).unwrap();
    genesis["extraData"] = serde_json::json!(digest);
    fs::write(path, serde_json::to_vec(&genesis).unwrap()).unwrap();
    keys
}

/// An export-layout bundle at block 2 of the chain in `genesis`, without its
/// manifest: the genesis allocation and `empties` (`[0]` leaves) in a v2
/// portable snapshot, a dump with a row for each of them, and the headers
/// `anchor` reads (1..=4: block 3 sealed by its proposer, block 4 embedding a
/// `CommitQC` on block 3) in `headers.hex` beside `dir`.
fn own_profile1_bundle(
    genesis: &std::path::Path,
    keys: &[n42_h2_primitives::BlsSecretKey],
    dir: &std::path::Path,
    empties: &[Address],
) {
    own_profile1_bundle_with(genesis, keys, dir, empties, |_| {});
}

/// [`own_profile1_bundle`] with `more` done to the tree after its leaves are in.
fn own_profile1_bundle_with(
    genesis: &std::path::Path,
    keys: &[n42_h2_primitives::BlsSecretKey],
    dir: &std::path::Path,
    empties: &[Address],
    more: impl FnOnce(&mut QmdbCompatTree),
) {
    use n42_twig_core::qmdb_compat::{QmdbPortableTree, PortableFormat};
    let chain = <SnapshotChainSpecParser as reth_cli::chainspec::ChainSpecParser>::parse(genesis.to_str().unwrap()).unwrap();
    let mut rows: BTreeMap<Address, GenesisAccount> = chain.genesis.alloc.clone().into_iter().collect();
    for empty in empties {
        rows.insert(*empty, GenesisAccount { nonce: Some(0), ..Default::default() });
    }
    let mut tree = QmdbCompatTree::new();
    for (address, account) in &mut rows {
        let code_hash = account.code.as_ref().map_or(alloy_primitives::KECCAK256_EMPTY, keccak256);
        let leaf = encode_gov5_account_value(account.nonce.unwrap_or_default(), &account.balance.to_be_bytes::<32>(), &code_hash.0);
        tree.set(gov5_account_key(&address.0 .0), leaf).unwrap();
        if let Some(storage) = &mut account.storage {
            storage.retain(|_, value| *value != B256::ZERO);
            for (slot, value) in storage.iter() {
                tree.set(gov5_storage_key(&address.0 .0, &slot.0), value.to_vec()).unwrap();
            }
        }
        account.nonce.get_or_insert(0);
    }
    more(&mut tree);
    let root = B256::from(tree.root());

    let rules = n42_engine_types::hotstuff_consensus::chain_header_rules(&*chain);
    let schedule = rules.proposers.clone().unwrap();
    let start = chain.genesis.timestamp;
    let plain = |number: u64, parent: B256| {
        n42_header::N42Header::from(Header { number, parent_hash: parent, timestamp: start + 8 * number, ..Default::default() })
    };
    let h1 = plain(1, chain.genesis_hash());
    // A profile-1 header's shape, unsealed.
    let shaped = |number: u64, parent: B256| n42_header::N42Header {
        inner: Header {
            gas_limit: rules.gas_limit,
            ommers_hash: B256::ZERO,
            withdrawals_root: Some(alloy_consensus::EMPTY_ROOT_HASH),
            parent_beacon_block_root: Some(B256::ZERO),
            requests_hash: Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            base_fee_per_gas: Some(1_000_000_000),
            slot_number: Some(number),
            state_root: root,
            extra_data: n42_h2_consensus::HeaderExtra::for_view(number).encode(),
            ..plain(number, parent).inner
        },
        mobile_registry_root: Some(B256::ZERO),
    };
    let h2 = shaped(2, h1.hash_slow());
    // Block 3 certifies the state after block 2 (deferred depth 1): a
    // profile-1 header sealed by its view's proposer.
    let view = 3;
    let proposer = schedule.proposer(view).unwrap();
    let signer = keys.iter().position(|key| key.public_key() == proposer.bls_public_key).unwrap();
    let mut h3 = shaped(3, h2.hash_slow());
    h3.inner.beneficiary = proposer.address;
    let seal = keys[signer].sign_h2_v4(n42_h2_consensus::header_profile::seal_hash(&h3).as_slice()).to_bytes();
    let mut extra = h3.inner.extra_data.to_vec();
    let at = extra.len() - seal.len();
    extra[at..].copy_from_slice(&seal);
    h3.inner.extra_data = extra.into();
    let qc = commit_qc(&rules, keys, view, h3.hash_slow(), &[0, 1, 2]);
    let h4 = n42_header::N42Header::from(Header {
        extra_data: n42_h2_consensus::HeaderExtra::with_committed_qc(view + 1, qc).encode(),
        ..plain(4, h3.hash_slow()).inner
    });

    fs::create_dir_all(dir).unwrap();
    let mut header_rlp = Vec::new();
    alloy_rlp::Encodable::encode(&h2, &mut header_rlp);
    fs::write(dir.join(bundle::HEADER), header_rlp).unwrap();
    let mut state = root_line(root);
    for (address, account) in &rows {
        state.push_str(&serde_json::to_string(&DumpRow { address: *address, account }).unwrap());
        state.push('\n');
    }
    fs::write(dir.join(bundle::STATE), state).unwrap();
    let portable = QmdbPortableTree {
        chain_id: chain.chain().id(),
        genesis_hash: chain.genesis_hash().0,
        block_number: 2,
        block_hash: h2.hash_slow().0,
        root: root.0,
        slots: tree.snapshot(),
    };
    fs::write(dir.join(bundle::QMDB), portable.encode(PortableFormat::V2).unwrap()).unwrap();
    let headers: String = [&h1, &h2, &h3, &h4]
        .iter()
        .map(|h| {
            let mut rlp = Vec::new();
            alloy_rlp::Encodable::encode(*h, &mut rlp);
            format!("{}\n", hex::encode(rlp))
        })
        .collect();
    fs::write(dir.with_extension("headers.hex"), headers).unwrap();
}

/// `anchor` on `dir` with the headers [`own_profile1_bundle`] wrote.
fn anchor_dir(genesis: &std::path::Path, dir: &std::path::Path, headers: &std::path::Path) -> eyre::Result<()> {
    anchor(AnchorArgs::parse_from([
        "anchor".to_owned(),
        "--chain".to_owned(),
        genesis.display().to_string(),
        "--bundle".to_owned(),
        dir.display().to_string(),
        "--headers".to_owned(),
        headers.display().to_string(),
    ]))
}

/// The CP1 round on a snapshot that really keeps an empty-account `[0]`
/// leaf, with its row: the planted bundle imports, `export --bundle` writes
/// the row again, `anchor` counts it (`empty_accounts` 1, `retained_empty`
/// 0, flag true) and `init --bundle` takes the result, checking those
/// counters. Without the row, `anchor` refuses and writes no bundle file.
#[test]
fn an_empty_leaf_with_its_row_round_trips_and_one_without_is_not_anchored() {
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    let keys = own_profile1_genesis(&genesis);
    let planted = scratch.path("planted");
    own_profile1_bundle(&genesis, &keys, &planted, &[EMPTY]);
    let headers = planted.with_extension("headers.hex");
    anchor_dir(&genesis, &planted, &headers).expect("anchor the planted bundle");
    init_bundle(&genesis, &scratch.path("datadir-1"), &planted).expect("the planted bundle imports");

    let export_into = |dir: &std::path::Path| {
        export(
            ExportArgs::parse_from([
                "export".to_owned(),
                "--chain".to_owned(),
                genesis.display().to_string(),
                "--datadir".to_owned(),
                scratch.path("datadir-1").display().to_string(),
                "--db.max-size".to_owned(),
                TEST_DB_MAX_SIZE.to_owned(),
                "--bundle".to_owned(),
                dir.display().to_string(),
            ]),
            reth_tasks::Runtime::test(),
        )
        .expect("export --bundle");
    };
    let ours = scratch.path("exported");
    export_into(&ours);
    let state = fs::read_to_string(ours.join(bundle::STATE)).unwrap();
    assert!(state.to_lowercase().contains(&format!("{EMPTY:x}")), "export wrote the empty account's row: {state}");
    anchor_dir(&genesis, &ours, &headers).expect("anchor");
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(ours.join(bundle::MANIFEST)).unwrap()).unwrap();
    assert_eq!(manifest["empty_counts_complete"], serde_json::json!(true), "{manifest}");
    assert_eq!(manifest["empty_accounts"], serde_json::json!(1), "{manifest}");
    assert_eq!(manifest["empty_accounts_with_storage"], serde_json::json!(0), "{manifest}");
    assert_eq!(manifest["retained_empty"], serde_json::json!(0), "{manifest}");
    init_bundle(&genesis, &scratch.path("datadir-2"), &ours).expect("init takes the exported bundle");

    // The same export without the empty account's row: a `[0]` leaf no row
    // carries, which anchor refuses before writing anything.
    let bad = scratch.path("exported-bad");
    export_into(&bad);
    let state: String = fs::read_to_string(bad.join(bundle::STATE))
        .unwrap()
        .lines()
        .filter(|line| !line.to_lowercase().contains(&format!("{EMPTY:x}")))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(bad.join(bundle::STATE), state).unwrap();
    let err = anchor_dir(&genesis, &bad, &headers).unwrap_err();
    assert!(err.to_string().contains(&format!("the snapshot holds 1 {UNROWED}")), "{err}");
    for name in [bundle::MANIFEST, bundle::NEXT_HEADER, bundle::COMMIT_QC] {
        assert!(!bad.join(name).exists(), "anchor wrote {name}");
    }
}

/// The committed-head rule's second marker writer: `init --bundle
/// --consensus-datadir` writes `committed-head.bin` from the bundle's anchor
/// `CommitQC` it verified (gov5's vector: a real commit-domain QC of the
/// genesis set) -- the QC's block, its height from the anchor's headers,
/// the QC bytes as the bundle holds them -- beside the anchor copy.
#[test]
fn a_bundle_init_writes_the_committed_head_marker_from_the_verified_anchor() {
    let vector = gov5_bundle_vector();
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    fs::write(&genesis, serde_json::to_vec(&vector["genesis"]).unwrap()).unwrap();
    let gov5 = scratch.path("gov5-bundle");
    fs::create_dir_all(&gov5).unwrap();
    for (name, bytes) in vector["bundle_files_hex"].as_object().unwrap() {
        fs::write(gov5.join(name), vector_bytes(bytes)).unwrap();
    }
    let consensus = scratch.path("consensus");
    let args = InitArgs::parse_from([
        "init".to_owned(),
        "--chain".to_owned(),
        genesis.display().to_string(),
        "--datadir".to_owned(),
        scratch.path("datadir").display().to_string(),
        "--db.max-size".to_owned(),
        TEST_DB_MAX_SIZE.to_owned(),
        "--bundle".to_owned(),
        gov5.display().to_string(),
        "--consensus-datadir".to_owned(),
        consensus.display().to_string(),
    ]);
    init(args, reth_tasks::Runtime::test()).expect("gov5's bundle imports");
    let (qc, descending) = bundle::decode_commit_qc_payload(&fs::read(gov5.join(bundle::COMMIT_QC)).unwrap()).unwrap();
    let named = n42_h2_wire::h2_wire::decode_h2_qc(&qc).unwrap().block_hash;
    let height = descending.iter().find(|h| h.hash_slow() == named).map(|h| h.number);
    assert!(height.is_some(), "the anchor's headers hold the QC's block");
    let path = n42_h2_consensus::committed_head_marker::marker_path(&consensus);
    let marker = n42_h2_consensus::committed_head_marker::read(&path).expect("readable").expect("written");
    assert_eq!((marker.hash, marker.height, marker.qc), (named, height, qc));
    assert!(consensus.join(CONSENSUS_ANCHOR_FILE).exists());
}

/// `init --bundle --consensus-datadir` over a consensus directory with a
/// safety halt, or the temporary file of one, leaves that file byte for byte:
/// the member that starts on the new state is still halted.
#[test]
fn a_bundle_init_leaves_a_safety_halt_where_it_is() {
    let vector = gov5_bundle_vector();
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    fs::write(&genesis, serde_json::to_vec(&vector["genesis"]).unwrap()).unwrap();
    let gov5 = scratch.path("gov5-bundle");
    fs::create_dir_all(&gov5).unwrap();
    for (name, bytes) in vector["bundle_files_hex"].as_object().unwrap() {
        fs::write(gov5.join(name), vector_bytes(bytes)).unwrap();
    }
    let consensus = scratch.path("consensus");
    fs::create_dir_all(&consensus).unwrap();
    // `n42_h2_node::safety_halt::{EVIDENCE_FILE, RECORD_FILE}` and their
    // temporary files.
    let files = [
        ("safety-halt.json", b"{ a halt }".as_slice()),
        ("safety-halt.json.tmp", b"{ a ha".as_slice()),
        ("fork-evidence.json", b"{ a record }".as_slice()),
        ("fork-evidence.json.tmp", b"{ a re".as_slice()),
    ];
    for (name, bytes) in files {
        fs::write(consensus.join(name), bytes).unwrap();
    }
    let args = InitArgs::parse_from([
        "init".to_owned(),
        "--chain".to_owned(),
        genesis.display().to_string(),
        "--datadir".to_owned(),
        scratch.path("datadir").display().to_string(),
        "--db.max-size".to_owned(),
        TEST_DB_MAX_SIZE.to_owned(),
        "--bundle".to_owned(),
        gov5.display().to_string(),
        "--consensus-datadir".to_owned(),
        consensus.display().to_string(),
    ]);
    init(args, reth_tasks::Runtime::test()).expect("the bundle imports");
    assert!(consensus.join(CONSENSUS_ANCHOR_FILE).exists(), "the directory was written to");
    for (name, bytes) in files {
        assert_eq!(fs::read(consensus.join(name)).unwrap(), bytes, "{name}");
    }
}

/// Review (b): `init --bundle --consensus-datadir` refuses to overwrite a
/// committed-head marker that is neither the anchor's block nor one of its
/// ancestors in the anchor's headers (higher, or another chain), before
/// writing anything; an ancestor's marker is replaced by the anchor's.
#[test]
fn a_bundle_init_refuses_to_overwrite_a_marker_that_is_not_an_ancestor_of_its_anchor() {
    use n42_h2_consensus::committed_head_marker::{self, Marker};
    let vector = gov5_bundle_vector();
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    fs::write(&genesis, serde_json::to_vec(&vector["genesis"]).unwrap()).unwrap();
    let gov5 = scratch.path("gov5-bundle");
    fs::create_dir_all(&gov5).unwrap();
    for (name, bytes) in vector["bundle_files_hex"].as_object().unwrap() {
        fs::write(gov5.join(name), vector_bytes(bytes)).unwrap();
    }
    let (qc, descending) = bundle::decode_commit_qc_payload(&fs::read(gov5.join(bundle::COMMIT_QC)).unwrap()).unwrap();
    let named = n42_h2_wire::h2_wire::decode_h2_qc(&qc).unwrap().block_hash;
    let top = descending.iter().find(|h| h.hash_slow() == named).map(|h| h.number).expect("anchor height");
    let parent = descending.iter().find(|h| h.number + 1 == top).expect("the anchor's parent");
    let run = |name: &str, existing: Marker, taken: bool| {
        let consensus = scratch.path(&format!("consensus-{name}"));
        let path = committed_head_marker::marker_path(&consensus);
        fs::create_dir_all(&consensus).unwrap();
        committed_head_marker::write(&path, &existing).unwrap();
        // Its lock file deleted: the directory is the validator's all the same.
        let _validator = taken.then(|| {
            let held = n42_h2_consensus::dir_lock::DirLock::take(&consensus).unwrap();
            fs::remove_file(consensus.join(n42_h2_consensus::dir_lock::LOCK_FILE)).unwrap();
            held
        });
        let args = InitArgs::parse_from([
            "init".to_owned(),
            "--chain".to_owned(),
            genesis.display().to_string(),
            "--datadir".to_owned(),
            scratch.path(&format!("datadir-{name}")).display().to_string(),
            "--db.max-size".to_owned(),
            TEST_DB_MAX_SIZE.to_owned(),
            "--bundle".to_owned(),
            gov5.display().to_string(),
            "--consensus-datadir".to_owned(),
            consensus.display().to_string(),
        ]);
        let result = init(args, reth_tasks::Runtime::test());
        (result, committed_head_marker::read(&path).unwrap().unwrap(), consensus)
    };
    for (name, hash, height) in [("higher", B256::repeat_byte(0x77), Some(top + 5)), ("other-chain", B256::repeat_byte(0x78), Some(top - 1))] {
        let existing = Marker { hash, height, qc: vec![1, 2, 3] };
        let (result, kept, consensus) = run(name, existing.clone(), false);
        let err = result.expect_err("refused").to_string();
        assert!(err.contains("refusing to overwrite"), "{name}: {err}");
        assert_eq!(kept, existing, "{name}: the marker is untouched");
        assert!(!consensus.join(CONSENSUS_ANCHOR_FILE).exists(), "{name}: nothing written");
    }
    let ancestor = Marker { hash: parent.hash_slow(), height: Some(parent.number), qc: vec![1] };
    let (result, kept, consensus) = run("taken", ancestor.clone(), true);
    let err = result.expect_err("a validator runs on it").to_string();
    assert!(err.contains("is its validator running?"), "{err}");
    assert_eq!(kept, ancestor, "the marker is untouched");
    assert!(!consensus.join(CONSENSUS_ANCHOR_FILE).exists(), "nothing written");
    let (result, written, _) = run("ancestor", ancestor, false);
    result.expect("an ancestor's marker is replaced");
    assert_eq!((written.hash, written.height, written.qc), (named, Some(top), qc));
}

/// A snapshot at P needs the headers P-255..P-1 (with P the 256 `BLOCKHASH`
/// reads in block P+1); fewer only where the chain has no more.
#[test]
fn a_snapshot_needs_every_header_blockhash_reads() {
    let genesis_hash = B256::repeat_byte(9);
    let chain = |last: u64| {
        let mut parent = genesis_hash;
        (1..=last)
            .map(|number| {
                let h = n42_header::N42Header::from(Header { number, parent_hash: parent, ..Default::default() });
                parent = h.hash_slow();
                h
            })
            .collect::<Vec<_>>()
    };
    let headers = chain(300);
    let (head, below) = headers.split_last().expect("headers");
    check_ancestors(head, below, genesis_hash).expect("more than needed");
    let from = |lowest: u64| &below[lowest as usize - 1..];
    check_ancestors(head, from(45), genesis_hash).expect("P-255 and up");
    let err = check_ancestors(head, from(46), genesis_hash).expect_err("one short");
    assert!(err.to_string().contains("needs every header from block 45"), "{err}");
    assert!(check_ancestors(head, &[], genesis_hash).is_err(), "none");

    let headers = chain(256);
    let (head, below) = headers.split_last().expect("headers");
    check_ancestors(head, below, genesis_hash).expect("down to block 1");
    assert!(check_ancestors(head, &below[1..], genesis_hash).is_err(), "block 1 is readable from block 257");
}

/// `anchor` itself refuses a bundle whose snapshot and dump agree with each
/// other but are not the state the next header carries, and leaves it without
/// an anchor.
#[test]
fn anchor_refuses_a_bundle_of_another_state() {
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    let keys = own_profile1_genesis(&genesis);
    let bundle_dir = scratch.path("bundle");
    own_profile1_bundle(&genesis, &keys, &bundle_dir, &[EMPTY]);
    let headers = bundle_dir.with_extension("headers.hex");
    let other = scratch.path("other");
    own_profile1_bundle(&genesis, &keys, &other, &[Address::repeat_byte(0xED)]);
    let right: Vec<_> = [bundle::QMDB, bundle::STATE].map(|name| (name, fs::read(bundle_dir.join(name)).unwrap())).into();
    for (name, _) in &right {
        fs::copy(other.join(name), bundle_dir.join(name)).unwrap();
    }
    let err = anchor_dir(&genesis, &bundle_dir, &headers).expect_err("another state");
    assert!(err.to_string().contains("this node's state is not the chain's"), "{err}");
    for name in [bundle::NEXT_HEADER, bundle::COMMIT_QC, bundle::MANIFEST] {
        assert!(!bundle_dir.join(name).exists(), "{name} is not written");
    }
    for (name, bytes) in right {
        fs::write(bundle_dir.join(name), bytes).unwrap();
    }
    anchor_dir(&genesis, &bundle_dir, &headers).expect("the chain's own state");
}

/// [`check_exported_root`] on the two roots.
#[test]
fn an_exported_snapshot_must_have_the_root_in_the_next_header() {
    let scratch = Scratch::new();
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let header = write_snapshot_files(&scratch, Address::repeat_byte(0xA1), Address::repeat_byte(0xB2), &code);
    let chain = init_args(&scratch, Some("qmdb")).env.chain;
    let portable = fs::read(scratch.path("snapshot.bin")).unwrap();
    let verified = verify_portable_stream(portable.as_slice(), chain.chain().id(), &chain.genesis_hash().0).unwrap();
    let next = |state_root| n42_header::N42Header::from(Header { number: 3, state_root, ..Default::default() });
    check_exported_root(&verified, &next(header.state_root)).expect("the chain's root");
    let err = check_exported_root(&verified, &next(B256::repeat_byte(0x7e))).expect_err("another root");
    assert!(err.to_string().contains("next header"), "{err}");
}

/// The anchor's line is searched for by its fixed text; the other files have none.
#[test]
fn the_import_names_the_anchor_in_a_line_of_its_own() {
    let path = std::path::Path::new("/d/consensus/cp1-anchor-qc.bin");
    assert_eq!(
        written_lines(CONSENSUS_ANCHOR_FILE, path, 321),
        ["consensus anchor: /d/consensus/cp1-anchor-qc.bin (321 bytes)", "consensus datadir: /d/consensus/cp1-anchor-qc.bin (321 bytes)"]
    );
    let next = std::path::Path::new("/d/consensus/cp1-next-block.rlp");
    assert_eq!(written_lines(CONSENSUS_NEXT_BLOCK_FILE, next, 7), ["consensus datadir: /d/consensus/cp1-next-block.rlp (7 bytes)"]);
}

/// A state whose last twig is full and holds no live slot is anchored and
/// imported: its append position is the first slot of the twig after it.
#[test]
fn a_bundle_whose_last_twig_is_full_and_dead_is_imported() {
    const TWIG: u64 = 2048;
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    let keys = own_profile1_genesis(&genesis);
    let dir = scratch.path("bundle");
    own_profile1_bundle_with(&genesis, &keys, &dir, &[EMPTY], |tree| {
        let key = gov5_account_key(&[0x5A; 20]);
        assert!(tree.next_slot() < TWIG);
        while tree.next_slot() < 2 * TWIG {
            tree.set(key, tree.next_slot().to_be_bytes().to_vec()).unwrap();
        }
        assert!(tree.delete(&key));
        assert_eq!(tree.next_slot(), 2 * TWIG);
    });
    anchor_dir(&genesis, &dir, &dir.with_extension("headers.hex")).expect("anchor");
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(dir.join(bundle::MANIFEST)).unwrap()).unwrap();
    assert_eq!(manifest[NEXT_SLOT], serde_json::json!(2 * TWIG));
    init_bundle(&genesis, &scratch.path("datadir"), &dir).expect("init");
}

/// The append position is compared again on the tree `init` built, in both
/// storage modes, before a row of the state is read; a datadir refused there
/// holds no forest a node starts from.
#[test]
fn an_append_position_refused_on_the_built_tree_leaves_nothing_to_start_from() {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    for file_mode in [false, true] {
        for (manifest, text) in [
            (ManifestCounts::from([(NEXT_SLOT.to_owned(), 6.into())]), "bundle manifest: qmdb_next_slot is 6, the bundle's files have 5"),
            (ManifestCounts::new(), "the snapshot's append position is 5"),
        ] {
            let scratch = Scratch::new();
            let header = n42_header::N42Header::from(write_snapshot_files(&scratch, alice, bob, &code));
            let factory = open_factory!(scratch);
            let chain = init_args(&scratch, Some("qmdb")).env.chain;
            let dir = scratch.path("datadir").join("qmdb");
            let state = || QmdbNodeState::new_with_entry_file(chain.inner().clone(), dir.clone(), file_mode);
            let (head, root) = ((header.number, header.hash_slow()), header.state_root);
            let path = scratch.path("snapshot.bin");
            let no_row = std::iter::from_fn(|| -> Option<std::io::Result<String>> { panic!("a row of the state was read") });
            let qmdb = state();
            let err = if file_mode {
                init_streamed(&factory, &qmdb, &path, &chain, head, root, no_row, Some(&manifest))
            } else {
                init_heap(&factory, &qmdb, &path, &chain, head, root, no_row, Some(&manifest))
            }
            .unwrap_err();
            assert!(err.to_string().contains(text), "file mode {file_mode}: {err:#}");
            refuse_datadir(&qmdb, &err);
            drop(qmdb);
            assert!(dir.join(REFUSED_MARKER).exists(), "file mode {file_mode}: the refusal leaves its reason");
            assert!(state().initialize(head).is_err(), "file mode {file_mode}: a QMDB a node could start from");
        }
    }
}

/// What stands in the genesis allocation and no longer at the snapshot's head
/// is not read after `init`: the account that is gone, the slot that is zero
/// and the old value of a slot that changed, whichever of the two values
/// sorts first. Both storage modes.
#[test]
fn init_leaves_nothing_of_the_genesis_state_the_head_no_longer_has() {
    use reth_provider::{AccountReader as _, StateProvider as _};
    let (alice, bob, gone) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2), Address::repeat_byte(0xC3));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let slot = B256::with_last_byte;
    // At the head: slot 1 is 11, slot 2 is 22, no slot 3; see `write_snapshot_files_with`.
    let (one, two, three) = (slot(1), slot(2), slot(3));
    GENESIS_ALLOC.set(format!(
        r#", "{bob}": {{ "balance": "0x9", "storage": {{ "{one}": "{}", "{two}": "{}", "{three}": "{}" }} }},
            "{gone}": {{ "balance": "0x7", "storage": {{ "{one}": "{}" }} }}"#,
        slot(5),
        slot(99),
        slot(8),
        slot(4),
    ));
    // Enough accounts, and slots of one, for either trie to have nodes to store.
    let many: Vec<_> = (0u8..64).map(|i| format!(r#""{}": "{}""#, slot(i), slot(1))).collect();
    GENESIS_ALLOC.with_borrow_mut(|alloc| {
        for i in 0u8..64 {
            let address = Address::with_last_byte(0x80 + i);
            let storage = if i == 0 { many.join(",") } else { String::new() };
            alloc.push_str(&format!(r#", "{address}": {{ "balance": "0x1", "storage": {{ {storage} }} }}"#));
        }
    });
    for file_mode in [false, true] {
        FILE_MODE.set(Some(file_mode));
        let scratch = Scratch::new();
        let header = write_snapshot_files(&scratch, alice, bob, &code);
        let dump = format!(
            "{}{}\n{}\n{}\n",
            root_line(header.state_root),
            account_line(alice, 1_000, None, &[]),
            account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
            empty_line(EMPTY)
        );
        fs::write(scratch.path("state.jsonl"), dump).unwrap();
        run_init(&scratch).expect("init");

        let args = init_args(&scratch, Some("qmdb"));
        let Environment { provider_factory, .. } =
            args.env.init::<N42Node>(AccessRights::RO, reth_tasks::Runtime::test()).unwrap();
        let state = provider_factory.latest().unwrap();
        let read = |address: Address, slot: B256| state.storage(address, slot).unwrap().unwrap_or_default().to::<u64>();
        let slots = (read(bob, one), read(bob, two), read(bob, three), read(gone, one));
        let accounts = [alice, bob, gone, Address::with_last_byte(1)]
            .map(|address| state.basic_account(&address).unwrap().map(|account| account.balance.to::<u64>()));
        assert_eq!((slots, accounts), ((11, 22, 0, 0), [Some(1_000), Some(5), None, None]), "file mode {file_mode}");

        // Nor does a history shard name them, or a table row stand behind the one read.
        let provider = provider_factory.provider().unwrap();
        let tx = provider.tx_ref();
        assert_eq!(tx.entries::<tables::HashedAccounts>().unwrap(), 3, "file mode {file_mode}");
        assert_eq!(tx.entries::<tables::HashedStorages>().unwrap(), 2, "file mode {file_mode}");
        assert_eq!(tx.entries::<tables::AccountsTrie>().unwrap(), 0, "file mode {file_mode}");
        assert_eq!(tx.entries::<tables::StoragesTrie>().unwrap(), 0, "file mode {file_mode}");
        let rocksdb = provider_factory.rocksdb_provider();
        assert!(rocksdb.account_history_shards(gone).unwrap().is_empty(), "file mode {file_mode}");
        for (address, slot, shards) in [(bob, one, 1), (bob, two, 1), (bob, three, 0), (gone, one, 0)] {
            assert_eq!(rocksdb.storage_history_shards(address, slot).unwrap().len(), shards, "{address} {slot}");
        }
    }
    FILE_MODE.set(None);
    GENESIS_ALLOC.set(String::new());
}

/// The tables themselves are counted against the dump: a slot that is zero at
/// the head, a second value of a slot that changed and an account that is
/// gone are each one row too many, and a missing row is one too few.
#[test]
fn the_state_tables_hold_the_dumps_rows_and_no_other() {
    let (alice, bob, gone) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2), Address::repeat_byte(0xC3));
    let scratch = Scratch::new();
    let factory = open_factory!(scratch);
    let lines = vec![Ok(account_line(alice, 1_000, None, &[])), Ok(account_line(bob, 5, None, &[(1, 11), (2, 22)]))];
    assert_eq!(write_state_v2(&factory, 1, lines.into_iter(), false, |_, _| Ok(())).expect("written"), (2, 2));
    let slot = |slot: u8, value: u64| StorageEntry { key: keccak256(B256::with_last_byte(slot)), value: U256::from(value) };
    type Change<'a, TX> = &'a dyn Fn(&TX);
    let provider_rw = || factory.database_provider_rw().unwrap();
    fn refused<TX: DbTx>(tx: TX, change: Change<'_, TX>, held: &str) {
        check_state_tables(&tx, 2, 2).expect("as written");
        change(&tx);
        let err = check_state_tables(&tx, 2, 2).unwrap_err().to_string();
        assert!(err.contains(&format!("the state tables hold {held}, the state dump 2 accounts and 2 slots")), "{err}");
    }
    refused(provider_rw().into_tx(), &|tx| tx.put::<tables::HashedStorages>(keccak256(bob), slot(3, 8)).unwrap(), "2 accounts and 3 storage rows");
    refused(provider_rw().into_tx(), &|tx| tx.put::<tables::HashedStorages>(keccak256(bob), slot(1, 5)).unwrap(), "2 accounts and 3 storage rows");
    refused(provider_rw().into_tx(), &|tx| tx.put::<tables::HashedAccounts>(keccak256(gone), Account::default()).unwrap(), "3 accounts and 2 storage rows");
    refused(provider_rw().into_tx(), &|tx| assert!(tx.delete::<tables::HashedAccounts>(keccak256(alice), None).unwrap()), "1 accounts and 2 storage rows");

    // `write_state_v2` makes the comparison: a dump naming an account twice.
    let scratch = Scratch::new();
    let factory = open_factory!(scratch);
    let twice = [1_000, 2_000].map(|balance| Ok(account_line(alice, balance, None, &[])));
    let err = write_state_v2(&factory, 1, twice.into_iter(), false, |_, _| Ok(())).unwrap_err().to_string();
    assert!(err.contains("the state tables hold 1 accounts and 0 storage rows, the state dump 2 accounts and 0 slots"), "{err}");
}

/// Block P+1 of gov5's vector v3, executed on the imported state and applied
/// to the imported tree, comes to the root gov5 executed. Its QMDB
/// operations are 12, three of them leaves written again with the value they
/// had: those take a slot too, so leaving them out gives another position
/// and another root.
#[test]
fn the_block_after_the_pivot_writes_its_leaves_even_unchanged() {
    use n42_h2_consensus::{block_body::decode_raw_block_body_with, N42HeaderProfile};
    use reth_evm::{execute::Executor as _, ConfigureEvm as _};
    let v3: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../../crates/n42/h2-net/tests/testdata/cp1_next_block_vector_v3.json")).unwrap();
    let scratch = Scratch::new();
    let genesis = scratch.path("genesis.json");
    fs::write(&genesis, serde_json::to_vec(&v3["genesis"]).unwrap()).unwrap();
    let dir = scratch.path("bundle");
    fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in v3["bundle_files_hex"].as_object().unwrap() {
        fs::write(dir.join(name), vector_bytes(bytes)).unwrap();
    }
    init_bundle(&genesis, &scratch.path("datadir"), &dir).expect("the bundle imports");

    let args = ExportArgs::parse_from([
        "export".to_owned(),
        "--chain".to_owned(),
        genesis.display().to_string(),
        "--datadir".to_owned(),
        scratch.path("datadir").display().to_string(),
        "--db.max-size".to_owned(),
        TEST_DB_MAX_SIZE.to_owned(),
        "--bundle".to_owned(),
        dir.display().to_string(),
    ]);
    let chain = args.env.chain.clone();
    let Environment { provider_factory, .. } =
        args.env.init::<N42Node>(AccessRights::RO, reth_tasks::Runtime::test()).unwrap();

    let file = vector_bytes(&v3["next_block_file_hex"]);
    let body = decode_raw_block_body_with(&file, None, N42HeaderProfile::Gov5H2, true).expect("P+1");
    let transactions = body
        .transactions
        .iter()
        .map(|raw| <n42_tx_types::N42TxEnvelope as alloy_eips::Decodable2718>::decode_2718_exact(raw).expect("tx"))
        .collect();
    let timestamp = body.header.timestamp;
    let block = n42_tx_types::Block {
        header: body.header,
        body: alloy_consensus::BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(body.withdrawals.into()) },
    };
    let block = reth_primitives_traits::RecoveredBlock::try_recover(block).expect("senders");
    let state = provider_factory.latest().unwrap();
    let db = reth_evm::database::StateProviderDatabase::new(reth_provider::StateProvider::into_evm_state_provider(&state));
    let output = n42_engine_types::n42_evm::N42EvmConfig::new(chain.clone()).executor(db).execute(&block).expect("P+1 executes");
    let caller_leaf = n42_qmdb_reth::changes::system_caller_leaf_at(&*chain, timestamp);
    let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, caller_leaf);

    let snapshot = vector_bytes(&v3["bundle_files_hex"][bundle::QMDB]);
    let tree = || {
        import_portable_stream(snapshot.as_slice(), chain.chain().id(), &chain.genesis_hash().0, None, |_, _| {}).expect("tree").tree
    };
    let again: Vec<_> = ops.iter().filter(|(key, value)| value.is_some() && tree().get(key) == *value).map(|(key, _)| *key).collect();
    assert_eq!((ops.iter().count(), again.len()), (12, 3), "operations, and leaves written again");
    let expected: B256 = serde_json::from_value(v3["expected_p1_execution"]["state_root"].clone()).unwrap();
    let mut whole = tree();
    let root = whole.apply_sorted_ops(ops.to_operations()).expect("applies");
    assert_eq!(B256::from(root), expected, "gov5's root after P+1");
    let mut changed_only = tree();
    let changed = ops.to_operations().into_iter().filter(|op| !again.contains(&op.key)).collect::<Vec<_>>();
    assert_ne!(B256::from(changed_only.apply_sorted_ops(changed).expect("applies")), expected);
    assert_eq!(whole.next_slot(), changed_only.next_slot() + 3);
}

/// The files `init` reads, for a head at block 7 with two accounts.
fn write_good_snapshot(scratch: &Scratch) -> Header {
    let (alice, bob) = (Address::repeat_byte(0xA1), Address::repeat_byte(0xB2));
    let code = [0x60u8, 0x00, 0x60, 0x00];
    let header = write_snapshot_files(scratch, alice, bob, &code);
    let dump = format!(
        "{}{}\n{}\n{}\n",
        root_line(header.state_root),
        account_line(alice, 1_000, None, &[]),
        account_line(bob, 5, Some(&code), &[(1, 11), (2, 22)]),
        empty_line(EMPTY)
    );
    fs::write(scratch.path("state.jsonl"), dump).unwrap();
    header
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

/// An import that stops at any step leaves a datadir no node starts on, at
/// the head or at genesis, and no second import takes; the finished one
/// starts at the head.
#[test]
fn an_import_stopped_at_any_step_leaves_nothing_a_node_starts_on() {
    for file_mode in [false, true] {
        FILE_MODE.set(Some(file_mode));
        let scratch = Scratch::new();
        let header = write_good_snapshot(&scratch);
        let copies = scratch.path("copies");
        let to = copies.clone();
        AT_STEP.set(Some(Box::new(move |step, qmdb_dir| copy_dir(qmdb_dir, &to.join(step)))));
        run_init(&scratch).expect("init");
        AT_STEP.set(None);

        let chain = init_args(&scratch, Some("qmdb")).env.chain;
        let start = |dir: &std::path::Path, head| {
            QmdbNodeState::new_with_entry_file(chain.inner().clone(), dir, file_mode).initialize(head)
        };
        let (head, genesis) = ((header.number, header.hash_slow()), (0, chain.genesis_hash()));
        let mut steps = vec!["begun", "genesis", "head", "written", "anchored"];
        if file_mode {
            steps.push("state");
        }
        assert_eq!(fs::read_dir(&copies).unwrap().count(), steps.len(), "file mode {file_mode}");
        for step in steps {
            let dir = copies.join(step);
            for at in [head, genesis] {
                let err = start(&dir, at).expect_err(step).to_string();
                assert!(err.contains("did not finish") && err.contains("new empty directory"), "{step}: {err}");
            }
            // The same directory under a datadir: refused as not empty.
            let again = Scratch::new();
            write_good_snapshot(&again);
            copy_dir(&dir, &again.path("datadir").join("qmdb"));
            let err = run_init(&again).expect_err(step);
            assert!(format!("{err:#}").contains("init needs an empty datadir"), "{step}: {err:#}");
        }
        let done = scratch.path("datadir").join("qmdb");
        assert_eq!(import_sign::read(&done), Ok(Some(import_sign::ImportSign::Imported(head.0, head.1))));
        start(&done, head).expect("the finished import starts");
    }
    FILE_MODE.set(None);
}

/// What was written is loaded again before `init` calls itself done: a
/// record damaged on the way to the disk, or a root record that is not
/// there, is refused, and the refused datadir starts nothing.
#[test]
fn init_refuses_what_does_not_load_back_from_disk() {
    let damage: [(&str, fn(&std::path::Path)); 3] = [
        ("does not load back", |dir| {
            let name = if dir.join("entries.log").exists() { "entries.log" } else { "forest.bin" };
            let mut bytes = fs::read(dir.join(name)).unwrap();
            let middle = bytes.len() / 2;
            bytes[middle] ^= 0xff;
            fs::write(dir.join(name), bytes).unwrap();
        }),
        ("no checkpoint", |dir| {
            let _ = fs::remove_file(dir.join("forest.ckpt"));
            let _ = fs::remove_file(dir.join("forest.bin"));
        }),
        ("for its root", |dir| fs::remove_file(dir.join("forest.roots")).unwrap()),
    ];
    for file_mode in [false, true] {
        FILE_MODE.set(Some(file_mode));
        for (what, damage) in damage {
            let scratch = Scratch::new();
            let header = write_good_snapshot(&scratch);
            AT_STEP.set(Some(Box::new(move |step, dir| {
                if step == "written" {
                    damage(dir);
                }
            })));
            let result = run_init(&scratch);
            AT_STEP.set(None);
            let err = format!("{:#}", result.expect_err(what));
            // The heap checkpoint may fail to decode before its root differs.
            assert!(err.contains(what) || (!file_mode && what == "does not load back"), "file mode {file_mode}: {err}");
            let dir = scratch.path("datadir").join("qmdb");
            assert!(!dir.join("entries.log").exists() && !dir.join("forest.ckpt").exists());
            assert!(!dir.join("forest.bin").exists());
            let reason = fs::read_to_string(dir.join(REFUSED_MARKER)).unwrap();
            assert!(reason.contains("new empty directory") && reason.contains("no vote-log.bin and no journal"), "{reason}");
            // The refusal alone refuses the start, without the sign too.
            fs::remove_file(dir.join(import_sign::SIGN_FILE)).unwrap();
            let chain = init_args(&scratch, Some("qmdb")).env.chain;
            let node = QmdbNodeState::new_with_entry_file(chain.inner().clone(), &dir, file_mode);
            for at in [(header.number, header.hash_slow()), (0, chain.genesis_hash())] {
                let err = node.initialize(at).expect_err(what).to_string();
                assert!(err.contains("was refused") && err.contains("no vote-log.bin and no journal"), "{err}");
            }
        }
    }
    FILE_MODE.set(None);
}

/// A root record that cannot be written ends the import.
#[test]
fn an_import_ends_when_the_root_record_cannot_be_written() {
    FILE_MODE.set(Some(true));
    let scratch = Scratch::new();
    write_good_snapshot(&scratch);
    AT_STEP.set(Some(Box::new(|step, dir| {
        match step {
            "state" => fs::create_dir(dir.join("forest.roots")).unwrap(),
            "written" => panic!("the import went on without the record"),
            _ => {}
        }
    })));
    let result = run_init(&scratch);
    AT_STEP.set(None);
    FILE_MODE.set(None);
    let err = format!("{:#}", result.expect_err("no record, no import"));
    assert!(err.contains("forest.roots"), "{err}");
    let dir = scratch.path("datadir").join("qmdb");
    assert!(!dir.join("forest.ckpt").exists(), "no checkpoint without the record");
    assert!(import_sign::check_startable(&dir).is_err());
}

/// Edits the manifest in `dir`, then gives every listed file that is there
/// its sum again.
fn edit_manifest(dir: &std::path::Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = dir.join(bundle::MANIFEST);
    let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut manifest);
    if let Some(files) = manifest["files_sha256"].as_object_mut() {
        for (name, sum) in files {
            if let Ok(found) = bundle::sha256_file(&dir.join(name)) {
                *sum = found.into();
            }
        }
    }
    fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();
}

/// `[header, [], [], []]` and, if given, a fifth item.
fn empty_block(header_rlp: &[u8], fifth: Option<u8>) -> Vec<u8> {
    let items = [header_rlp, &[0xc0, 0xc0, 0xc0], fifth.as_slice()].concat();
    let mut block = Vec::new();
    alloy_rlp::Header { list: true, payload_length: items.len() }.encode(&mut block);
    block.extend(items);
    block
}

/// The codes of the dump in `dir`, ascending by hash.
fn codes_of(dir: &std::path::Path) -> Vec<Vec<u8>> {
    let state = fs::read_to_string(dir.join(bundle::STATE)).unwrap();
    let codes: BTreeMap<B256, Vec<u8>> = state
        .lines()
        .skip(1)
        .filter_map(|line| serde_json::from_str::<DumpLine>(line).unwrap().account.code)
        .filter(|code| !code.is_empty())
        .map(|code| (keccak256(&code), code.to_vec()))
        .collect();
    codes.into_values().collect()
}

fn codes_file(codes: &[Vec<u8>]) -> Vec<u8> {
    codes.iter().flat_map(|code| [&(code.len() as u32).to_le_bytes()[..], code].concat()).collect()
}

/// The planted bundle of [`own_profile1_bundle`] with an empty account that
/// has a row, in the second format.
fn own_format_2_bundle(scratch: &Scratch) -> (PathBuf, PathBuf) {
    let genesis = scratch.path("genesis.json");
    let keys = own_profile1_genesis(&genesis);
    let dir = scratch.path("bundle");
    own_profile1_bundle(&genesis, &keys, &dir, &[EMPTY]);
    anchor_dir(&genesis, &dir, &dir.with_extension("headers.hex")).expect("anchor");
    for (header, block) in [(bundle::HEADER, bundle::BLOCK), (bundle::NEXT_HEADER, bundle::NEXT_BLOCK)] {
        fs::write(dir.join(block), empty_block(&fs::read(dir.join(header)).unwrap(), None)).unwrap();
    }
    fs::write(dir.join(bundle::CODES), codes_file(&codes_of(&dir))).unwrap();
    edit_manifest(&dir, |m| {
        m["format"] = bundle::FORMAT_2.into();
        m["next_state_root"] = format!("0x{}", "ab".repeat(32)).into();
        m["root_label"] = "a text".into();
        m["anchor_domain"] = "a text".into();
        for name in [bundle::BLOCK, bundle::NEXT_BLOCK, bundle::CODES] {
            m["files_sha256"][name] = "".into();
        }
    });
    (genesis, dir)
}

/// The second format: everything it names is there and right, or the bundle
/// is refused for it.
#[test]
fn a_format_2_bundle_is_read_by_its_own_rules() {
    type Edit = fn(&std::path::Path);
    fn rewrite(dir: &std::path::Path, name: &str, edit: impl FnOnce(String) -> String) {
        let path = dir.join(name);
        fs::write(&path, edit(fs::read_to_string(&path).unwrap())).unwrap();
        edit_manifest(dir, |_| {});
    }
    fn put(dir: &std::path::Path, name: &str, bytes: Vec<u8>) {
        fs::write(dir.join(name), bytes).unwrap();
        edit_manifest(dir, |_| {});
    }
    let run = |edit: Edit| {
        let scratch = Scratch::new();
        let (genesis, dir) = own_format_2_bundle(&scratch);
        edit(&dir);
        init_bundle(&genesis, &scratch.path("datadir"), &dir).map_err(|err| format!("{err:#}"))
    };
    run(|_| {}).expect("as written");
    // A field and a file outside the format: the first is ignored, the
    // second is not part of the bundle while the manifest does not list it.
    run(|dir| {
        edit_manifest(dir, |m| m["another"] = 1.into());
        fs::write(dir.join("stage.json"), "{}").unwrap();
    })
    .expect("more beside it");

    for field in [
        "chain_id", "genesis_hash", "pivot_number", "pivot_hash", "post_state_root", "next_state_root", "deferred_depth",
        "root_label", "anchor_qc_view", "anchor_block_number", "anchor_block_hash", "anchor_domain",
        "anchor_lowest_header", "accounts", "storage_slots", "qmdb_live_leaves", "qmdb_next_slot",
        "empty_counts_complete", "empty_accounts", "empty_accounts_with_storage", "retained_empty", "files_sha256",
    ] {
        for value in [None, Some(serde_json::Value::Null), Some(serde_json::json!([]))] {
            let scratch = Scratch::new();
            let (genesis, dir) = own_format_2_bundle(&scratch);
            edit_manifest(&dir, |m| {
                match &value {
                    None => m.as_object_mut().unwrap().remove(field),
                    Some(value) => m.as_object_mut().unwrap().insert(field.to_owned(), value.clone()),
                };
            });
            let datadir = scratch.path("datadir");
            let err = format!("{:#}", init_bundle(&genesis, &datadir, &dir).expect_err(field));
            assert!(err.contains(field), "{field} {value:?}: {err}");
            assert!(!datadir.exists(), "{field}");
        }
    }

    let cases: &[(&str, Edit, &str)] = &[
        ("an unknown format", |d| edit_manifest(d, |m| m["format"] = "n42-cp1-bundle/3".into()), "bundle format"),
        ("a root without 0x", |d| edit_manifest(d, |m| m["next_state_root"] = "ab".repeat(32).into()), "next_state_root"),
        ("a short root", |d| edit_manifest(d, |m| m["next_state_root"] = "0xab".into()), "next_state_root"),
        ("counts not complete", |d| edit_manifest(d, |m| m["empty_counts_complete"] = false.into()), "empty_counts_complete is false"),
        ("one empty account fewer", |d| edit_manifest(d, |m| m["empty_accounts"] = 0.into()), "empty_accounts is 0"),
        ("one retained", |d| edit_manifest(d, |m| m["retained_empty"] = 1.into()), "retained_empty is 1"),
        ("a file more", |d| {
            fs::write(d.join("more"), "").unwrap();
            edit_manifest(d, |m| m["files_sha256"]["more"] = "".into());
        }, "is no file of"),
        ("a sum with 0x", |d| {
            edit_manifest(d, |_| {});
            rewrite_raw(d, r#""block.rlp":""#, r#""block.rlp":"0x"#);
        }, "not 64 hex digits"),
        ("a field twice", |d| rewrite_raw(d, r#""root_label":"#, r#""root_label":"x","root_label":"#), "stands twice"),
        ("a file twice", |d| rewrite_raw(d, r#""files_sha256":{"#, r#""files_sha256":{"block.rlp":"x","#), "stands twice"),
        ("no block.rlp listed", |d| edit_manifest(d, |m| {
            m["files_sha256"].as_object_mut().unwrap().remove(bundle::BLOCK);
        }), "no sha256 for block.rlp"),
        ("no next-block.rlp listed", |d| edit_manifest(d, |m| {
            m["files_sha256"].as_object_mut().unwrap().remove(bundle::NEXT_BLOCK);
        }), "no sha256 for next-block.rlp"),
        ("no codes.bin listed", |d| edit_manifest(d, |m| {
            m["files_sha256"].as_object_mut().unwrap().remove(bundle::CODES);
        }), "no sha256 for codes.bin"),
        ("no codes.bin", |d| fs::remove_file(d.join(bundle::CODES)).unwrap(), "codes.bin"),
        ("the next block for the block", |d| put(d, bundle::BLOCK, fs::read(d.join(bundle::NEXT_BLOCK)).unwrap()), "block.rlp: it holds block 3"),
        ("the block for the next one", |d| put(d, bundle::NEXT_BLOCK, fs::read(d.join(bundle::BLOCK)).unwrap()), "next-block.rlp: it holds block 2"),
        ("a fifth item", |d| put(d, bundle::BLOCK, empty_block(&fs::read(d.join(bundle::HEADER)).unwrap(), Some(0x80))), "block.rlp: "),
        ("a code missing", |d| put(d, bundle::CODES, codes_file(&codes_of(d)[1..])), "is missing"),
        ("no code at all", |d| put(d, bundle::CODES, Vec::new()), "is missing"),
        ("an empty line", |d| rewrite(d, bundle::STATE, |s| s + "\n"), "account line"),
        ("no newline at the end", |d| rewrite(d, bundle::STATE, |s| s.trim_end().to_owned()), "no newline"),
        ("more on the first line", |d| rewrite(d, bundle::STATE, |s| s.replacen('}', r#","x":1}"#, 1)), "first line"),
        ("a secret key", |d| rewrite(d, bundle::STATE, |s| s.replacen(r#""balance""#, r#""secretKey":"0x01","balance""#, 1)), "unknown field"),
        ("a balance twice", |d| rewrite(d, bundle::STATE, |s| s.replacen(r#""balance""#, r#""balance":"0x0","balance""#, 1)), "duplicate field"),
    ];
    for (what, edit, want) in cases {
        let err = run(*edit).expect_err(what);
        assert!(err.contains(want), "{what}: {err}");
    }
}

/// Replaces text in the manifest as it stands.
fn rewrite_raw(dir: &std::path::Path, old: &str, new: &str) {
    let path = dir.join(bundle::MANIFEST);
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches(old).count(), 1, "{old}");
    fs::write(path, text.replace(old, new)).unwrap();
}

/// The name alone decides: under the first one the second's parts are
/// neither used nor needed, and `init` says which it passed over; a next
/// block that is listed must be the next block.
#[test]
fn the_first_format_passes_over_the_seconds_parts() {
    let scratch = Scratch::new();
    let (genesis, dir) = own_format_2_bundle(&scratch);
    fs::write(dir.join(bundle::CODES), b"no codes").unwrap();
    edit_manifest(&dir, |m| {
        m["format"] = bundle::FORMAT.into();
        m["next_state_root"] = 7.into();
    });
    init_bundle(&genesis, &scratch.path("datadir"), &dir).expect("the first format");
    let read = |dir: &std::path::Path| -> bundle::Manifest {
        serde_json::from_slice(&fs::read(dir.join(bundle::MANIFEST)).unwrap()).unwrap()
    };
    let line = |dir: &std::path::Path| bundle::unchecked_parts(dir, &read(dir));
    assert_eq!(
        line(&dir).unwrap(),
        "bundle format n42-cp1-bundle/1: ignored and NOT checked: codes.bin, next_state_root"
    );
    edit_manifest(&dir, |m| {
        m.as_object_mut().unwrap().remove("next_state_root");
        m["files_sha256"].as_object_mut().unwrap().remove(bundle::CODES);
    });
    assert!(line(&dir).unwrap().ends_with("NOT checked: codes.bin"), "it is in the directory");
    fs::remove_file(dir.join(bundle::CODES)).unwrap();
    assert_eq!(line(&dir), None);

    fs::copy(dir.join(bundle::BLOCK), dir.join(bundle::NEXT_BLOCK)).unwrap();
    edit_manifest(&dir, |_| {});
    let err = init_bundle(&genesis, &scratch.path("second"), &dir).expect_err("listed and wrong");
    assert!(format!("{err:#}").contains("next-block.rlp: it holds block 2"), "{err:#}");
    edit_manifest(&dir, |m| {
        m["files_sha256"].as_object_mut().unwrap().remove(bundle::NEXT_BLOCK);
    });
    let err = init_bundle(&genesis, &scratch.path("third"), &dir).expect_err("there and not listed");
    assert!(format!("{err:#}").contains("lists no sha256"), "{err:#}");
    fs::remove_file(dir.join(bundle::NEXT_BLOCK)).unwrap();
    init_bundle(&genesis, &scratch.path("fourth"), &dir).expect("none: the first format takes it");
}

/// A strict line is a JSON object; the first format's root line may be an
/// array as well.
#[test]
fn a_strict_line_is_an_object() {
    let (address, root) = (Address::repeat_byte(5), B256::repeat_byte(7));
    let row = format!(r#"["{address}","0x1","0x1","0x",{{}}]"#);
    let err = dump_line(&row, true).expect_err("a row as an array");
    assert!(format!("{err:#}").contains("account line: not a JSON object"), "{err:#}");
    assert!(dump_line(&format!(r#"{{"address":"{address}","balance":"0x1"}}"#), true).unwrap().is_some());

    let first = format!(r#"["{root}"]"#);
    let err = root_of_line(&first, true).expect_err("the root as an array");
    assert!(format!("{err:#}").contains("not a JSON object"), "{err:#}");
    assert_eq!(root_of_line(&format!(r#"{{"root":"{root}"}}"#), true).unwrap(), root);
    assert_eq!(root_of_line(&first, false).unwrap(), root);
}

/// The second format's output names the fields it does not compare.
#[test]
fn a_format_2_bundle_names_its_unchecked_fields() {
    let scratch = Scratch::new();
    let (_, dir) = own_format_2_bundle(&scratch);
    let manifest: bundle::Manifest = serde_json::from_slice(&fs::read(dir.join(bundle::MANIFEST)).unwrap()).unwrap();
    assert_eq!(
        bundle::unchecked_parts(&dir, &manifest).unwrap(),
        "bundle format n42-cp1-bundle/2: NOT checked beyond its form: next_state_root; \
         checked to be a text only: root_label, anchor_domain"
    );
}

/// A strict row takes the five names in any order, each at most once, and
/// only values in their written form; an absent one is none.
#[test]
fn a_strict_row_is_read_to_the_letter() {
    let (address, word) = (Address::repeat_byte(5), |byte: u8| B256::with_last_byte(byte));
    let read = |rest: &str| dump_line(&format!(r#"{{"address":"{address}"{rest}}}"#), true);
    let row = read("").unwrap().unwrap();
    assert_eq!((row.address, row.account.balance, row.account.nonce), (address, U256::ZERO, Some(0)));
    assert_eq!((row.account.code, row.account.storage), (None, None));
    let full = format!(r#","storage":{{"{}":"{}"}},"code":"0x6000","nonce":"0x0a","balance":"0xff""#, word(1), word(2));
    let account = read(&full).unwrap().unwrap().account;
    assert_eq!((account.balance, account.nonce), (U256::from(255), Some(10)));
    assert_eq!(account.code.unwrap().to_vec(), [0x60, 0x00]);
    assert_eq!(account.storage.unwrap(), BTreeMap::from([(word(1), word(2))]));
    for bad in [
        r#","balance":1"#, r#","balance":null"#, r#","balance":"1""#, r#","balance":"0x""#, r#","balance":"0xg""#, r#","balance":"0x+1""#,
        r#","nonce":"0x10000000000000000""#, r#","nonce":null"#, r#","code":"0x600""#, r#","code":"6000""#, r#","code":null"#,
        r#","storage":null"#, r#","other":"0x1""#, r#","nonce":"0x1","nonce":"0x1""#, r#","storage":{},"storage":{}"#,
        &format!(r#","balance":"0x1{}""#, "0".repeat(64)),
        &format!(r#","storage":{{"{}":"0x02"}}"#, word(1)),
        &format!(r#","storage":{{"0x01":"{}"}}"#, word(2)),
        &format!(r#","storage":{{"{0}":"{0}","{0}":"{0}"}}"#, word(1)),
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
    assert!(dump_line("", true).is_err() && dump_line("", false).unwrap().is_none());
    assert!(dump_line(&format!(r#"{{"address":"{}"}}"#, &address.to_string()[2..]), true).is_err(), "no 0x");
}
