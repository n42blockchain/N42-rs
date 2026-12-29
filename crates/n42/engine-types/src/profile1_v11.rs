// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's profile-1 conformance vector V11 (the Osaka/Amsterdam execution
//! set: MODEXP under EIP-7823/7883, P256VERIFY, CLZ, DUPN/SWAPN/EXCHANGE,
//! SLOTNUM, EIP-8038 access costs, EIP-8246 SELFDESTRUCT, an EIP-6110
//! deposit request, EIP-8037 transaction gas limits), run against this node
//! (`testdata/profile1/gov5/V11`, byte-exact copies; see
//! `testdata/profile1/gov5/README.md`).
//!
//! The chain is V1's `genesis_8s.json` (the standard genesis's execution
//! fields) plus the vector's `allocAdditions`, alloc storage included (gov5
//! regenerated the vector after its genesis QMDB storage-key fix, v1.3 item 3).
//! The ten blocks run in order,
//! each on this node's own post-state of the block before, through the stock
//! import (`N42EvmConfig`'s executor, A8 rewards as withdrawals) exactly as
//! V3 and V10 do, with `slotNumber` taken from the vector header (AM1); the
//! QMDB root comes from the node's root phase and the receipts root from
//! `gov5_receipt_root_bloom` (B7).
//!
//! Per block this compares: the receipts root, the QMDB state root, every
//! transaction's status, gas used and cumulative gas, every receipt log, the
//! block's EIP-7685 requests and their hash, and the listed `postStorage` /
//! `postState`. The precompile prober's `expect` lines (precompile gas,
//! success, output, all forwarded gas consumed) are checked on this node's
//! own logs. The two `refusals` are executed as block 11 on the final state
//! and must be refused. Each `depositLogLayouts` entry is emitted by a
//! contract at the deposit address and executed through the same import, so
//! the block executor's own EIP-6110 parsing gives this node's verdict.

use crate::{
    hotstuff_consensus::gov5_receipt_root_bloom,
    p1_includability::{check, BlockContext, ParentAccount},
    profile1_v10::base64,
    profile1_vectors::{apply, b256, block_of, chain, config, decode, genesis_state, gov5_dir, hex},
};
use alloy_consensus::{SignableTransaction as _, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::{Decodable2718 as _, Encodable2718 as _};
use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use alloy_signer::SignerSync as _;
use n42_tx_types::N42TxEnvelope;
use reth_chainspec::EthChainSpec as _;
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use serde_json::Value;
use std::sync::OnceLock;

const DEPOSIT_CONTRACT: Address = alloy_eips::eip6110::MAINNET_DEPOSIT_CONTRACT_ADDRESS;
const DEPOSIT_EVENT: B256 =
    alloy_primitives::b256!("649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5");

fn v11() -> &'static Value {
    static V11: OnceLock<Value> = OnceLock::new();
    V11.get_or_init(|| {
        let path = gov5_dir().join("V11/osaka_amsterdam.json");
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        serde_json::from_slice(&raw).expect("V11 json")
    })
}

/// The vector's `allocAdditions` with each base64 `code` turned into hex.
fn alloc_additions() -> Value {
    hex_code(&v11()["allocAdditions"])
}

pub(crate) fn hex_code(additions: &Value) -> Value {
    let mut additions = additions.clone();
    for account in additions.as_object_mut().expect("allocAdditions").values_mut() {
        if let Some(code) = account.get("code").and_then(Value::as_str) {
            let code = format!("0x{}", alloy_primitives::hex::encode(base64(code)));
            account["code"] = Value::String(code);
        }
    }
    additions
}

/// One log: address, topics, data.
type Log = (Address, Vec<B256>, Vec<u8>);

fn expected_log(log: &Value) -> Log {
    (
        log["address"].as_str().expect("address").parse().expect("address"),
        log["topics"].as_array().expect("topics").iter().map(b256).collect(),
        hex(&log["data"]),
    )
}

fn show(logs: &[Log]) -> String {
    logs.iter()
        .map(|(a, t, d)| format!("{{{a} {t:?} 0x{}}}", alloy_primitives::hex::encode(d)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn word(data: &[u8], index: usize) -> Option<U256> {
    data.get(index * 32..index * 32 + 32).map(U256::from_be_slice)
}

/// The prober's `expect` lines, checked on this node's own log
/// `[success, g0 - g1, g0, returndatasize, returndata]`.
fn prober_expectations(what: &str, expect: &[Value], log: Option<&Log>, differences: &mut Vec<String>) {
    for line in expect.iter().filter_map(Value::as_str) {
        let prober = line.starts_with("precompile gas ")
            || line.starts_with("success ")
            || line.starts_with("output ")
            || line == "the call consumes all gas forwarded to it";
        if !prober {
            continue;
        }
        let Some((_, _, data)) = log else {
            differences.push(format!("{what}: `{line}`: no prober log"));
            continue;
        };
        let (Some(success), Some(delta), Some(g0), Some(size)) =
            (word(data, 0), word(data, 1), word(data, 2), word(data, 3))
        else {
            differences.push(format!("{what}: `{line}`: prober log too short"));
            continue;
        };
        let holds = if let Some(gas) = line.strip_prefix("precompile gas ") {
            delta == U256::from(118 + gas.parse::<u64>().expect("gas"))
        } else if let Some(flag) = line.strip_prefix("success ") {
            success == U256::from(flag.parse::<u64>().expect("flag"))
        } else if let Some(output) = line.strip_prefix("output ") {
            let output = alloy_primitives::hex::decode(output).expect("output hex");
            size == U256::from(output.len()) && data[128..] == output[..]
        } else {
            let avail = g0 - U256::from(116);
            delta == U256::from(118) + avail - avail / U256::from(64)
        };
        if !holds {
            differences.push(format!(
                "{what}: `{line}` does not hold on ours (success {success}, g0-g1 {delta}, g0 {g0}, size {size})"
            ));
        }
    }
}

/// What one V11 block came to on this node, and its differences from gov5.
#[derive(Debug)]
pub(crate) struct Case {
    pub(crate) name: String,
    pub(crate) differences: Vec<String>,
}

/// One refusal: its case, this node's error and its vote check's (`None` = applied).
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) name: String,
    pub(crate) ours: Option<String>,
    pub(crate) vote: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Run {
    /// The genesis QMDB root: ours, gov5's.
    pub(crate) genesis: (B256, B256),
    pub(crate) blocks: Vec<Case>,
    pub(crate) refusals: Vec<Refusal>,
}

fn storage_of(db: &evm2::evm::CacheDB<evm2::evm::EmptyDB>, who: &Address, slot: U256) -> U256 {
    db.cache.storage.get(who).and_then(|storage| storage.slots.get(&slot)).copied().unwrap_or_default()
}

fn run() -> &'static Run {
    static RUN: OnceLock<Run> = OnceLock::new();
    RUN.get_or_init(|| run_vector(v11(), &chain(&alloc_additions())))
}

/// Runs every block in order, each refusal on the state after its `block`
/// (V11 names none: the last). Never panics on a difference: each is
/// recorded against its block.
pub(crate) fn run_vector(vector: &Value, spec: &std::sync::Arc<reth_chainspec::ChainSpec>) -> Run {
    {
        let c = config(spec);
        let blocks = vector["blocks"].as_array().expect("blocks");

        let genesis_hash = b256(&blocks[0]["header"]["parentHash"]);
        let alloc = n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc);
        let mut forest = n42_qmdb_state::QmdbForest::genesis(genesis_hash, &alloc).expect("the genesis forest");
        let ours = forest.root();
        assert_eq!(spec.genesis_header().state_root, ours, "the genesis header carries the forest root");
        let genesis = (ours, b256(&vector["genesisQmdbStateRoot"]));

        let mut db = genesis_state(&spec);
        let mut parent = genesis_hash;
        let mut out = Vec::new();
        let mut refusals = Vec::new();
        for (i, block) in blocks.iter().enumerate() {
            let name = block["case"].as_str().expect("case").to_owned();
            let mut differences = Vec::new();
            let expected_txs = block["transactions"].as_array().expect("transactions");
            let txs =
                expected_txs.iter().map(|tx| decode(&hex(&tx["raw"])).expect("a V11 transaction decodes")).collect();
            let recovered = block_of(spec, &block["header"], txs).expect("a V11 block");
            let output = match c.executor(db.clone()).execute(&recovered) {
                Ok(output) => output,
                Err(e) => {
                    differences.push(format!("{name}: execution refused the block: {e}"));
                    out.push(Case { name, differences });
                    // The rest of the chain stands on this block; stop here.
                    break;
                }
            };

            // Per transaction: status, gas, logs, prober expectations.
            let receipts = &output.result.receipts;
            if receipts.len() != expected_txs.len() {
                differences.push(format!("{name}: {} receipts, gov5 {}", receipts.len(), expected_txs.len()));
            }
            let mut previous = 0;
            for (j, (tx, receipt)) in expected_txs.iter().zip(receipts).enumerate() {
                let what = format!("{name} tx {j} ({})", tx["description"].as_str().unwrap_or("-"));
                let status = tx["status"].as_u64().expect("status") == 1;
                if receipt.success != status {
                    differences.push(format!("{what}: status ours {} gov5 {}", receipt.success as u8, status as u8));
                }
                let used = receipt.cumulative_gas_used - previous;
                previous = receipt.cumulative_gas_used;
                let gas_used = tx["gasUsed"].as_u64().expect("gasUsed");
                if used != gas_used {
                    differences.push(format!("{what}: gasUsed ours {used} gov5 {gas_used}"));
                }
                let gas = tx["cumulativeGasUsed"].as_u64().expect("cumulativeGasUsed");
                if receipt.cumulative_gas_used != gas {
                    differences
                        .push(format!("{what}: cumulativeGasUsed ours {} gov5 {gas}", receipt.cumulative_gas_used));
                }
                let theirs: Vec<Log> = tx["logs"].as_array().expect("logs").iter().map(expected_log).collect();
                let ours: Vec<Log> = receipt
                    .logs
                    .iter()
                    .map(|log| (log.address, log.data.topics().to_vec(), log.data.data.to_vec()))
                    .collect();
                if ours != theirs {
                    differences.push(format!("{what}: logs ours [{}] gov5 [{}]", show(&ours), show(&theirs)));
                }
                let expect = tx["expect"].as_array().map(Vec::as_slice).unwrap_or_default();
                prober_expectations(&what, expect, ours.first(), &mut differences);
            }

            // B7 receipts root.
            let (receipts_root, _) = gov5_receipt_root_bloom(receipts);
            let their_receipts_root = b256(&block["receiptsRoot"]);
            if receipts_root != their_receipts_root {
                differences.push(format!("{name}: receiptsRoot ours {receipts_root} gov5 {their_receipts_root}"));
            }

            // EIP-7685 requests (non-empty entries, type byte first) and hash.
            let ours: Vec<Bytes> =
                output.result.requests.iter().filter(|request| request.len() > 1).cloned().collect();
            let theirs: Vec<Bytes> =
                block["requests"].as_array().expect("requests").iter().map(|r| Bytes::from(hex(r))).collect();
            if ours != theirs {
                differences.push(format!("{name}: requests ours {ours:?} gov5 {theirs:?}"));
            }
            let our_hash = output.result.requests.requests_hash();
            let their_hash = b256(&block["requestsHash"]);
            if our_hash != their_hash {
                differences.push(format!("{name}: requestsHash ours {our_hash} gov5 {their_hash}"));
            }

            // QMDB state root.
            let leaf = n42_qmdb_reth::system_caller_leaf_at(&**spec, recovered.header().timestamp);
            let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
            let prepared = forest.compute_operations(parent, ops).expect("the block applies");
            let their_root = b256(&block["qmdbStateRoot"]);
            if prepared.root != their_root {
                differences.push(format!("{name}: qmdbStateRoot ours {} gov5 {their_root}", prepared.root));
            }
            let hash = blocks
                .get(i + 1)
                .map(|next| b256(&next["header"]["parentHash"]))
                .unwrap_or(B256::with_last_byte(0xee));
            forest.insert(hash, recovered.header().number, prepared).expect("filed");
            parent = hash;
            apply(&mut db, &output.state);

            // Post-state storage.
            for entry in block["postStorage"].as_array().into_iter().flatten() {
                let who: Address = entry["address"].as_str().expect("address").parse().expect("address");
                let slot = U256::from_be_bytes(b256(&entry["slot"]).0);
                let value = U256::from_be_bytes(b256(&entry["value"]).0);
                let ours = storage_of(&db, &who, slot);
                if ours != value {
                    differences.push(format!("{name}: postStorage {who} slot {slot:#x}: ours {ours:#x} gov5 {value:#x}"));
                }
            }

            // Post-state accounts.
            for account in block["postState"].as_array().into_iter().flatten() {
                let who: Address = account["address"].as_str().expect("address").parse().expect("address");
                let info = db.account_info(&who).filter(|info| !info.is_empty());
                let exists = account["exists"].as_bool().expect("exists");
                let Some(info) = info else {
                    if exists {
                        differences.push(format!("{name}: post-state {who}: ours absent, gov5 exists"));
                    }
                    continue;
                };
                if !exists {
                    differences.push(format!("{name}: post-state {who}: ours exists ({info:?}), gov5 absent"));
                    continue;
                }
                let balance: U256 = account["balanceWei"].as_str().expect("balanceWei").parse().expect("decimal");
                if info.balance != balance {
                    differences.push(format!("{name}: post-state {who}: balance ours {} gov5 {balance}", info.balance));
                }
                if let Some(nonce) = account["nonce"].as_u64() {
                    if info.nonce != nonce {
                        differences.push(format!("{name}: post-state {who}: nonce ours {} gov5 {nonce}", info.nonce));
                    }
                }
                if let Some(has_code) = account["hasCode"].as_bool() {
                    let ours = info.code_hash != alloy_primitives::KECCAK256_EMPTY;
                    if ours != has_code {
                        differences.push(format!("{name}: post-state {who}: hasCode ours {ours} gov5 {has_code}"));
                    }
                }
            }
            out.push(Case { name, differences });

            let number = recovered.header().number;
            for refusal in vector["refusals"].as_array().expect("refusals") {
                let mut fields = block["header"].clone();
                match refusal["block"].as_u64() {
                    Some(at) if at == number => {}
                    None if i + 1 == blocks.len() => {
                        fields["number"] = (number + 1).into();
                        fields["slotNumber"] = (number + 1).into();
                        fields["timestamp"] = (recovered.header().timestamp + 1).into();
                        fields["parentHash"] = Value::String(format!("{parent}"));
                    }
                    _ => continue,
                }
                let tx = decode(&hex(&refusal["raw"])).expect("a refusal decodes");
                let block = block_of(spec, &fields, vec![tx]).expect("a refusal block");
                let ours = c.executor(db.clone()).execute(&block).err().map(|e| e.to_string());
                let account = |who: Address| {
                    let info = db.account_info(&who).cloned().unwrap_or_default();
                    Ok::<_, std::convert::Infallible>(ParentAccount { nonce: info.nonce, balance: info.balance, has_code: false })
                };
                let ctx = BlockContext::of(&**spec, block.header());
                let Ok(vote) = check(ctx, &block.body().transactions, block.senders(), account);
                let vote = vote.err().map(|refusal| refusal.to_string());
                refusals.push(Refusal { name: refusal["case"].as_str().expect("case").to_owned(), ours, vote });
            }
        }

        for case in &out {
            println!("{:28} {}", case.name, if case.differences.is_empty() { "ok" } else { "DIFFERS" });
            for difference in &case.differences {
                println!("    {difference}");
            }
        }
        for refusal in &refusals {
            println!("refusal {:28} {}", refusal.name, refusal.ours.as_deref().unwrap_or("APPLIED"));
            println!("    vote check: {}", refusal.vote.as_deref().unwrap_or("ACCEPTED"));
        }
        println!("genesis QMDB root ours {} gov5 {}", genesis.0, genesis.1);
        Run { genesis, blocks: out, refusals }
    }
}

fn assert_case(name: &str) {
    let case = run().blocks.iter().find(|case| case.name == name).unwrap_or_else(|| panic!("{name}: not reached"));
    assert!(case.differences.is_empty(), "V11 {name}:\n{}", case.differences.join("\n"));
}

/// The genesis QMDB root over the standard genesis plus `allocAdditions`,
/// the probe's alloc slots (0x10 = 1, 0x11 = 5) included.
#[test]
fn v11_genesis_root() {
    let (ours, gov5) = run().genesis;
    assert_eq!(ours, gov5, "genesis QMDB root");
}

/// The vector has the ten blocks its README lists, and every one ran.
#[test]
fn v11_every_case_runs() {
    let names: Vec<_> = run().blocks.iter().map(|case| case.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "modexp",
            "p256verify",
            "clz-and-stack-ops",
            "slotnum-a",
            "slotnum-b",
            "eip8038-access-costs",
            "selfdestruct-8246",
            "deposit-request",
            "tx-gas-above-7825-cap",
            "tx-gas-equals-block-limit",
        ]
    );
}

/// EIP-7823 / EIP-7883: MODEXP gas for four sizes; any length over 1024
/// bytes fails the call and consumes all forwarded gas.
#[test]
fn v11_1_modexp() {
    assert_case("modexp");
}

/// EIP-7951: P256VERIFY at 0x100, 6900 gas, valid / invalid / short input.
#[test]
fn v11_2_p256verify() {
    assert_case("p256verify");
}

/// EIP-7939 CLZ and EIP-8024 DUPN / SWAPN / EXCHANGE, with an invalid
/// immediate halting exceptionally.
#[test]
fn v11_3_clz_and_stack_ops() {
    assert_case("clz-and-stack-ops");
}

/// EIP-7843 + AM1: SLOTNUM is the block number.
#[test]
fn v11_4_5_slotnum() {
    assert_case("slotnum-a");
    assert_case("slotnum-b");
}

/// EIP-8038 access costs (with EIP-8037 state gas, EIP-2780, EIP-7981).
#[test]
fn v11_6_eip8038_access_costs() {
    assert_case("eip8038-access-costs");
}

/// EIP-8246 / EIP-6780 SELFDESTRUCT in one block.
#[test]
fn v11_7_selfdestruct_8246() {
    assert_case("selfdestruct-8246");
}

/// EIP-6110 deposit request and its EIP-7685 hash.
#[test]
fn v11_8_deposit_request() {
    assert_case("deposit-request");
}

/// EIP-8037: a transaction gas above EIP-7825's cap and one equal to the
/// block gas limit are valid.
#[test]
fn v11_9_10_tx_gas_limits() {
    assert_case("tx-gas-above-7825-cap");
    assert_case("tx-gas-equals-block-limit");
}

/// gas 480,000,001 and 2^32 are refused by the import.
#[test]
fn v11_refusals() {
    let refusals = &run().refusals;
    let names: Vec<_> = refusals.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["gas-block-limit-plus-1", "gas-tx-max-total-plus-1"]);
    for refusal in refusals {
        assert!(refusal.ours.is_some(), "{}: applied, gov5 refuses it", refusal.name);
    }
}

// ------------------------------------------------------ deposit log layouts --

/// Code that LOG1s `data` under the DepositEvent topic and stops.
fn emitter(data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("short").to_be_bytes();
    const PREFIX: u16 = 47;
    let mut code = vec![0x61, len[0], len[1], 0x61];
    code.extend_from_slice(&PREFIX.to_be_bytes());
    code.extend_from_slice(&[0x5f, 0x39, 0x7f]); // PUSH0 CODECOPY PUSH32
    code.extend_from_slice(DEPOSIT_EVENT.as_slice());
    code.extend_from_slice(&[0x61, len[0], len[1], 0x5f, 0xa1, 0x00]); // PUSH2 len PUSH0 LOG1 STOP
    assert_eq!(code.len(), PREFIX as usize);
    code.extend_from_slice(data);
    code
}

/// This node's verdict on one deposit log: a chain whose deposit contract
/// emits `data`, block 1 calling it, through the stock import. `Ok` carries
/// the block's deposit request; `Err` the import's refusal.
fn deposit_verdict(data: &[u8]) -> Result<Vec<Bytes>, String> {
    let mut additions = alloc_additions();
    let deposit = format!("{DEPOSIT_CONTRACT:#x}");
    additions[&deposit]["code"] = Value::String(format!("0x{}", alloy_primitives::hex::encode(emitter(data))));
    let spec = chain(&additions);
    let c = config(&spec);
    let key = alloy_primitives::keccak256("n42-profile1-vectors-sender");
    let sender = alloy_signer_local::PrivateKeySigner::from_bytes(&key).expect("a key");
    let tx = TxEip1559 {
        chain_id: spec.chain().id(),
        nonce: 0,
        gas_limit: 1_000_000,
        max_fee_per_gas: 2_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(DEPOSIT_CONTRACT),
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let signature = sender.sign_hash_sync(&tx.signature_hash()).expect("signed");
    let raw = TxEnvelope::from(tx.into_signed(signature)).encoded_2718();
    let tx = N42TxEnvelope::decode_2718(&mut raw.as_slice()).expect("decodes");
    let recovered = block_of(&spec, &v11()["blocks"][0]["header"], vec![tx]).expect("a block");
    let output = c.executor(genesis_state(&spec)).execute(&recovered).map_err(|e| e.to_string())?;
    let receipt = &output.result.receipts[0];
    assert!(receipt.success, "the emitter ran");
    assert_eq!(receipt.logs.len(), 1, "the emitter logged");
    assert_eq!(receipt.logs[0].data.data.as_ref(), data, "the emitter logged the layout");
    Ok(output.result.requests.iter().filter(|r| r.len() > 1).cloned().collect())
}

/// Every `depositLogLayouts` entry through this node's import: the verdict
/// must be EIP-6110's (`eip6110Valid`), whatever gov5's is; an accepted
/// mainnet layout yields block 8's request.
#[test]
fn v11_deposit_log_layouts() {
    let vector = v11();
    let block8: Vec<Bytes> =
        vector["blocks"][7]["requests"].as_array().expect("requests").iter().map(|r| Bytes::from(hex(r))).collect();
    let mut differences = Vec::new();
    for layout in vector["depositLogLayouts"].as_array().expect("depositLogLayouts") {
        let name = layout["case"].as_str().expect("case");
        let data = hex(&layout["data"]);
        let eip = layout["eip6110Valid"].as_bool().expect("eip6110Valid");
        let verdict = deposit_verdict(&data);
        println!(
            "layout {name} ({} bytes): EIP {} gov5 {} n42-rs {}",
            data.len(),
            if eip { "valid" } else { "invalid" },
            layout["gov5Result"].as_str().unwrap_or("-"),
            match &verdict {
                Ok(requests) => format!("accepted {requests:?}"),
                Err(e) => format!("rejected: {e}"),
            }
        );
        match (&verdict, eip) {
            (Ok(requests), true) if *requests == block8 => {}
            (Err(_), false) => {}
            _ => differences.push(format!("{name}: ours {verdict:?}, EIP-6110 valid = {eip}")),
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}


/// Every V11 block, each followed by its child, through the JSON road of
/// members 2-4 (`engine_newPayloadV5`). V11's blocks are execution vectors,
/// not sealed gov5 blocks, so each is sealed here as a profile-1 header
/// carrying the block before's requests hash (`deposit-request`'s EIP-6110
/// requests in its child `tx-gas-above-7825-cap`), with that result filed as
/// the parent's: the execution layer must convert every one, from the empty
/// request list the JSON road sends, to the header the consensus layer holds.
#[test]
fn v11_blocks_convert_through_json_new_payload_v5() {
    let vector = v11();
    let spec = chain(&alloc_additions());
    let blocks = vector["blocks"].as_array().expect("blocks");
    let mut parent = b256(&blocks[0]["header"]["parentHash"]);
    let mut carried = alloy_eips::eip7685::EMPTY_REQUESTS_HASH;
    let mut carried_non_empty = 0;
    for block in blocks {
        let name = block["case"].as_str().expect("case");
        let raws: Vec<Vec<u8>> = block["transactions"].as_array().expect("transactions").iter().map(|tx| hex(&tx["raw"])).collect();
        let txs = raws.iter().map(|raw| decode(raw).expect("a V11 transaction decodes")).collect();
        let recovered = block_of(&spec, &block["header"], txs).expect("a V11 block");
        let transactions: Vec<TxEnvelope> = raws
            .iter()
            .map(|raw| <TxEnvelope as alloy_eips::eip2718::Decodable2718>::decode_2718(&mut raw.as_slice()).expect("standard"))
            .collect();
        let withdrawals = recovered.sealed_block().body().withdrawals.clone();
        let mut header = recovered.header().clone();
        header.parent_hash = parent;
        header.extra_data = n42_h2_consensus::HeaderExtra::for_view(header.number).encode();
        header.ommers_hash = B256::ZERO;
        header.transactions_root = alloy_consensus::proofs::calculate_transaction_root(&transactions);
        header.withdrawals_root =
            Some(alloy_consensus::proofs::calculate_withdrawals_root(withdrawals.as_ref().map_or(&[][..], |w| w.as_slice())));
        header.requests_hash = Some(carried);
        crate::executed_fields::remember(
            parent,
            crate::executed_fields::ExecutedFields {
                state_root: B256::repeat_byte(1),
                receipts_root: B256::repeat_byte(2),
                logs_bloom: Default::default(),
                gas_used: 0,
                requests_hash: carried,
            },
        );
        if carried != alloy_eips::eip7685::EMPTY_REQUESTS_HASH {
            carried_non_empty += 1;
        }
        let data = crate::p1_json_road::consensus_layer_payload(header.clone(), transactions, withdrawals);
        let expected = data.block_hash();
        let (method, json) = crate::p1_json_road::through_json(&data);
        assert_eq!(method, "engine_newPayloadV5", "{name}: the road of members 2-4");
        let converted = crate::p1_json_road::convert_on(spec.clone(), json)
            .unwrap_or_else(|e| panic!("{name}: refused on the JSON road: {e}"));
        assert_eq!(converted.hash(), expected, "{name}: the sealed block");
        assert_eq!(converted.header().requests_hash, Some(carried), "{name}: the carried requests hash");
        parent = expected;
        carried = b256(&block["requestsHash"]);
    }
    assert_eq!(carried_non_empty, 1, "the child of deposit-request carries its requests");
}
