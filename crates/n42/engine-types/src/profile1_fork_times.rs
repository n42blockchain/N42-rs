// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! gov5's vectors over profile 1's fork times (`testdata/profile1/gov5`):
//! `V12/amsterdam_time.json`, two blocks before `amsterdamTime` and two from
//! it on, run as V11 is; and the signed chains of `fork_chains`, every block
//! taken from its wire bytes through this node's decode, header, parent, body
//! and execution checks, seals and commit certificates included.

use crate::{
    executed_fields::{remember, ExecutedFields},
    hotstuff_consensus::{gov5_receipt_root_bloom, HotStuffConsensus},
    n42_evm::N42EvmConfig,
    profile1_v11::{hex_code, run_vector},
    profile1_vectors::{apply, b256, decode, genesis_state, hex, u64_of, vector},
};
use n42_h2_consensus::{decode_raw_block_body_ref_with, N42HeaderProfile};
use reth_chainspec::{ChainSpec, EthChainSpec as _};
use reth_consensus::{Consensus as _, FullConsensus as _, HeaderValidator as _};
use reth_evm::{execute::Executor as _, ConfigureEvm as _};
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader, SignedTransaction as _};
use serde_json::Value;
use std::sync::Arc;

/// `genesis` through the checks of the node's chain-spec parser.
fn spec_of(genesis: Value) -> Arc<ChainSpec> {
    let genesis: alloy_genesis::Genesis = serde_json::from_value(genesis).expect("a genesis");
    n42_qmdb_reth::chainspec::check_genesis(&genesis).expect("a valid profile-1 genesis");
    Arc::new(ChainSpec::from(genesis))
}

#[test]
fn v12_both_sides_of_amsterdam_time_equal_gov5() {
    let v12 = vector("V12/amsterdam_time.json");
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let mut genesis: Value = serde_json::from_slice(&std::fs::read(path).expect("genesis_8s.json")).expect("json");
    genesis["alloc"].as_object_mut().expect("alloc").extend(hex_code(&v12["allocAdditions"]).as_object().expect("additions").clone());
    genesis["config"].as_object_mut().expect("config").extend(v12["configChanges"].as_object().expect("changes").clone());
    let run = run_vector(&v12, &spec_of(genesis));
    assert_eq!(run.genesis.0, run.genesis.1, "genesis QMDB root");
    assert_eq!(run.blocks.len(), 4);
    for case in &run.blocks {
        assert!(case.differences.is_empty(), "V12 {}:\n{}", case.name, case.differences.join("\n"));
    }
    assert_eq!(run.refusals.len(), v12["refusals"].as_array().expect("refusals").len());
    for refusal in &run.refusals {
        assert!(refusal.ours.is_some(), "{}: execution accepts what gov5 refuses", refusal.name);
        assert!(refusal.vote.is_some(), "{}: the vote check accepts what gov5 refuses", refusal.name);
    }
}

/// Imports the blocks of a signed chain in order. `Err`: the first block this
/// node refuses, or the first field that differs from gov5's.
fn import(file: &Value) -> Result<(), String> {
    let spec = spec_of(file["genesis"].clone());
    let n42 = Arc::new(n42_header::N42ChainSpec::from((*spec).clone()));
    let consensus = HotStuffConsensus::new(Arc::clone(&n42)).expect("a hotstuff chain");
    let c = N42EvmConfig::new(Arc::clone(&n42));
    let mut parent = n42.sealed_genesis_header();
    assert_eq!(parent.hash(), b256(&file["genesisHash"]), "genesis hash");
    let mut forest = n42_qmdb_state::QmdbForest::genesis(parent.hash(), &n42_qmdb_reth::changes_from_alloc(&spec.genesis.alloc)).expect("the genesis forest");
    let mut db = genesis_state(&spec);
    for block in file["blocks"].as_array().expect("blocks") {
        let at = |what: &str, err: String| format!("block {} {what}: {err}", block["number"]);
        let wire = hex(&block["rlp"]);
        let body = decode_raw_block_body_ref_with(&wire, N42HeaderProfile::Gov5H2, true).map_err(|e| at("decode", e.to_string()))?;
        let header = SealedHeader::seal_slow(body.header);
        assert_eq!(header.hash(), b256(&block["hash"]), "{}", at("hash", String::new()));
        consensus.validate_header(&header).map_err(|e| at("header", e.to_string()))?;
        consensus.validate_header_against_parent(&header, &parent).map_err(|e| at("header against its parent", e.to_string()))?;
        let transactions = body.transactions.iter().map(|raw| decode(raw)).collect::<Result<Vec<_>, _>>().map_err(|e| at("transaction", e))?;
        let senders = transactions.iter().map(|tx| tx.try_recover().expect("a sender")).collect();
        let body = n42_tx_types::BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(body.withdrawals.into()) };
        let sealed = SealedBlock::from_sealed_parts(header.clone(), body);
        consensus.validate_block_pre_execution(&sealed).map_err(|e| at("body", e.to_string()))?;
        let recovered = RecoveredBlock::new_sealed(sealed, senders);
        let output = c.executor(db.clone()).execute(&recovered).map_err(|e| at("execution", e.to_string()))?;
        consensus.validate_block_post_execution(&recovered, &output.result, None, None).map_err(|e| at("result", e.to_string()))?;

        let mut before = 0;
        let ours: Vec<_> = output.result.receipts.iter().map(|r| {
            let used = r.cumulative_gas_used - std::mem::replace(&mut before, r.cumulative_gas_used);
            (u64::from(r.success), used, r.logs.len() as u64)
        }).collect();
        let theirs: Vec<_> = block["transactions"].as_array().expect("rows").iter()
            .map(|row| (u64_of(&row["status"]), u64_of(&row["gasUsed"]), u64_of(&row["logs"]))).collect();
        assert_eq!(ours, theirs, "{}", at("(status, gasUsed, logs)", String::new()));
        assert_eq!(output.result.gas_used, u64_of(&block["gasUsed"]), "{}", at("gasUsed", String::new()));
        let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&output.result.receipts);
        assert_eq!(receipts_root, b256(&block["receiptsRoot"]), "{}", at("receiptsRoot", String::new()));
        let leaf = n42_qmdb_reth::system_caller_leaf_at(&*spec, header.timestamp);
        let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, leaf);
        let prepared = forest.compute_operations(parent.hash(), ops).expect("the block applies");
        assert_eq!(prepared.root, b256(&block["stateRootAfter"]), "{}", at("stateRootAfter", String::new()));
        // The child's header carries this result.
        remember(header.hash(), ExecutedFields {
            state_root: prepared.root,
            receipts_root,
            logs_bloom,
            gas_used: output.result.gas_used,
            requests_hash: output.result.requests.requests_hash(),
        });
        forest.insert(header.hash(), header.number, prepared).expect("filed");
        apply(&mut db, &output.state);
        parent = header;
    }
    Ok(())
}

#[test]
fn a_signed_chain_over_amsterdam_time_imports_as_gov5s() {
    let file = vector("fork_chains/fork_chain_t.json");
    assert_eq!(file["blocks"].as_array().expect("blocks").len(), 12);
    import(&file).expect("twelve blocks");
}

/// The four fork times ahead of the genesis: the genesis is gov5's, block 1 is refused.
#[test]
fn a_block_before_the_first_execution_time_is_refused() {
    let refused = import(&vector("fork_chains/fork_chain_s.json")).expect_err("block 1 is before osakaTime");
    assert!(refused.starts_with("block 1 header: ") && refused.contains("is before osakaTime"), "{refused}");
}
