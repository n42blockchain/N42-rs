// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests of the committed-range import (`n42Engine_importRange`).

use super::*;
use alloy_consensus::{SignableTransaction as _, TxLegacy};
use alloy_primitives::{Address, Bytes, TxKind, U256};
use alloy_signer::SignerSync as _;
use n42_engine_types::executed_fields;
use reth_consensus::noop::NoopConsensus;
use reth_primitives_traits::{Block as _, SealedHeader};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};

fn genesis(config: serde_json::Value) -> alloy_genesis::Genesis {
    let mut genesis = alloy_genesis::Genesis::default();
    genesis.config.chain_id = 1143;
    for (key, value) in config.as_object().expect("an object") {
        genesis.config.extra_fields.insert(key.clone(), value.clone());
    }
    genesis
}

/// On a chain with deferred execution the range import is not offered,
/// whether the environment asks for it or not, and also while the fork is
/// still ahead. Elsewhere the environment decides.
#[test]
fn a_chain_with_deferred_execution_is_never_offered_the_range_import() {
    let profile1 = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/n42/qmdb-reth/testdata/profile1/gov5/V1/genesis_8s.json");
    let profile1: alloy_genesis::Genesis =
        serde_json::from_slice(&std::fs::read(profile1).expect("the profile-1 genesis")).expect("json");
    let from_genesis = genesis(serde_json::json!({ "stateScheme": "qmdb", "deferredExecutionTime": 0 }));
    let later = genesis(serde_json::json!({ "stateScheme": "qmdb", "deferredExecutionTime": 4_000_000_000u64 }));
    for (chain, what) in [(&profile1, "profile 1"), (&from_genesis, "from genesis"), (&later, "a later fork")] {
        assert!(!offered(chain, true), "{what}: asked for");
        assert!(!offered(chain, false), "{what}: not asked for");
    }
    let plain = genesis(serde_json::json!({ "stateScheme": "qmdb" }));
    assert!(offered(&plain, true), "no deferred execution: as asked");
    assert!(!offered(&plain, false), "no deferred execution: as asked");
}

type Provider = MockEthProvider<N42Primitives>;

/// `sstore(number, blockhash(calldataload(0)))`.
const STORES_A_BLOCK_HASH: [u8; 6] = [0x5f, 0x35, 0x40, 0x43, 0x55, 0x00];
const CONTRACT: Address = Address::repeat_byte(0xc7);
const GAS: u64 = 100_000;

struct Rig {
    chain: Arc<n42_header::N42ChainSpec>,
    provider: Provider,
    qmdb: n42_qmdb_reth::QmdbNodeState,
    genesis: SealedHeader<n42_header::N42Header>,
}

impl Rig {
    /// A node at genesis under deferred execution: a root is filed for the
    /// child's header and compared with nothing in the run itself.
    fn new(name: &str) -> Self {
        let genesis: alloy_genesis::Genesis = serde_json::from_value(serde_json::json!({
            "config": {
                "chainId": 1143, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0,
                "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0, "istanbulBlock": 0,
                "berlinBlock": 0, "londonBlock": 0, "terminalTotalDifficulty": 0, "shanghaiTime": 0,
                "stateScheme": "qmdb", "deferredExecutionTime": 0
            },
            "alloc": { "0x0000000000000000000000000000000000000001": { "balance": "0x64" } },
            "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0"
        }))
        .expect("genesis");
        let spec = Arc::new(n42_qmdb_reth::chainspec::with_declared_state_scheme(genesis.into()).expect("qmdb chain"));
        let chain = Arc::new(n42_header::N42ChainSpec::from((*spec).clone()));
        let genesis = SealedHeader::seal_slow(n42_header::N42Header::from(alloy_consensus::Header::default()));
        let dir = std::env::temp_dir().join(format!("n42-qmdb-catchup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let qmdb = n42_qmdb_reth::QmdbNodeState::new(spec, &dir);
        qmdb.initialize((0, genesis.hash())).expect("initialised at genesis");
        let provider = Provider::new();
        provider.add_header(genesis.hash(), genesis.clone_header());
        provider.add_account(signer().address(), ExtendedAccount::new(0, U256::from(1_000_000)));
        provider.add_account(
            CONTRACT,
            ExtendedAccount::new(1, U256::ZERO).with_bytecode(Bytes::from_static(&STORES_A_BLOCK_HASH)),
        );
        Self { chain, provider, qmdb, genesis }
    }

    /// Imports `blocks` as one run on `head`: the answer, and what was handed
    /// to the engine.
    fn import(&self, head: B256, blocks: &[SealedBlock<Block>]) -> (RangeImport, Vec<Executed>) {
        let mut handed = Vec::new();
        let out = import_range(
            blocks.to_vec(),
            head,
            &self.provider,
            &n42_engine_types::N42EvmConfig::new(Arc::clone(&self.chain)),
            &self.qmdb,
            &NoopConsensus::default(),
            &NoopConsensus::default(),
            &*self.chain,
            &mut [0; 7],
            &|_| {},
            &mut |executed| {
                handed.push(executed);
                Ok(())
            },
        );
        (out, handed)
    }

    /// The provider knows `block` from now on, as the engine's tree does, and
    /// the sender's nonce after it.
    fn learn(&self, block: &SealedBlock<Block>, nonce: u64) {
        self.provider.add_header(block.hash(), block.header().clone());
        self.provider.add_account(signer().address(), ExtendedAccount::new(nonce, U256::from(1_000_000)));
    }

    /// Asserts that nothing of `blocks` is left for a later execution.
    fn assert_no_trace_of(&self, blocks: &[SealedBlock<Block>]) {
        for block in blocks {
            assert_eq!(self.qmdb.root_of(&block.hash()), None, "a forest record of block {}", block.number);
            assert_eq!(executed_fields::missing_half(&block.hash()), "both", "filed fields of block {}", block.number);
        }
    }
}

fn signer() -> alloy_signer_local::PrivateKeySigner {
    alloy_signer_local::PrivateKeySigner::from_bytes(&B256::repeat_byte(0x71)).expect("key")
}

/// Blocks 1 to `count` on `genesis`. Block `n` stores the hash of the block
/// `asks(n)` names, with the nonce `asks` gives, when it names one. `salt`
/// keeps the hashes of one test apart from another's (the filed fields are
/// the process's).
fn chain(genesis: B256, salt: u8, count: u64, asks: impl Fn(u64) -> Option<(u64, u64)>) -> Vec<SealedBlock<Block>> {
    let mut parent = genesis;
    (1..=count)
        .map(|number| {
            let transactions = asks(number)
                .map(|(asked, nonce)| {
                    let tx = TxLegacy {
                        chain_id: Some(1143),
                        nonce,
                        gas_limit: GAS,
                        to: TxKind::Call(CONTRACT),
                        input: B256::from(U256::from(asked)).to_vec().into(),
                        ..Default::default()
                    };
                    let signature = signer().sign_hash_sync(&tx.signature_hash()).expect("signs");
                    reth_ethereum_primitives::TransactionSigned::from(tx.into_signed(signature)).into()
                })
                .into_iter()
                .collect();
            let block = Block {
                header: n42_header::N42Header::from(alloy_consensus::Header {
                    number,
                    parent_hash: parent,
                    timestamp: number * 8,
                    gas_limit: 30_000_000,
                    base_fee_per_gas: Some(0),
                    withdrawals_root: Some(alloy_consensus::constants::EMPTY_WITHDRAWALS),
                    extra_data: vec![salt].into(),
                    ..Default::default()
                }),
                body: alloy_consensus::BlockBody { transactions, ommers: Vec::new(), withdrawals: Some(Default::default()) },
            }
            .seal_slow();
            parent = block.hash();
            block
        })
        .collect()
}

/// What the contract stored in `executed` (its slot is the block's number).
fn stored(executed: &Executed) -> B256 {
    let slot = U256::from(executed.recovered_block.number);
    let account = executed.execution_output.state.account(&CONTRACT).expect("the contract is written");
    account.storage.get(&slot).map(|slot| B256::from(slot.present_value)).unwrap_or_default()
}

/// Block `256 + d` asks for the block `d` below it, for every `d` of the
/// window, in runs of 100: hashes inside the run, across a border, and below
/// it. The root of a run's block is the one the block has alone.
#[test]
fn a_run_reads_every_hash_of_the_window() {
    let rig = Rig::new("window");
    let genesis = rig.genesis.hash();
    let blocks = chain(genesis, 1, 513, |number| (257..=512).contains(&number).then(|| (256, number - 257)));
    let mut head = genesis;
    let mut at = 0;
    let mut read = 0;
    while at + 1 < blocks.len() {
        let run = &blocks[at..blocks.len().min(at + 100)];
        let (out, handed) = rig.import(head, run);
        assert_eq!((out.refused, out.unavailable), (None, None));
        for executed in &handed {
            let number = executed.recovered_block.number;
            if (257..=512).contains(&number) {
                assert_eq!(stored(executed), blocks[255].hash(), "BLOCKHASH at distance {}", number - 256);
                read += 1;
            }
            rig.learn(&blocks[number as usize - 1], number.saturating_sub(256));
            head = executed.recovered_block.hash();
            // As the engine does for a persisted chain; the window moves on.
            rig.qmdb.on_canonical(head).expect("canonical");
        }
        at += handed.len();
    }
    assert_eq!(read, 256, "every distance");
}

/// Under deferred execution the next header carries a block's result: the
/// run's last block is checked against its parent and left to the caller.
#[test]
fn the_last_block_of_a_run_is_left_to_the_caller() {
    let rig = Rig::new("last");
    let blocks = chain(rig.genesis.hash(), 2, 3, |_| None);
    let (out, handed) = rig.import(rig.genesis.hash(), &blocks);
    assert_eq!((out.refused, out.unavailable), (None, None));
    assert_eq!((out.imported, out.head), (2, Some(blocks[1].hash())));
    assert_eq!(handed.iter().map(|executed| executed.recovered_block.hash()).collect::<Vec<_>>(), [blocks[0].hash(), blocks[1].hash()]);
    rig.assert_no_trace_of(&blocks[2..]);

    let rig = Rig::new("only");
    let blocks = chain(rig.genesis.hash(), 5, 1, |_| None);
    let (out, handed) = rig.import(rig.genesis.hash(), &blocks);
    assert!(out.unavailable.is_some() && handed.is_empty(), "one block has no child here: {out:?}");
    rig.assert_no_trace_of(&blocks);
}

/// A hash this node cannot name ends the run without a verdict, and nothing
/// of the run is left.
#[test]
fn an_unknown_hash_makes_the_run_unavailable() {
    let rig = Rig::new("unknown");
    // The run starts on block 300, of which the node knows no ancestor.
    let blocks = chain(rig.genesis.hash(), 3, 304, |number| (number == 303).then_some((299, 0)));
    let base = &blocks[299];
    rig.learn(base, 0);
    rig.qmdb.insert_block_operations(rig.genesis.hash(), base.hash(), 300, n42_twig_core::qmdb_compat::QmdbOps::default()).expect("filed");
    let run = &blocks[300..];
    let (out, handed) = rig.import(base.hash(), run);
    assert_eq!(out.refused, None, "no verdict on the block");
    assert!(out.unavailable.as_ref().is_some_and(|why| why.contains("299")), "{out:?}");
    assert_eq!((out.imported, handed.len()), (0, 0));
    rig.assert_no_trace_of(run);
}

/// A run refused at its third block leaves neither a root nor filed fields:
/// the block-by-block import computes its own. What was filed before the run
/// is put back.
#[test]
fn a_refused_run_leaves_nothing_to_a_later_execution() {
    let rig = Rig::new("refused");
    let genesis = rig.genesis.hash();
    // Block 3's transaction has a nonce from the future.
    let blocks = chain(genesis, 4, 5, |number| (number == 3).then_some((1, 7)));
    let before = B256::repeat_byte(0x5b);
    executed_fields::remember_state_root(blocks[1].hash(), before);
    let (out, handed) = rig.import(genesis, &blocks);
    assert!(out.refused.is_some(), "{out:?}");
    assert_eq!((out.imported, handed.len()), (0, 0));
    assert_eq!(executed_fields::missing_half(&blocks[1].hash()), "receipts", "the earlier root is back");
    executed_fields::remember(
        blocks[1].hash(),
        executed_fields::ExecutedFields {
            state_root: before,
            receipts_root: B256::ZERO,
            logs_bloom: Default::default(),
            gas_used: 0,
            requests_hash: executed_fields::NO_REQUESTS_HASH,
        },
    );
    rig.assert_no_trace_of(&[blocks[0].clone(), blocks[2].clone(), blocks[3].clone(), blocks[4].clone()]);
    assert_eq!(rig.qmdb.root_of(&blocks[1].hash()), None);

    // Another execution of block 1 with another result is filed as its own.
    let mut ops = n42_twig_core::qmdb_compat::QmdbOps::default();
    ops.push([7; 32], Some(&[1, 2, 3]));
    let root = rig.qmdb.insert_block_operations(genesis, blocks[0].hash(), 1, ops).expect("filed");
    assert_ne!(Some(root), rig.qmdb.root_of(&genesis), "its own operations");
    assert_eq!(rig.qmdb.root_of(&blocks[0].hash()), Some(root));
}

/// A block executed again to the same operations keeps its root; to others,
/// it is an error and the filed root stays.
#[test]
fn a_block_executed_again_to_another_root_is_an_error() {
    let rig = Rig::new("again");
    let genesis = rig.genesis.hash();
    let ops = |value: u8| {
        let mut ops = n42_twig_core::qmdb_compat::QmdbOps::default();
        ops.push([7; 32], Some(&[value]));
        ops
    };
    let hash = B256::repeat_byte(0x99);
    let root = rig.qmdb.insert_block_operations(genesis, hash, 1, ops(1)).expect("filed");
    assert_eq!(rig.qmdb.insert_block_operations(genesis, hash, 1, ops(1)).expect("the same"), root);
    let err = rig.qmdb.insert_block_operations(genesis, hash, 1, ops(2)).expect_err("another root");
    assert!(err.to_string().contains("another execution of it gave"), "{err}");
    assert_eq!(rig.qmdb.root_of(&hash), Some(root));
}
