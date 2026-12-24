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
        Self::at_depth(name, 1)
    }

    /// [`Self::new`] with results carried `depth` blocks on; 0 is a chain
    /// without deferred execution, where a header carries its block's own.
    fn at_depth(name: &str, depth: u64) -> Self {
        let mut genesis: alloy_genesis::Genesis = serde_json::from_value(serde_json::json!({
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
        if depth == 0 {
            genesis.config.extra_fields.remove("deferredExecutionTime");
        } else {
            genesis.config.extra_fields.insert("deferredExecutionDepth".to_string(), serde_json::json!(depth));
        }
        let spec = Arc::new(n42_qmdb_reth::chainspec::with_declared_state_scheme(genesis.into()).expect("qmdb chain"));
        let chain = Arc::new(n42_header::N42ChainSpec::from((*spec).clone()));
        let genesis = SealedHeader::seal_slow(n42_header::N42Header::from(alloy_consensus::Header {
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(0),
            withdrawals_root: Some(alloy_consensus::constants::EMPTY_WITHDRAWALS),
            ..Default::default()
        }));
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
        self.import_checked(head, blocks, &NoopConsensus::default())
    }

    /// [`Self::import`] under the rules `rules`.
    fn import_checked(
        &self,
        head: B256,
        blocks: &[SealedBlock<Block>],
        rules: &(dyn FullConsensus<N42Primitives> + Send + Sync),
    ) -> (RangeImport, Vec<Executed>) {
        let mut handed = Vec::new();
        let out = import_range(
            blocks.to_vec(),
            head,
            &self.provider,
            &n42_engine_types::N42EvmConfig::new(Arc::clone(&self.chain)),
            &self.qmdb,
            rules,
            rules,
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

    /// The engine's own import of block 1: executed, its root and its fields
    /// filed.
    fn import_as_the_engine(&self, block: &SealedBlock<Block>) -> B256 {
        let state = self.provider.latest().expect("the state of genesis");
        let output = n42_engine_types::N42EvmConfig::new(Arc::clone(&self.chain))
            .executor(StateProviderDatabase::new(reth_provider::StateProvider::into_evm_state_provider(state)))
            .execute(&block.clone().try_recover().expect("senders"))
            .expect("executes");
        let prague = n42_qmdb_reth::system_caller_leaf_at(&*self.chain, block.timestamp);
        let ops = n42_qmdb_reth::sorted_operations_from_execution(&output.state, prague);
        let genesis = self.genesis.hash();
        let deferred = !offered(reth_chainspec::EthChainSpec::genesis(&*self.chain), true);
        let root = if deferred {
            self.qmdb.insert_block_operations(genesis, block.hash(), 1, ops)
        } else {
            // As `QmdbStateRootStrategy` does for a `newPayload`.
            let changes = n42_qmdb_reth::changes_from_execution(&output.state, prague);
            self.qmdb.validate_block(genesis, block.hash(), 1, &changes, block.state_root)
        }
        .expect("filed");
        executed_fields::remember_receipts(block.hash(), B256::ZERO, Default::default(), output.result.gas_used);
        executed_fields::remember_state_root(block.hash(), root);
        root
    }

    /// Asserts that nothing of `blocks` is left for a later execution.
    fn assert_no_trace_of(&self, blocks: &[SealedBlock<Block>]) {
        for block in blocks {
            assert_eq!(self.qmdb.root_of(&block.hash()), None, "a forest record of block {}", block.number);
            assert!(!self.qmdb.is_filed_by_run_only(&block.hash()), "a marked record of block {}", block.number);
            assert_eq!(executed_fields::missing_half(&block.hash()), "both", "filed fields of block {}", block.number);
        }
    }
}

/// Rules that pass every block, record its receipts as the chain's own rules
/// do, and call `during` as the header of block `at` is checked: on a thread
/// of its own, as the engine beside the run.
struct During<F> {
    at: u64,
    during: F,
}

impl<F> std::fmt::Debug for During<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("During").field("at", &self.at).finish_non_exhaustive()
    }
}

impl<F: Fn() + Send + Sync> reth_consensus::HeaderValidator<n42_header::N42Header> for During<F> {
    fn validate_header(&self, header: &SealedHeader<n42_header::N42Header>) -> Result<(), reth_consensus::ConsensusError> {
        if header.number == self.at {
            std::thread::scope(|scope| scope.spawn(&self.during).join()).expect("the engine's import");
        }
        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        _: &SealedHeader<n42_header::N42Header>,
        _: &SealedHeader<n42_header::N42Header>,
    ) -> Result<(), reth_consensus::ConsensusError> {
        Ok(())
    }
}

impl<F: Fn() + Send + Sync> reth_consensus::Consensus<Block> for During<F> {
    fn validate_body_against_header(
        &self,
        _: &<Block as reth_primitives_traits::Block>::Body,
        _: &SealedHeader<n42_header::N42Header>,
    ) -> Result<(), reth_consensus::ConsensusError> {
        Ok(())
    }

    fn validate_block_pre_execution(&self, _: &SealedBlock<Block>) -> Result<(), reth_consensus::ConsensusError> {
        Ok(())
    }
}

impl<F: Fn() + Send + Sync> FullConsensus<N42Primitives> for During<F> {
    fn validate_block_post_execution(
        &self,
        block: &reth_primitives_traits::RecoveredBlock<Block>,
        result: &reth_execution_types::BlockExecutionResult<n42_tx_types::Receipt>,
        _: Option<reth_consensus::ReceiptRootBloom>,
        _: Option<B256>,
    ) -> Result<(), reth_consensus::ConsensusError> {
        executed_fields::remember_receipts(block.hash(), B256::ZERO, Default::default(), result.gas_used);
        Ok(())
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
    let why = out.unavailable.clone().unwrap_or_default();
    assert!(why.contains("block 303 (on parent") && why.contains("asks for the hash of block 299"), "both blocks are named: {why}");
    assert_eq!((out.imported, handed.len()), (0, 0));
    rig.assert_no_trace_of(run);
}

/// A code hash this node holds no bytecode for ends the run the same way, and
/// the run is imported once the bytecode is there.
#[test]
fn a_missing_code_makes_the_run_unavailable() {
    let rig = Rig::new("code");
    let genesis = rig.genesis.hash();
    let hash = alloy_primitives::keccak256(STORES_A_BLOCK_HASH);
    rig.provider.add_account(CONTRACT, ExtendedAccount::new(1, U256::ZERO).with_code_hash(hash));
    let blocks = chain(genesis, 90, 3, |number| (number == 2).then_some((1, 0)));
    for _ in 0..2 {
        let (out, handed) = rig.import(genesis, &blocks);
        assert_eq!(out.refused, None, "no verdict on the block");
        let why = out.unavailable.clone().unwrap_or_default();
        assert!(why.contains("block 2 ") && why.contains(&hash.to_string()), "the block and the code hash are named: {why}");
        assert_eq!((out.imported, handed.len()), (0, 0));
        rig.assert_no_trace_of(&blocks);
    }
    rig.provider.add_account(
        CONTRACT,
        ExtendedAccount::new(1, U256::ZERO).with_bytecode(Bytes::from_static(&STORES_A_BLOCK_HASH)),
    );
    let (out, handed) = rig.import(genesis, &blocks);
    assert_eq!((out.refused, out.unavailable, out.imported), (None, None, 2));
    assert_eq!(stored(&handed[1]), blocks[0].hash());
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

/// The engine imports a run's first block by `newPayload` while the run
/// executes, before the run has filed that block or after it, and the run is
/// then refused at its third block. What the engine holds stays: the root, the
/// fields its child's header is checked with, and the block can become the
/// head. The rest of the run goes.
#[test]
fn a_refused_run_keeps_a_block_the_engine_imported_meanwhile() {
    for (depth, at, salt) in [(1, 1, 21), (1, 3, 22), (2, 1, 23), (2, 3, 24), (0, 1, 25), (0, 2, 26)] {
        let what = format!("depth {depth}, imported as block {at} is checked");
        let rig = Rig::at_depth(&format!("meanwhile{salt}"), depth);
        let genesis = rig.genesis.hash();
        // Block 3's transaction has a nonce from the future.
        let mut blocks = chain(genesis, salt, 6, |number| (number == 3).then_some((1, 7)));
        if depth == 0 {
            // Its own root in the first header (as a deferred chain files it);
            // the second's is wrong, and the run ends there.
            let mut first = blocks[0].clone().into_block();
            first.header.state_root = Rig::new(&format!("meanwhile{salt}root")).import_as_the_engine(&blocks[0]);
            blocks[0] = first.seal_slow();
            let mut second = blocks[1].clone().into_block();
            second.header.parent_hash = blocks[0].hash();
            second.header.state_root = B256::repeat_byte(0xbb);
            blocks[1] = second.seal_slow();
            blocks.truncate(2);
        }
        let root = std::sync::OnceLock::new();
        let rules = During {
            at,
            during: || {
                // The run files on a thread of its own, beside its next block.
                let started = std::time::Instant::now();
                while at > 1 && !rig.qmdb.is_filed_by_run_only(&blocks[0].hash()) {
                    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{what}: the run files block 1");
                    std::thread::yield_now();
                }
                assert_eq!(rig.qmdb.is_filed_by_run_only(&blocks[0].hash()), at > 1, "{what}: the run's own filing");
                root.set(rig.import_as_the_engine(&blocks[0])).expect("once");
            },
        };
        let (out, handed) = rig.import_checked(genesis, &blocks, &rules);
        assert!(out.refused.is_some(), "{what}: {out:?}");
        assert_eq!((out.imported, handed.len()), (0, 0), "{what}");
        let root = *root.get().expect("the engine imported it");
        assert_eq!(rig.qmdb.root_of(&blocks[0].hash()), Some(root), "{what}: the engine's root");
        assert_eq!(executed_fields::missing_half(&blocks[0].hash()), "none", "{what}: the engine's fields");
        rig.assert_no_trace_of(&blocks[1..]);
        rig.qmdb.on_canonical(blocks[0].hash()).unwrap_or_else(|err| panic!("{what}: canonical: {err}"));
        rig.qmdb
            .insert_block_operations(blocks[0].hash(), B256::repeat_byte(salt), 2, n42_twig_core::qmdb_compat::QmdbOps::default())
            .unwrap_or_else(|err| panic!("{what}: the child's root: {err}"));
    }
}

/// The engine has recorded one half of a block's fields when the run is
/// refused: that half stays, the run's own half goes.
#[test]
fn a_refused_run_keeps_the_half_the_engine_recorded() {
    let rig = Rig::new("half");
    let blocks = chain(rig.genesis.hash(), 27, 5, |number| (number == 3).then_some((1, 7)));
    let hash = blocks[0].hash();
    let rules = During { at: 3, during: || executed_fields::remember_receipts(hash, B256::ZERO, Default::default(), 0) };
    let (out, _) = rig.import_checked(rig.genesis.hash(), &blocks, &rules);
    assert!(out.refused.is_some(), "{out:?}");
    assert_eq!(rig.qmdb.root_of(&hash), None);
    assert_eq!(executed_fields::missing_half(&hash), "state_root");
    rig.assert_no_trace_of(&blocks[1..]);
}

/// At depth 2 a block's result is carried two headers on: the run leaves its
/// last two blocks to the caller, and one of two blocks has nothing to check.
#[test]
fn at_depth_two_the_last_two_blocks_are_left_to_the_caller() {
    let rig = Rig::at_depth("depth2", 2);
    let blocks = chain(rig.genesis.hash(), 31, 5, |_| None);
    let (out, handed) = rig.import(rig.genesis.hash(), &blocks);
    assert_eq!((out.refused, out.unavailable), (None, None));
    assert_eq!((out.imported, out.head), (3, Some(blocks[2].hash())));
    assert_eq!(handed.len(), 3);
    for block in &blocks[..3] {
        assert!(rig.qmdb.root_of(&block.hash()).is_some(), "block {}", block.number);
    }
    rig.assert_no_trace_of(&blocks[3..]);

    let rig = Rig::at_depth("depth2short", 2);
    let blocks = chain(rig.genesis.hash(), 32, 2, |_| None);
    let (out, handed) = rig.import(rig.genesis.hash(), &blocks);
    assert!(out.unavailable.is_some() && handed.is_empty(), "{out:?}");
    rig.assert_no_trace_of(&blocks);
}

/// Under the chain's own rules the unexecuted last blocks are still judged by
/// what their headers carry: the result of a block the run executed. A wrong
/// one refuses the run, at either depth.
#[test]
fn the_header_of_the_last_block_is_checked_by_the_chains_rules() {
    for depth in [1u64, 2] {
        for wrong in [false, true] {
            let what = format!("depth {depth}, wrong {wrong}");
            let salt = 40 + 2 * depth as u8 + u8::from(wrong);
            let rig = Rig::at_depth(&format!("rules{salt}"), depth);
            let rules = n42_engine_types::hotstuff_consensus::HotStuffConsensus::new(Arc::clone(&rig.chain)).expect("rules");
            let count = depth + 2;
            // Empty blocks: every header carries the genesis's root and the
            // receipts root of no receipts, but for the first ones, which
            // carry the genesis header's own fields.
            let root = rig.qmdb.root_of(&rig.genesis.hash()).expect("genesis");
            let (no_receipts, _) = n42_engine_types::hotstuff_consensus::gov5_receipt_root_bloom(&[]);
            let mut parent = rig.genesis.hash();
            let blocks: Vec<_> = chain(parent, salt, count, |_| None)
                .into_iter()
                .map(|block| {
                    let mut block = block.into_block();
                    block.header.parent_hash = parent;
                    block.header.extra_data = n42_h2_consensus::HeaderExtra::for_view(u64::from(salt) * 1_000 + block.header.number).encode();
                    let executed = block.header.number > depth;
                    block.header.state_root = if executed { root } else { rig.genesis.state_root };
                    block.header.receipts_root = if executed { no_receipts } else { rig.genesis.receipts_root };
                    if wrong && block.header.number == count {
                        block.header.state_root = B256::repeat_byte(0xbd);
                    }
                    let block = block.seal_slow();
                    parent = block.hash();
                    block
                })
                .collect();
            let (out, handed) = rig.import_checked(rig.genesis.hash(), &blocks, &rules);
            if wrong {
                let why = out.refused.unwrap_or_else(|| panic!("{what}: taken"));
                assert!(why.contains(&format!("block {count} ")) && why.contains("header against parent"), "{what}: {why}");
                assert_eq!((out.imported, handed.len()), (0, 0), "{what}");
                rig.assert_no_trace_of(&blocks);
            } else {
                assert_eq!((out.refused, out.unavailable), (None, None), "{what}");
                assert_eq!((out.imported, handed.len()), (2, 2), "{what}");
            }
        }
    }
}

/// A block of the run that was imported before the run began keeps its record
/// and its fields when the run is refused.
#[test]
fn a_refused_run_keeps_a_block_held_before_it() {
    let rig = Rig::new("before");
    let blocks = chain(rig.genesis.hash(), 50, 5, |number| (number == 3).then_some((1, 7)));
    let root = rig.import_as_the_engine(&blocks[0]);
    let (out, _) = rig.import(rig.genesis.hash(), &blocks);
    assert!(out.refused.is_some(), "{out:?}");
    assert_eq!(rig.qmdb.root_of(&blocks[0].hash()), Some(root));
    assert_eq!(executed_fields::missing_half(&blocks[0].hash()), "none");
    rig.assert_no_trace_of(&blocks[1..]);
}

/// At or below the canonical head a block executed again to other operations
/// keeps its filed root (the tree does not leave the head for it); above the
/// head it is an error.
#[test]
fn other_operations_at_or_below_the_head_keep_the_filed_root() {
    let rig = Rig::new("canonical");
    let ops = |value: u8| {
        let mut ops = n42_twig_core::qmdb_compat::QmdbOps::default();
        ops.push([7; 32], Some(&[value]));
        ops
    };
    let hash = |number: u8| if number == 0 { rig.genesis.hash() } else { B256::repeat_byte(number) };
    let file = |number: u8, value: u8| rig.qmdb.insert_block_operations(hash(number - 1), hash(number), u64::from(number), ops(value));
    let roots: Vec<_> = (1..=4).map(|number| file(number, number).expect("filed")).collect();
    for number in 1..=3 {
        rig.qmdb.on_canonical(hash(number)).expect("canonical");
    }
    for number in 1..=3 {
        assert_eq!(file(number, 99).expect("kept"), roots[usize::from(number) - 1], "block {number}");
    }
    file(4, 99).expect_err("above the head");
    assert_eq!(rig.qmdb.head().map(|(_, head)| head), Some(hash(3)), "the head has not moved");
    for (number, root) in (1..=4).zip(&roots) {
        assert_eq!(rig.qmdb.root_of(&hash(number)), Some(*root), "block {number}");
    }
    assert_eq!(file(4, 4).expect("the same again"), roots[3]);
    rig.qmdb.on_canonical(hash(4)).expect("the chain goes on");
}

impl Rig {
    fn rules() -> RunRules {
        RunRules { lean: NoopConsensus::arc(), full: NoopConsensus::arc(), prefetch: Arc::new(|_| {}) }
    }

    fn evm_config(&self) -> n42_engine_types::N42EvmConfig<n42_header::N42ChainSpec> {
        n42_engine_types::N42EvmConfig::new(Arc::clone(&self.chain))
    }
}

/// What the node registers as `n42Engine_importRange`: nothing on a chain with
/// deferred execution, at either depth, nor without QMDB or HotStuff rules.
#[test]
fn the_method_is_registered_only_where_it_is_offered() {
    for depth in [0, 1, 2] {
        let rig = Rig::at_depth(&format!("method{depth}"), depth);
        let method = |qmdb, rules| method(rig.provider.clone(), rig.evm_config(), qmdb, rules, Arc::clone(&rig.chain));
        assert_eq!(method(Some(rig.qmdb.clone()), Some(Rig::rules())).is_some(), depth == 0, "depth {depth}");
        assert!(method(None, Some(Rig::rules())).is_none(), "depth {depth}: no QMDB");
        assert!(method(Some(rig.qmdb.clone()), None).is_none(), "depth {depth}: no rules");
    }
}

/// A whole call, from the payloads to the head: all blocks are asked of the
/// run but the ones it leaves to the caller, the engine takes each in order,
/// and the head moves to the last one taken. One the engine does not take
/// makes the call unavailable and moves nothing.
#[tokio::test]
async fn a_call_takes_every_block_but_those_left_to_the_caller() {
    use reth_payload_primitives::PayloadTypes as _;
    for (depth, salt) in [(1u64, 61u8), (2, 62), (0, 63)] {
        for refused_insert in [None, Some(1usize)] {
            let what = format!("depth {depth}, insert refused {refused_insert:?}");
            let salt = salt + if refused_insert.is_some() { 10 } else { 0 };
            let rig = Rig::at_depth(&format!("call{salt}"), depth);
            let mut blocks = chain(rig.genesis.hash(), salt, 5, |_| None);
            if depth == 0 {
                // Without deferred execution each header carries its own root,
                // the genesis's for an empty block.
                let root = rig.qmdb.root_of(&rig.genesis.hash()).expect("genesis");
                let mut parent = rig.genesis.hash();
                for block in &mut blocks {
                    let mut own = block.clone().into_block();
                    own.header.parent_hash = parent;
                    own.header.state_root = root;
                    *block = own.seal_slow();
                    parent = block.hash();
                }
            }
            let (inserts, mut taken) = tokio::sync::mpsc::unbounded_channel::<reth_node_builder::executed_inserts::ExecutedInsert>();
            let engine = tokio::spawn(async move {
                let mut hashes = Vec::new();
                while let Some(insert) = taken.recv().await {
                    let executed = insert.block.downcast::<Executed>().expect("an executed block");
                    let _ = insert.done.send(refused_insert != Some(hashes.len()));
                    hashes.push(executed.recovered_block.hash());
                }
                hashes
            });
            let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
            let moved = Arc::clone(&heads);
            let forkchoice: Forkchoice = Arc::new(move |head| {
                moved.lock().expect("heads").push(head);
                Box::pin(async { Ok(()) })
            });
            let call = serve(
                rig.provider.clone(),
                rig.evm_config(),
                rig.qmdb.clone(),
                Rig::rules(),
                Arc::clone(&rig.chain),
                inserts,
                move || Some(forkchoice.clone()),
            );
            let payloads = blocks.iter().map(|block| n42_engine_types::N42EngineTypes::block_to_payload(block.clone(), None)).collect();
            let out = call(payloads).await;
            drop(call);
            let taken = engine.await.expect("the engine");
            let count = blocks.len() - depth as usize;
            assert_eq!(taken, blocks[..count].iter().map(|block| block.hash()).collect::<Vec<_>>(), "{what}");
            assert_eq!(out.refused, None, "{what}");
            if refused_insert.is_some() {
                assert!(out.unavailable.is_some_and(|why| why.contains("did not take")), "{what}");
                assert_eq!((out.imported, out.head), (0, None), "{what}");
                assert!(heads.lock().expect("heads").is_empty(), "{what}: the head stays");
            } else {
                assert_eq!(out.unavailable, None, "{what}");
                let head = blocks[count - 1].hash();
                assert_eq!((out.imported, out.head), (count as u64, Some(head)), "{what}");
                assert_eq!(*heads.lock().expect("heads"), [head], "{what}");
            }
        }
    }
}

/// A caller that goes away does not stop its run, which goes on by itself:
/// the next call's run starts when that one has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_waits_for_the_run_of_a_caller_that_went_away() {
    use reth_payload_primitives::PayloadTypes as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    let rig = Rig::new("gone");
    let blocks = chain(rig.genesis.hash(), 81, 4, |_| None);
    let (entered, released) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
    let lean = {
        let (entered, released) = (Arc::clone(&entered), Arc::clone(&released));
        During {
            at: 1,
            during: move || {
                entered.fetch_add(1, SeqCst);
                let started = std::time::Instant::now();
                while !released.load(SeqCst) && started.elapsed() < std::time::Duration::from_secs(60) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            },
        }
    };
    let (inserts, mut taken) = tokio::sync::mpsc::unbounded_channel::<reth_node_builder::executed_inserts::ExecutedInsert>();
    tokio::spawn(async move {
        while let Some(insert) = taken.recv().await {
            let _ = insert.done.send(true);
        }
    });
    let forkchoice: Forkchoice = Arc::new(|_| Box::pin(async { Ok(()) }));
    let call = serve(
        rig.provider.clone(),
        rig.evm_config(),
        rig.qmdb.clone(),
        RunRules { lean: Arc::new(lean), ..Rig::rules() },
        Arc::clone(&rig.chain),
        inserts,
        move || Some(forkchoice.clone()),
    );
    let payloads = || blocks.iter().map(|block| n42_engine_types::N42EngineTypes::block_to_payload(block.clone(), None)).collect();
    let first = tokio::spawn(call(payloads()));
    while entered.load(SeqCst) == 0 {
        assert!(!first.is_finished(), "the first run reaches its first header");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    first.abort();
    assert!(first.await.is_err_and(|err| err.is_cancelled()), "the caller went away");
    let second = tokio::spawn(call(payloads()));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let beside = entered.load(SeqCst) - 1;
    released.store(true, SeqCst);
    let out = second.await.expect("the second call");
    assert_eq!(beside, 0, "a second run beside the first");
    assert_eq!((out.refused, out.unavailable, out.imported), (None, None, 3));
    assert_eq!(entered.load(SeqCst), 2);
}
