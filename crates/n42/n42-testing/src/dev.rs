#![allow(non_snake_case)]
use alloy_primitives::{FixedBytes, Sealable};
use alloy_rpc_types_engine::ExecutionPayloadV3;
use alloy_signer_local::PrivateKeySigner;
use reth_chainspec::make_genesis_header;
use reth_chainspec::{ChainSpec, N42};
use reth_consensus::Consensus;
use reth_ethereum_engine_primitives::ExecutionPayloadEnvelopeV3;
use reth_ethereum_forks::N42_HARDFORKS_FOR_CLIQUE_TEST;
use reth_node_api::{EngineTypes, FullNodeComponents, FullNodeTypes, PayloadTypes};
use reth_node_builder::node::NodeTypes;
use reth_payload_primitives::{BuiltPayload, PayloadKind};
use reth_primitives_traits::{NodePrimitives, SealedHeader};
use reth_provider::{BlockHashReader, BlockNumReader, BlockReaderIdExt};
use zerocopy::IntoBytes;

#[cfg(test)]
use crate::{snapshot_test_utils::TesterAccountPool, utils::n42_payload_attributes};

use alloy_genesis::CliqueConfig;
use alloy_primitives::{Address, Bytes, B256, U256};
use futures::StreamExt;
use n42_engine_types::N42Node;
use reth::{
    args::{DevArgs, DiscoveryArgs, NetworkArgs, RpcServerArgs},
    builder::Node,
    rpc::types::engine::ForkchoiceState,
};
use reth_node_builder::{rpc::RethRpcAddOns, FullNode, NodeBuilder, NodeConfig, NodeHandle};
use reth_tasks::Runtime;

use n42_clique::{EXTRA_SEAL, EXTRA_VANITY};
use n42_clique_utils::SIGNATURE_LENGTH;
use reth_primitives_traits::AlloyBlockHeader;
use std::{
    str::FromStr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

/// `engine_newPayloadV3` of a block without blobs, over the node's authenticated transport.
async fn new_payload(
    client: &alloy_rpc_client::RpcClient,
    payload: ExecutionPayloadV3,
) -> eyre::Result<reth::rpc::types::engine::PayloadStatus> {
    Ok(client.request("engine_newPayloadV3", (payload, Vec::<B256>::new(), B256::ZERO)).await?)
}

/// `engine_forkchoiceUpdatedV1` without attributes.
async fn forkchoice_updated(
    client: &alloy_rpc_client::RpcClient,
    state: ForkchoiceState,
) -> eyre::Result<reth::rpc::types::engine::ForkchoiceUpdated> {
    Ok(client.request("engine_forkchoiceUpdatedV1", (state, None::<()>)).await?)
}

/// Types representing tester votes and test structure
#[cfg(test)]
#[derive(Debug, Default)]
pub struct TesterVote {
    pub signer: String,
    pub voted: Option<String>,
    pub auth: Option<bool>,
    //pub checkpoint: Option<Vec<String>>,
    //pub newbatch: Option<bool>,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub struct CliqueTest {
    pub epoch: Option<u64>,
    pub signers: Vec<String>,
    pub votes: Vec<TesterVote>,
    pub results: Vec<String>,
    pub failure: Option<String>,
}

#[cfg(test)]
/// A test node's cross-block execution cache, in megabytes. reth's default is 4,096 MB and the cache
/// is allocated whole when a node starts (a fixed-capacity table); a test's node is not shut down
/// before the next test starts its own, so nine tests in one process filled a CI runner's 16 GB
/// within three seconds -- the kernel killed the test binary and the job lost its runner (exit 143).
/// The fleet runs with 128 MB; a dev chain needs far less.
const TEST_CROSS_BLOCK_CACHE_MB: usize = 64;

#[cfg(test)]
/// `n42_tx_types::alt_sig_enabled()` is a process-wide flag, written by every
/// node's `NodeBuilder::launch()` (from its own chain spec's `altSigTx`) and
/// read live by block validation. In this test binary every test launches a
/// node in the same process, so with the default parallel runner one test's
/// `launch()` can flip the flag under another test that is mid-launch or
/// mid-validation on a different chain. Only `test_altsig_transfer__…` reads
/// the flag's *value* (through a block that actually carries a 0x50
/// transaction); every other test is indifferent to it but still writes it
/// as a side effect of launching. Serializing just the `launch()` call --
/// held by the altsig test for its whole body, since that is the span in
/// which the value must stay `true` -- is enough to make the suite order
/// independent without serializing the tests themselves.
static ALT_SIG_FLAG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn get_addresses_from_extra_data(extra_data: Bytes) -> Vec<Address> {
    let signers_count = (extra_data.len() - EXTRA_VANITY - SIGNATURE_LENGTH) / Address::len_bytes();

    let mut signers = Vec::with_capacity(signers_count);

    for i in 0..signers_count {
        let start = EXTRA_VANITY + i * Address::len_bytes();
        let end = start + Address::len_bytes();
        signers.push(Address::from_slice(&extra_data[start..end]));
    }

    signers
}

/// Applies a test action to one consensus instance: sets the signer key, then
/// replaces the pending proposals with `vote`.
#[cfg(test)]
type ConsensusSetup =
    Arc<dyn Fn(String, Option<(Address, bool)>) -> eyre::Result<()> + Send + Sync>;

/// Reads the APoS snapshot at a block from one consensus instance.
#[cfg(test)]
type SnapshotReader =
    Arc<dyn Fn(u64, B256) -> eyre::Result<n42_primitives::Snapshot> + Send + Sync>;

/// Wraps [`N42ConsensusBuilder`] and publishes setters for every consensus it builds.
///
/// The node's consensus is not reachable from `FullNode`, and these tests re-sign each
/// block with a different authorized signer, so the key cannot just be baked into
/// `DevArgs` once at launch. Capturing each consensus as it is built keeps that on the
/// test side instead of widening the reth fork.
///
/// A node builds consensus twice — once for the consensus component and once inside
/// [`N42PayloadServiceBuilder`] — and the two instances hold independent signer state.
/// Payload building reads the second one, so every captured instance has to be set.
#[cfg(test)]
#[derive(Default, Clone)]
struct CapturingConsensusBuilder {
    setups: Arc<std::sync::Mutex<Vec<ConsensusSetup>>>,
    snapshots: Arc<std::sync::Mutex<Vec<SnapshotReader>>>,
}

#[cfg(test)]
impl CapturingConsensusBuilder {
    /// Arms every consensus instance this builder produced for the next block: signs
    /// with `key` and casts `vote` (an authorization vote on an address), if any.
    fn arm(&self, key: &str, vote: Option<(Address, bool)>) -> eyre::Result<()> {
        let setups = self
            .setups
            .lock()
            .map_err(|e| eyre::eyre!("consensus setups lock poisoned: {e}"))?
            .clone();
        eyre::ensure!(!setups.is_empty(), "consensus builder never ran");
        for setup in setups {
            setup(key.to_string(), vote)?;
        }
        Ok(())
    }

    /// Reads the APoS snapshot at `(number, hash)`. All captured instances share the
    /// same provider, so the first one is representative.
    fn snapshot(&self, number: u64, hash: B256) -> eyre::Result<n42_primitives::Snapshot> {
        let reader = self
            .snapshots
            .lock()
            .map_err(|e| eyre::eyre!("snapshot readers lock poisoned: {e}"))?
            .first()
            .cloned()
            .ok_or_else(|| eyre::eyre!("consensus builder never ran"))?;
        reader(number, hash)
    }
}

#[cfg(test)]
impl std::fmt::Debug for CapturingConsensusBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapturingConsensusBuilder").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<Node> reth_node_builder::components::ConsensusBuilder<Node> for CapturingConsensusBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec = n42_header::N42ChainSpec, Primitives = n42_tx_types::N42Primitives>>,
{
    type Consensus = Arc<n42_engine_types::N42Consensus<<Node as FullNodeTypes>::Provider>>;

    async fn build_consensus(
        self,
        ctx: &reth_node_builder::BuilderContext<Node>,
    ) -> eyre::Result<Self::Consensus> {
        let consensus = <n42_engine_types::N42ConsensusBuilder as reth_node_builder::components::ConsensusBuilder<Node>>::build_consensus(
            n42_engine_types::N42ConsensusBuilder::default(),
            ctx,
        )
        .await?;
        let handle = consensus.clone();
        self.setups
            .lock()
            .map_err(|e| eyre::eyre!("consensus setups lock poisoned: {e}"))?
            .push(Arc::new(move |key: String, vote: Option<(Address, bool)>| {
                type Block = n42_tx_types::Block;
                <_ as Consensus<Block>>::set_eth_signer_by_key(&*handle, Some(key))?;
                // Each block casts at most one vote, so clear whatever the previous
                // block left pending before arming the next one.
                for address in
                    <_ as Consensus<Block>>::proposals(&*handle)?.keys().copied().collect::<Vec<_>>()
                {
                    <_ as Consensus<Block>>::discard(&*handle, address)?;
                }
                if let Some((address, auth)) = vote {
                    <_ as Consensus<Block>>::propose(&*handle, address, auth)?;
                }
                Ok(())
            }));
        let handle = consensus.clone();
        self.snapshots
            .lock()
            .map_err(|e| eyre::eyre!("snapshot readers lock poisoned: {e}"))?
            .push(Arc::new(move |number: u64, hash: B256| {
                Ok(<_ as Consensus<n42_tx_types::Block>>::snapshot(
                    &*handle, number, hash, None,
                )?)
            }));
        Ok(consensus)
    }
}

#[cfg(test)]
async fn new_block<Node: FullNodeComponents, AddOns: RethRpcAddOns<Node>>(
    node: &FullNode<Node, AddOns>,
    eth_signer_key: String,
    vote: Option<(Address, bool)>,
    consensus: &CapturingConsensusBuilder,
) -> eyre::Result<()>
    where
    <<<Node as FullNodeTypes>::Types as NodeTypes>::Payload as PayloadTypes>::PayloadAttributes:
        From<reth::rpc::types::engine::PayloadAttributes>,
    <<Node as FullNodeTypes>::Types as NodeTypes>::Primitives: NodePrimitives<Block = n42_tx_types::Block>,
    <<Node as FullNodeTypes>::Types as NodeTypes>::Payload: EngineTypes,
{
    new_block_at(node, eth_signer_key, vote, consensus, None).await
}

/// `new_block` with the block's timestamp chosen by the caller (the wall clock
/// when `None`): a fixed timestamp makes a chain reproducible, which a
/// cross-client fixture needs.
async fn new_block_at<Node: FullNodeComponents, AddOns: RethRpcAddOns<Node>>(
    node: &FullNode<Node, AddOns>,
    eth_signer_key: String,
    vote: Option<(Address, bool)>,
    consensus: &CapturingConsensusBuilder,
    timestamp: Option<u64>,
) -> eyre::Result<()>
    where
    // replaces the old PayloadBuilderAttributes: From<EthPayloadBuilderAttributes>
    // bound; upstream removed that associated type
    <<<Node as FullNodeTypes>::Types as NodeTypes>::Payload as PayloadTypes>::PayloadAttributes:
        From<reth::rpc::types::engine::PayloadAttributes>,
    <<Node as FullNodeTypes>::Types as NodeTypes>::Primitives: NodePrimitives<Block = n42_tx_types::Block>,
    <<Node as FullNodeTypes>::Types as NodeTypes>::Payload: EngineTypes,
{
    let best_number = node.provider.chain_info().unwrap().best_number;
    println!("best_number={best_number}");
    println!("eth_signer_key={eth_signer_key}");
    let parent_hash = node.provider.latest_header().unwrap().unwrap().hash();
    println!("parent_hash={parent_hash:?}");
    println!(
        "header={:?}",
        node.provider.latest_header().unwrap().unwrap().header()
    );
    println!(
        "header hash={:?}",
        node.provider
            .latest_header()
            .unwrap()
            .unwrap()
            .header()
            .hash_slow()
    );
    let timestamp = timestamp.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    });
    let eth_signer =
        PrivateKeySigner::from_bytes(&FixedBytes::from_str(&eth_signer_key).unwrap()).unwrap();
    let eth_signer_address = eth_signer.address();
    let attributes = n42_payload_attributes(timestamp, parent_hash, eth_signer_address);
    // Without a signer APoS cannot seal, the payload job fails, and every test here
    // dies on "missing payload".
    consensus.arm(&eth_signer_key, vote)?;
    let payload_id = node
        .payload_builder_handle
        .send_new_payload(reth_payload_builder::BuildNewPayload {
            attributes: attributes.clone().into(),
            parent_hash,
            resources: Default::default(),
        })
        .await
        .unwrap()?;
    println!("payload_id={payload_id}");

    let payload_type = node
        .payload_builder_handle
        .resolve_kind(payload_id, PayloadKind::default())
        .await
        .unwrap()?;
    println!("payload_type={payload_type:?}");
    let extra_data = payload_type.block().header().extra_data().clone();
    println!("header={:?}", payload_type.block().header());
    println!("extra_data={extra_data:?}");
    let signer_addresses = get_addresses_from_extra_data(extra_data);
    println!("signer_addresses={signer_addresses:?}");

    let payload = payload_type.clone();

    let client = node.engine_http_client();
    let execution_payload =
        ExecutionPayloadV3::from_block_slow(&payload.block().clone().into_block());
    let submission =
        new_payload(&client, execution_payload).await?;
    println!("submission={submission:?}");

    let current_head = parent_hash;
    let new_head = payload_type.block().hash();
    forkchoice_updated(
            &client,
            ForkchoiceState {
            head_block_hash: new_head,
            safe_block_hash: current_head,
            finalized_block_hash: current_head,
        },
        )
    .await?;
    println!(
        "latest block_hash={:?}",
        node.provider.latest_header().unwrap().unwrap().hash()
    );
    Ok(())
}

#[cfg(test)]
impl CliqueTest {
    fn gen_chainspec(&self, accounts: &mut TesterAccountPool) -> ChainSpec {
        let signers: Vec<Address> = self.signers.iter().map(|s| accounts.address(s)).collect();

        let mut chainspec = (**N42).clone();
        let mut extra_data =
            vec![0u8; EXTRA_VANITY + self.signers.len() * Address::len_bytes() + EXTRA_SEAL];
        for (j, signer) in signers.iter().enumerate() {
            let start = EXTRA_VANITY + j * Address::len_bytes();
            let end = start + Address::len_bytes();
            extra_data[start..end].copy_from_slice(signer.as_bytes());
        }
        chainspec.genesis.extra_data = extra_data.into();
        let hardforks = N42_HARDFORKS_FOR_CLIQUE_TEST.clone();
        let genesis_header = SealedHeader::new_unhashed(
            make_genesis_header(&chainspec.genesis, &hardforks),
            //genesis_hash,
        );
        if let Some(epoch) = self.epoch {
            chainspec.genesis.config.clique = Some(CliqueConfig {
                epoch: Some(epoch),
                period: None,
            });
        }

        chainspec.hardforks = hardforks;
        chainspec.genesis_header = genesis_header;
        chainspec
    }

    async fn happy_path(&self) -> eyre::Result<()> {
        reth_tracing::init_test_tracing();
        // upstream removed with_existing_handle; Runtime::test() is the test constructor
        let runtime = Runtime::test();

        let network_config = NetworkArgs {
            discovery: DiscoveryArgs {
                disable_discovery: true,
                ..DiscoveryArgs::default()
            },
            ..NetworkArgs::default()
        };
        let mut accounts = TesterAccountPool::new();
        let chainspec = self.gen_chainspec(&mut accounts);

        let mut node_config = NodeConfig::new(Arc::new(chainspec))
            .with_network(network_config.clone())
            .with_unused_ports()
            .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
            .with_dev(DevArgs {
                dev: false,
                consensus_signer_private_key: Some(B256::random().to_string()),
                ..Default::default()
            });
        node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;

        let capturing_consensus = CapturingConsensusBuilder::default();
        let NodeHandle { node, .. } = {
            let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
            NodeBuilder::new(node_config.clone())
                .map_chainspec(n42_header::N42ChainSpec::from)
                .testing_node(runtime.clone())
                .with_types::<N42Node>()
                .with_components(
                    N42Node::default()
                        .components_builder()
                        .consensus(capturing_consensus.clone())
                        .payload(n42_engine_types::N42PayloadServiceBuilder::new(
                            capturing_consensus.clone(),
                        )),
                )
                .with_add_ons(N42Node::default().add_ons())
                .launch()
                .await?
        };

        let payload_events = node.payload_builder_handle.subscribe().await?;
        let mut payload_event_stream = payload_events.into_stream();

        // TODO: In reth v1.5.0, consensus is not directly accessible from FullNode.
        // For now, skip the consensus-related tests and just verify block production.
        // This needs to be fixed by implementing a proper way to access consensus through NodeAddOns.

        for vote in &self.votes {
            let vote_cast = vote
                .voted
                .as_ref()
                .map(|voted| (accounts.address(voted), vote.auth.unwrap_or(true)));
            let eth_signer_key = hex::encode(accounts.secret_key(&vote.signer).to_secret_bytes());
            println!("signer={} eth_signer_key={eth_signer_key:?}", vote.signer);
            new_block(&node, eth_signer_key, vote_cast, &capturing_consensus).await?;
        }
        let best_number = node.provider.chain_info().unwrap().best_number;
        let block_hash = node.provider.block_hash(best_number).unwrap().unwrap();
        println!("best_number={best_number:?}, block_hash={block_hash:?}");

        let snapshot = capturing_consensus.snapshot(best_number, block_hash)?;
        println!("snapshot={snapshot:?}");
        let mut expected_signers: Vec<Address> =
            self.results.iter().map(|a| accounts.address(a)).collect();
        expected_signers.sort_unstable();
        let mut actual_signers = snapshot.signers.clone();
        actual_signers.sort_unstable();
        assert_eq!(actual_signers, expected_signers);

        let first_event = payload_event_stream.next().await.unwrap()?;
        let second_event = payload_event_stream.next().await.unwrap()?;
        println!("first_event={first_event:?}");
        println!("second_event={second_event:?}");

        Ok(())
    }

    async fn run(&self) -> eyre::Result<()> {
        match self.happy_path().await {
            Ok(_) => (),
            Err(e) => {
                println!("error: {e:?}");
                assert_eq!(e.to_string(), self.failure.clone().unwrap());
            }
        }
        Ok(())
    }
}

#[tokio::test]
async fn test_single_signer__no_votes_cast() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string()],
        votes: vec![TesterVote {
            signer: "A".to_string(),
            ..Default::default()
        }],
        results: vec!["A".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_single_signer__voting_to_add_two_others__only_accept_first__second_needs_2_votes(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("B".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_two_signers__voting_to_add_three_others__only_accept_first_two__third_needs_3_votes_already(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("E".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("E".to_string()),
                auth: Some(true),
            },
        ],
        results: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_single_signer__dropping_itself__weird__but_one_less_cornercase_by_explicitly_allowing_this(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string()],
        votes: vec![TesterVote {
            signer: "A".to_string(),
            voted: Some("A".to_string()),
            auth: Some(false),
        }],
        results: vec![],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_two_signers__actually_needing_mutal_consent_to_drop_either_of_them__not_fulfilled(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![TesterVote {
            signer: "A".to_string(),
            voted: Some("B".to_string()),
            auth: Some(false),
            ..Default::default()
        }],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_two_signers__actually_needing_mutal_consent_to_drop_either_of_them__fulfilled(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_three_signers__two_of_them_deciding_to_drop_the_third() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_four_signers__consensus_of_two_not_being_enough_to_drop_anyone() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_four_signers__consensus_of_three_already_being_enough_to_drop_someone(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_authorizations_are_counted_once_per_signer_per_target() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_authorizing_multiple_accounts_concurrently_is_permitted() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(true),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(true),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
                ..Default::default()
            },
        ],
        results: vec![
            "A".to_string(),
            "B".to_string(),
            "D".to_string(),
            "C".to_string(),
        ],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_deauthorizations_are_counted_once_per_signer_per_target() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_deauthorizing_multiple_accounts_concurrently_is_permitted() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_votes_from_deauthorized_signers_are_discarded_immediately__deauth_votes(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        votes: vec![
            TesterVote {
                signer: "C".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("B".to_string()),
                auth: Some(false),
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_votes_from_deauthorized_signers_are_discarded_immediately__auth_votes(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        votes: vec![
            TesterVote {
                signer: "C".to_string(),
                voted: Some("D".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(true),
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_cascading_changes_are_not_allowed__only_the_account_being_voted_on_may_change(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
                ..Default::default()
            },
        ],
        results: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_changes_reaching_consensus_out_of_bounds__via_a_deauth__execute_on_touch(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_changes_reaching_consensus_out_of_bounds__via_a_deauth__may_go_out_of_consensus_on_first_touch(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("D".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
        ],
        results: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_ensure_that_pending_votes_dont_survive_authorization_status_changes(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec![
            "A".to_string(),
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
            "E".to_string(),
        ],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("F".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("F".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("F".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "D".to_string(),
                voted: Some("F".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "E".to_string(),
                voted: Some("F".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("F".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("F".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "D".to_string(),
                voted: Some("F".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "E".to_string(),
                voted: Some("F".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("A".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "C".to_string(),
                voted: Some("A".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "D".to_string(),
                voted: Some("A".to_string()),
                auth: Some(false),
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("F".to_string()),
                auth: Some(true),
            },
        ],
        results: vec![
            "B".to_string(),
            "C".to_string(),
            "D".to_string(),
            "E".to_string(),
            "F".to_string(),
        ],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_epoch_transitions_reset_all_votes_to_allow_chain_checkpointing() -> eyre::Result<()> {
    let test = CliqueTest {
        epoch: Some(3),
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                // checkpoint is done on this block per epoch setting
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                voted: Some("C".to_string()),
                auth: Some(true),
            },
        ],
        results: vec!["A".to_string(), "B".to_string()],
        failure: None,
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_an_unauthorized_signer_should_not_be_able_to_sign_blocks() -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string()],
        votes: vec![TesterVote {
            signer: "B".to_string(),
            ..Default::default()
        }],
        //failure: Some("unauthorized signer".to_string()),
        failure: Some("missing payload".to_string()),
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_an_authorized_signer_that_signed_recently_should_not_be_able_to_sign_again(
) -> eyre::Result<()> {
    let test = CliqueTest {
        signers: vec!["A".to_string(), "B".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
        ],
        //failure: Some("recently signed".to_string()),
        failure: Some("missing payload".to_string()),
        ..Default::default()
    };
    test.run().await
}

#[tokio::test]
async fn test_recent_signatures_should_not_reset_on_checkpoint_blocks_imported() -> eyre::Result<()>
{
    let test = CliqueTest {
        epoch: Some(3),
        signers: vec!["A".to_string(), "B".to_string(), "C".to_string()],
        votes: vec![
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "B".to_string(),
                ..Default::default()
            },
            TesterVote {
                // checkpoint is done on this block per epoch setting
                signer: "A".to_string(),
                ..Default::default()
            },
            TesterVote {
                signer: "A".to_string(),
                ..Default::default()
            },
        ],
        //failure: Some("recently signed".to_string()),
        failure: Some("missing payload".to_string()),
        ..Default::default()
    };
    test.run().await
}


/// End to end, `N42_QMDB_READS=verify`: the QMDB read view is built at
/// initialisation, registered as the providers' state reader, moved by
/// persistence, and every latest-state read the engine and the payload builder
/// make through the hashed tables is compared with it -- none may disagree.
///
/// Ignored by default: the reader registry is process-wide, so a parallel test
/// persisting its own chain would move this view. Run it alone:
/// `cargo test -p n42-testing --lib test_qmdb_chain__read_view_verifies -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "the state reader registry is process-wide; run alone"]
async fn test_qmdb_chain__read_view_verifies_against_the_hashed_tables() -> eyre::Result<()> {
    use n42_qmdb_reth::{n42_state, register_state_reader, with_declared_state_scheme, QmdbNodeState};

    // SAFETY: set before any thread reads it; the test runs alone (see above).
    unsafe { std::env::set_var("N42_QMDB_READS", "verify") };
    reth_tracing::init_test_tracing();
    let runtime = Runtime::test();
    let mut accounts = TesterAccountPool::new();
    let base = CliqueTest { signers: vec!["A".to_string()], ..Default::default() };
    let mut chainspec = base.gen_chainspec(&mut accounts);
    let sender = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42))?;
    chainspec.genesis.alloc.insert(
        sender.address(),
        alloy_genesis::GenesisAccount { balance: U256::from(10u128.pow(18)), ..Default::default() },
    );
    chainspec.genesis.config.extra_fields.insert_value("stateScheme".to_string(), "qmdb")?;
    let chainspec = Arc::new(with_declared_state_scheme(chainspec)?);

    let dir = std::env::temp_dir().join(format!("n42-qmdb-reads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let qmdb = QmdbNodeState::new_with_entry_file(chainspec.clone(), &dir, true);
    qmdb.set_read_view_wanted(true);

    // Persist every block at once, so the view is moved by the database's
    // persistence rather than left at genesis.
    let mut node_config = NodeConfig::new(chainspec.clone())
        .with_network(NetworkArgs {
            discovery: DiscoveryArgs { disable_discovery: true, ..DiscoveryArgs::default() },
            ..NetworkArgs::default()
        })
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_dev(DevArgs {
            dev: false,
            consensus_signer_private_key: Some(B256::random().to_string()),
            ..Default::default()
        });
    node_config.engine.persistence_threshold = 0;
    node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;
    let capturing_consensus = CapturingConsensusBuilder::default();
    let types = N42Node::with_qmdb(Some(qmdb.clone()));
    let NodeHandle { node, .. } = {
        let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
        NodeBuilder::new(node_config)
            .map_chainspec(n42_header::N42ChainSpec::from)
            .testing_node(runtime.clone())
            .with_types::<N42Node>()
            .with_components(
                types
                    .components_builder()
                    .consensus(capturing_consensus.clone())
                    .payload(
                        n42_engine_types::N42PayloadServiceBuilder::new(capturing_consensus.clone())
                            .with_qmdb(Some(qmdb.clone())),
                    ),
            )
            .with_add_ons(types.add_ons())
            .launch()
            .await?
    };

    let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
    qmdb.initialize((0, genesis_hash))?;
    assert!(qmdb.read_view().is_some(), "the read view is built in file mode");
    assert!(register_state_reader(&qmdb), "verify mode registers the view");

    let key = hex::encode(accounts.secret_key("A").to_secret_bytes());
    for (nonce, number) in (1..=8u64).enumerate() {
        let tx = alloy_consensus::TxEip1559 {
            chain_id: chainspec.chain().id(),
            nonce: nonce as u64,
            gas_limit: 21_000,
            max_fee_per_gas: 10_000_000_000,
            // A tip, so every block credits its signer: the builder and the
            // engine's execution must credit the same account (the APoS
            // beneficiary is the recovered signer on both sides).
            max_priority_fee_per_gas: 1_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x70 + number as u8)),
            value: U256::from(1_000u64 * number),
            ..Default::default()
        };
        let signature = alloy_signer::SignerSync::sign_hash_sync(
            &sender,
            &alloy_consensus::SignableTransaction::signature_hash(&tx),
        )?;
        let signed = n42_tx_types::N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::new_unhashed(
            tx.into(),
            signature,
        ));
        let encoded_len = alloy_eips::eip2718::Encodable2718::encode_2718_len(&signed);
        let recovered = reth_primitives_traits::Recovered::new_unchecked(signed, sender.address());
        let pooled = n42_engine_types::N42PooledTransaction::new(recovered, encoded_len);
        reth_transaction_pool::TransactionPool::add_transaction(
            &node.pool,
            reth_transaction_pool::TransactionOrigin::Local,
            pooled,
        )
        .await?;
        new_block(&node, key.clone(), None, &capturing_consensus).await?;
        let header = node.provider.latest_header()?.expect("a head");
        assert_eq!(header.number, number, "block {number} was not accepted");
        qmdb.on_canonical(header.hash())?;
        // Diagnostics: who was paid, and what the database holds for it.
        let head_state = reth_provider::StateProviderFactory::latest(&node.provider)?;
        let signer = n42_clique_utils::recover_address(&header).ok();
        println!(
            "block {number}: header beneficiary={} signer={signer:?} gas_used={} signer_account={:?}",
            header.beneficiary,
            header.gas_used,
            signer.map(|s| reth_provider::AccountReader::basic_account(&head_state, &s)).transpose()?,
        );
    }

    // Wait for the database to persist the chain (the view moves with it).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while reth_provider::BlockNumReader::best_block_number(&node.provider)? < 6 {
        assert!(std::time::Instant::now() < deadline, "the database did not persist the blocks");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // Reads at the latest persisted version, as a provider after the run would make them.
    let latest = reth_provider::StateProviderFactory::latest(&node.provider)?;
    let recipient = Address::with_last_byte(0x71);
    let _ = reth_provider::AccountReader::basic_account(&latest, &recipient)?;
    let _ = reth_provider::AccountReader::basic_account(&latest, &sender.address())?;

    let (checks, mismatches, declines, answers) = n42_state::stats();
    let view = qmdb.read_view().expect("built");
    println!(
        "qmdb reads: checks={checks} mismatches={mismatches} declines={declines} answers={answers} view_head={:?} view_valid={}",
        view.head(),
        view.is_valid()
    );
    for detail in n42_state::recent_mismatches() {
        println!("qmdb read mismatch: {detail}");
    }
    assert_eq!(mismatches, 0, "the QMDB read view disagreed with the hashed tables");
    assert!(checks > 0, "no read was checked against the view");
    assert!(view.is_valid(), "the view was invalidated");
    assert!(view.head().0 >= 6, "persistence did not move the view");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// P2 (mxcp1-s): a depth-1 reorg of a PERSISTED head on a QMDB chain. The
/// old head is read back from the database and unwound with no Merkle-Patricia
/// trie work (`n42_state::qmdb_owns_state`: no trie-revert computation, no trie
/// rows written), and the node ends where a node that never saw the orphan
/// stands: the same head, the same QMDB root, and the same `HashedAccounts` /
/// `HashedStorages` / plain state.
///
/// Two nodes, one after the other: R builds 1, 2, 3f; O builds 1, 2, 3 (a
/// transfer), persists 3, then takes 3f on 2 and the forkchoice to it. Every
/// block is persisted at once (`persistence_threshold` 0 and no in-memory
/// buffer), so O's old head 3 is only in the database when the reorg comes.
///
/// Ignored by default: the QMDB reader registry is process-wide (O registers
/// its reader). Run it alone:
/// `cargo test -p n42-testing --lib test_qmdb_chain__a_persisted_head_reorged_out -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "the state reader registry is process-wide; run alone"]
async fn test_qmdb_chain__a_persisted_head_reorged_out_leaves_the_state_of_a_node_that_never_saw_it() -> eyre::Result<()> {
    use n42_qmdb_reth::{n42_state, register_state_reader, with_declared_state_scheme, QmdbNodeState};
    use reth_db::{cursor::DbCursorRO, tables, transaction::DbTx};
    use reth_provider::{BlockNumReader, DatabaseProviderFactory};

    reth_tracing::init_test_tracing();
    const T0: u64 = 1_750_000_000;
    let mut accounts = TesterAccountPool::new();
    let base = CliqueTest { signers: vec!["A".to_string()], ..Default::default() };
    let mut chainspec = base.gen_chainspec(&mut accounts);
    let sender = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42))?;
    chainspec.genesis.alloc.insert(
        sender.address(),
        alloy_genesis::GenesisAccount { balance: U256::from(10u128.pow(18)), ..Default::default() },
    );
    chainspec.genesis.config.extra_fields.insert_value("stateScheme".to_string(), "qmdb")?;
    let chainspec = Arc::new(with_declared_state_scheme(chainspec)?);
    let key = hex::encode(accounts.secret_key("A").to_secret_bytes());
    let transfer = |nonce: u64| -> eyre::Result<n42_engine_types::N42PooledTransaction> {
        let tx = alloy_consensus::TxEip1559 {
            chain_id: chainspec.chain().id(),
            nonce,
            gas_limit: 21_000,
            max_fee_per_gas: 10_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x70 + nonce as u8)),
            value: U256::from(1_000u64 * (nonce + 1)),
            ..Default::default()
        };
        let signature =
            alloy_signer::SignerSync::sign_hash_sync(&sender, &alloy_consensus::SignableTransaction::signature_hash(&tx))?;
        let signed = n42_tx_types::N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::new_unhashed(
            tx.into(),
            signature,
        ));
        let encoded_len = alloy_eips::eip2718::Encodable2718::encode_2718_len(&signed);
        let recovered = reth_primitives_traits::Recovered::new_unchecked(signed, sender.address());
        Ok(n42_engine_types::N42PooledTransaction::new(recovered, encoded_len))
    };

    // The QMDB root, the head, and every hashed and plain state row.
    type Rows = (B256, B256, Vec<String>, Vec<String>, Vec<String>, Vec<String>);
    // What a node's database and forest hold once block 3 is persisted.
    macro_rules! state_of {
        ($node:expr, $qmdb:expr) => {{
            let provider = $node.provider.database_provider_ro()?;
            let tx = provider.tx_ref();
            let mut accounts = Vec::new();
            for row in tx.cursor_read::<tables::HashedAccounts>()?.walk(None)? {
                accounts.push(format!("{:?}", row?));
            }
            let mut storages = Vec::new();
            for row in tx.cursor_dup_read::<tables::HashedStorages>()?.walk(None)? {
                storages.push(format!("{:?}", row?));
            }
            let mut plain_accounts = Vec::new();
            for row in tx.cursor_read::<tables::PlainAccountState>()?.walk(None)? {
                plain_accounts.push(format!("{:?}", row?));
            }
            let mut plain_storages = Vec::new();
            for row in tx.cursor_dup_read::<tables::PlainStorageState>()?.walk(None)? {
                plain_storages.push(format!("{:?}", row?));
            }
            let head = provider.block_hash(3)?.expect("block 3 persisted");
            let root = $qmdb.root_of(&head).expect("the forest holds the head's root");
            let rows: Rows = (root, head, accounts, storages, plain_accounts, plain_storages);
            rows
        }};
    }
    macro_rules! launch {
        ($tag:expr) => {{
            let dir = std::env::temp_dir().join(format!("n42-qmdb-reorg-{}-{}", $tag, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let qmdb = QmdbNodeState::new_with_entry_file(chainspec.clone(), &dir, true);
            let mut node_config = NodeConfig::new(chainspec.clone())
                .with_network(NetworkArgs {
                    discovery: DiscoveryArgs { disable_discovery: true, ..DiscoveryArgs::default() },
                    ..NetworkArgs::default()
                })
                .with_unused_ports()
                .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
                .with_dev(DevArgs {
                    dev: false,
                    consensus_signer_private_key: Some(B256::random().to_string()),
                    ..Default::default()
                });
            // Profile 1's persistence: every canonical block at once, none kept in memory.
            node_config.engine.persistence_threshold = 0;
            node_config.engine.memory_block_buffer_target = Some(0);
            node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;
            let consensus = CapturingConsensusBuilder::default();
            let types = N42Node::with_qmdb(Some(qmdb.clone()));
            let NodeHandle { node, .. } = {
                let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
                NodeBuilder::new(node_config)
                    .map_chainspec(n42_header::N42ChainSpec::from)
                    .testing_node(Runtime::test())
                    .with_types::<N42Node>()
                    .with_components(
                        types
                            .components_builder()
                            .consensus(consensus.clone())
                            .payload(
                                n42_engine_types::N42PayloadServiceBuilder::new(consensus.clone())
                                    .with_qmdb(Some(qmdb.clone())),
                            ),
                    )
                    .with_add_ons(types.add_ons())
                    .launch()
                    .await?
            };
            let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
            qmdb.initialize((0, genesis_hash))?;
            (node, qmdb, consensus, dir, genesis_hash)
        }};
    }
    // Blocks 1 and 2, the same on both nodes (fixed timestamps, the same transfers).
    macro_rules! common_prefix {
        ($node:expr, $qmdb:expr, $consensus:expr) => {{
            let mut hashes = Vec::new();
            for number in 1..=2u64 {
                reth_transaction_pool::TransactionPool::add_transaction(
                    &$node.pool,
                    reth_transaction_pool::TransactionOrigin::Local,
                    transfer(number - 1)?,
                )
                .await?;
                new_block_at(&$node, key.clone(), None, &$consensus, Some(T0 + number)).await?;
                let header = $node.provider.latest_header()?.expect("a head");
                eyre::ensure!(header.number == number, "block {number} was not accepted");
                $qmdb.on_canonical(header.hash())?;
                hashes.push(header.hash());
            }
            hashes
        }};
    }
    macro_rules! wait_persisted {
        ($node:expr, $hash:expr) => {{
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                let provider = $node.provider.database_provider_ro()?;
                if provider.last_block_number()? >= 3 && provider.block_hash(3)? == Some($hash) {
                    break;
                }
                eyre::ensure!(std::time::Instant::now() < deadline, "block 3 ({}) was not persisted", $hash);
                drop(provider);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }};
    }
    macro_rules! forkchoice {
        ($node:expr, $head:expr, $genesis:expr) => {{
            let client = $node.engine_http_client();
            let updated = forkchoice_updated(
            &client,
            reth::rpc::types::engine::ForkchoiceState {
                    head_block_hash: $head,
                    safe_block_hash: $genesis,
                    finalized_block_hash: $genesis,
                },
        )
            .await?;
            eyre::ensure!(updated.payload_status.is_valid(), "forkchoice to {}: {updated:?}", $head);
        }};
    }

    // R: never sees the orphan.
    let (reference, reference_state) = {
        let (node, qmdb, consensus, dir, genesis) = launch!("ref");
        let prefix = common_prefix!(node, qmdb, consensus);
        let three_f = build_and_submit_on(&node, &key, &consensus, prefix[1], T0 + 103).await?;
        eyre::ensure!(three_f.body().transactions.is_empty(), "3f is empty");
        forkchoice!(node, three_f.hash(), genesis);
        qmdb.on_canonical(three_f.hash())?;
        wait_persisted!(node, three_f.hash());
        let rows = state_of!(node, qmdb);
        let _ = std::fs::remove_dir_all(&dir);
        ((prefix, three_f.hash()), rows)
    };

    // O: persists 3, then is reorged onto 3f with its QMDB reader registered.
    let (node, qmdb, consensus, dir, genesis) = launch!("orphan");
    register_state_reader(&qmdb);
    assert!(n42_state::qmdb_owns_state(), "an initialised QMDB node registers its reader");
    let prefix = common_prefix!(node, qmdb, consensus);
    assert_eq!(prefix, reference.0, "both nodes built the same blocks 1 and 2");
    reth_transaction_pool::TransactionPool::add_transaction(
        &node.pool,
        reth_transaction_pool::TransactionOrigin::Local,
        transfer(2)?,
    )
    .await?;
    new_block_at(&node, key.clone(), None, &consensus, Some(T0 + 3)).await?;
    let three = node.provider.latest_header()?.expect("a head");
    eyre::ensure!(three.number == 3, "block 3 was not accepted");
    qmdb.on_canonical(three.hash())?;
    wait_persisted!(node, three.hash());
    let orphan_root = qmdb.root_of(&three.hash()).expect("the forest holds block 3's root");

    let computes = n42_state::trie_revert_computes();
    let three_f = build_and_submit_on(&node, &key, &consensus, prefix[1], T0 + 103).await?;
    eyre::ensure!(three_f.hash() == reference.1, "the same 3f as the reference built");
    let started = std::time::Instant::now();
    forkchoice!(node, three_f.hash(), genesis);
    let reorg = started.elapsed();
    qmdb.on_canonical(three_f.hash())?;
    wait_persisted!(node, three_f.hash());
    println!("the reorg's forkchoice took {reorg:?}");
    assert_eq!(qmdb.head(), Some((3, three_f.hash())), "the forest's canonical head moved to 3f");

    let rows = state_of!(node, qmdb);
    assert_eq!(n42_state::trie_revert_computes(), computes, "no trie reverts were computed from the database");
    {
        let provider = node.provider.database_provider_ro()?;
        assert_eq!(provider.tx_ref().entries::<tables::AccountsTrie>()?, 0, "no account trie rows written");
        assert_eq!(provider.tx_ref().entries::<tables::StoragesTrie>()?, 0, "no storage trie rows written");
    }
    assert_ne!(orphan_root, rows.0, "the orphan moved the root (the test is not vacuous)");
    assert_eq!(rows.0, reference_state.0, "the QMDB root of a node that never saw the orphan");
    assert_eq!(rows.1, reference_state.1, "the same head");
    assert_eq!(rows.2, reference_state.2, "the same HashedAccounts");
    assert_eq!(rows.3, reference_state.3, "the same HashedStorages");
    assert_eq!(rows.4, reference_state.4, "the same PlainAccountState");
    assert_eq!(rows.5, reference_state.5, "the same PlainStorageState");
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// On a QMDB chain every header this node produces carries the forest root, its
/// own engine validates each block against the same forest, and a restart picks
/// the forest up where the chain is.
///
/// This goes through the real paths: the payload builder computes the root, the
/// block is handed back over the Engine API, and reth's engine tree validates it
/// with the QMDB strategy installed. A mismatch anywhere and the engine rejects
/// the block, so the chain not advancing is the failure signal.
#[tokio::test(flavor = "multi_thread")]
async fn test_qmdb_chain__headers_carry_the_forest_root_and_validate() -> eyre::Result<()> {
    use n42_qmdb_reth::{with_declared_state_scheme, QmdbNodeState};

    reth_tracing::init_test_tracing();
    let runtime = Runtime::test();
    let mut accounts = TesterAccountPool::new();
    let base = CliqueTest {
        signers: vec!["A".to_string()],
        ..Default::default()
    };
    let mut chainspec = base.gen_chainspec(&mut accounts);
    let mpt_genesis_root = chainspec.genesis_header.state_root;

    // A funded sender, so one block can carry a transaction and actually move
    // the root. Empty blocks leave a QMDB root where it was, which would let a
    // builder that never appended anything pass every assertion below.
    let sender = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42))?;
    chainspec.genesis.alloc.insert(
        sender.address(),
        alloy_genesis::GenesisAccount {
            balance: U256::from(10u128.pow(18)),
            ..Default::default()
        },
    );

    // Declare the scheme the way gov5 does, in the genesis config.
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("stateScheme".to_string(), "qmdb")?;
    let chainspec = with_declared_state_scheme(chainspec)?;
    assert_ne!(
        chainspec.genesis_header.state_root, mpt_genesis_root,
        "a QMDB genesis has a different root than the same alloc on MPT",
    );
    let chainspec = Arc::new(chainspec);

    let dir = std::env::temp_dir().join(format!("n42-qmdb-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let qmdb = QmdbNodeState::new(chainspec.clone(), &dir);

    let mut node_config = NodeConfig::new(chainspec.clone())
        .with_network(NetworkArgs {
            discovery: DiscoveryArgs {
                disable_discovery: true,
                ..DiscoveryArgs::default()
            },
            ..NetworkArgs::default()
        })
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_dev(DevArgs {
            dev: false,
            consensus_signer_private_key: Some(B256::random().to_string()),
            ..Default::default()
        });
    node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;

    let capturing_consensus = CapturingConsensusBuilder::default();
    let types = N42Node::with_qmdb(Some(qmdb.clone()));
    let NodeHandle { node, .. } = {
        let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
        NodeBuilder::new(node_config)
            .map_chainspec(n42_header::N42ChainSpec::from)
            .testing_node(runtime.clone())
            .with_types::<N42Node>()
            .with_components(
                types
                    .components_builder()
                    .consensus(capturing_consensus.clone())
                    .payload(
                        n42_engine_types::N42PayloadServiceBuilder::new(capturing_consensus.clone())
                            .with_qmdb(Some(qmdb.clone())),
                    ),
            )
            .with_add_ons(types.add_ons())
            .launch()
            .await?
    };

    let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
    assert_eq!(genesis_hash, chainspec.genesis_hash(), "the database holds the QMDB genesis");
    qmdb.initialize((0, genesis_hash))?;
    assert_eq!(qmdb.root_of(&genesis_hash), Some(chainspec.genesis_header.state_root));

    let key = hex::encode(accounts.secret_key("A").to_secret_bytes());
    let mut previous_root = chainspec.genesis_header.state_root;
    for expected in 1..=3u64 {
        // Block 2 carries a transfer; the others are empty.
        if expected == 2 {
            let tx = alloy_consensus::TxEip1559 {
                chain_id: chainspec.chain().id(),
                nonce: 0,
                gas_limit: 21_000,
                max_fee_per_gas: 10_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x77)),
                value: U256::from(1_000u64),
                ..Default::default()
            };
            let signature = alloy_signer::SignerSync::sign_hash_sync(
                &sender,
                &alloy_consensus::SignableTransaction::signature_hash(&tx),
            )?;
            let signed = n42_tx_types::N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::new_unhashed(
                tx.into(),
                signature,
            ));
            let encoded_len = alloy_eips::eip2718::Encodable2718::encode_2718_len(&signed);
            let recovered =
                reth_primitives_traits::Recovered::new_unchecked(signed, sender.address());
            let pooled = n42_engine_types::N42PooledTransaction::new(recovered, encoded_len);
            reth_transaction_pool::TransactionPool::add_transaction(
                &node.pool,
                reth_transaction_pool::TransactionOrigin::Local,
                pooled,
            )
            .await?;
        }

        new_block(&node, key.clone(), None, &capturing_consensus).await?;
        let header = node.provider.latest_header()?.expect("a head");
        assert_eq!(
            header.number, expected,
            "block {expected} was not accepted by the engine — its QMDB root did not validate",
        );
        let root = qmdb
            .root_of(&header.hash())
            .expect("validating the block filed its tree");
        assert_eq!(header.state_root, root, "the header carries the forest root");
        assert_ne!(header.state_root, B256::ZERO);
        if expected == 2 {
            assert!(header.gas_used > 0, "block 2 must have included the transfer");
            assert_ne!(
                header.state_root, previous_root,
                "a block that writes state must move the QMDB root",
            );
        } else {
            assert_eq!(header.state_root, previous_root, "an empty block leaves the root alone");
        }
        previous_root = header.state_root;
        qmdb.on_canonical(header.hash())?;
    }

    // A restart at the same head restores the forest and continues the same
    // append history, which is what a QMDB chain cannot rebuild from state.
    let head = node.provider.latest_header()?.expect("a head");
    let restarted = QmdbNodeState::new(chainspec.clone(), &dir);
    restarted.initialize((head.number, head.hash()))?;
    assert_eq!(restarted.root_of(&head.hash()), Some(head.state_root));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// Deferred execution (docs/PHASE_D_DEFERRED_EXECUTION.md) on a QMDB dev
/// chain with the fork two blocks in: before it a header carries its own
/// execution, from the first gated header on it carries its parent's, and that
/// first header repeats its parent's fields. The chain is reproducible (fixed
/// keys and timestamps) and is the cross-client vector
/// `testdata/deferred_execution_vectors.json`, F-2..F+3: `N42_WRITE_VECTORS=1`
/// rewrites it, otherwise the run is compared with it.
#[tokio::test(flavor = "multi_thread")]
async fn test_deferred_execution__headers_carry_the_parents_execution_across_the_fork() -> eyre::Result<()> {
    use alloy_eips::eip2718::Encodable2718;
    use n42_qmdb_reth::{executed_fields::ExecutedFields, with_declared_state_scheme, QmdbNodeState};
    use reth_provider::BlockReader;

    reth_tracing::init_test_tracing();
    let runtime = Runtime::test();
    let mut accounts = TesterAccountPool::new();
    // A fixed signer: the fees go to the block's beneficiary, so the roots
    // depend on its address.
    accounts
        .accounts
        .insert("A".to_string(), secp256k1::SecretKey::from_secret_bytes([0x11u8; 32])?);
    let base = CliqueTest {
        signers: vec!["A".to_string()],
        ..Default::default()
    };
    let mut chainspec = base.gen_chainspec(&mut accounts);
    let mpt_genesis_root = chainspec.genesis_header.state_root;

    // A funded sender, so blocks can carry transactions and actually move the
    // root. Empty blocks leave a QMDB root where it was, which would let a
    // builder that never appended anything pass every assertion below.
    let sender = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42))?;
    chainspec.genesis.alloc.insert(
        sender.address(),
        alloy_genesis::GenesisAccount {
            balance: U256::from(10u128.pow(18)),
            ..Default::default()
        },
    );

    // Block n is stamped T0 + n, in the past so nothing rejects it as future;
    // the fork is at block FORK's timestamp: F-2..F+3 is blocks 1..6.
    const T0: u64 = 1_750_000_000;
    const FORK: u64 = 3;
    const LAST: u64 = FORK + 3;
    let fork_time = T0 + FORK;

    // Declare the scheme the way gov5 does, in the genesis config.
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("stateScheme".to_string(), "qmdb")?;
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("deferredExecutionTime".to_string(), fork_time)?;
    let chainspec = with_declared_state_scheme(chainspec)?;
    assert_ne!(
        chainspec.genesis_header.state_root, mpt_genesis_root,
        "a QMDB genesis has a different root than the same alloc on MPT",
    );
    assert_eq!(reth_chainspec::qmdb::deferred_execution_time(&chainspec.genesis), Some(fork_time));
    let chainspec = Arc::new(chainspec);

    let dir = std::env::temp_dir().join(format!("n42-deferred-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let qmdb = QmdbNodeState::new(chainspec.clone(), &dir);

    let mut node_config = NodeConfig::new(chainspec.clone())
        .with_network(NetworkArgs {
            discovery: DiscoveryArgs {
                disable_discovery: true,
                ..DiscoveryArgs::default()
            },
            ..NetworkArgs::default()
        })
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_dev(DevArgs {
            dev: false,
            consensus_signer_private_key: Some(B256::random().to_string()),
            ..Default::default()
        });
    node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;

    let capturing_consensus = CapturingConsensusBuilder::default();
    let types = N42Node::with_qmdb(Some(qmdb.clone()));
    let NodeHandle { node, .. } = {
        let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
        NodeBuilder::new(node_config)
            .map_chainspec(n42_header::N42ChainSpec::from)
            .testing_node(runtime.clone())
            .with_types::<N42Node>()
            .with_components(
                types
                    .components_builder()
                    .consensus(capturing_consensus.clone())
                    .payload(
                        n42_engine_types::N42PayloadServiceBuilder::new(capturing_consensus.clone())
                            .with_qmdb(Some(qmdb.clone())),
                    ),
            )
            .with_add_ons(types.add_ons())
            .launch()
            .await?
    };

    let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
    assert_eq!(genesis_hash, chainspec.genesis_hash(), "the database holds the QMDB genesis");
    qmdb.initialize((0, genesis_hash))?;
    assert_eq!(qmdb.root_of(&genesis_hash), Some(chainspec.genesis_header.state_root));

    let fields_of = |h: &alloy_consensus::Header| ExecutedFields {
        state_root: h.state_root,
        receipts_root: h.receipts_root,
        logs_bloom: h.logs_bloom,
        gas_used: h.gas_used,
        requests_hash: n42_engine_types::executed_fields::NO_REQUESTS_HASH,
    };
    let key = hex::encode(accounts.secret_key("A").to_secret_bytes());
    let mut nonce = 0u64;
    let mut previous_root = chainspec.genesis_header.state_root;
    // What the parent's execution produced: the genesis header's own fields.
    let mut parent_own = fields_of(&chainspec.genesis_header);
    let mut blocks = Vec::new();
    for expected in 1..=LAST {
        // Transfers before the fork, at it and after it; empty blocks between.
        let carries = matches!(expected, 2 | 3 | 5);
        if carries {
            let tx = alloy_consensus::TxEip1559 {
                chain_id: chainspec.chain().id(),
                nonce,
                gas_limit: 21_000,
                max_fee_per_gas: 10_000_000_000,
                max_priority_fee_per_gas: 1_000_000_000,
                to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x77)),
                value: U256::from(1_000u64),
                ..Default::default()
            };
            nonce += 1;
            let signature = alloy_signer::SignerSync::sign_hash_sync(
                &sender,
                &alloy_consensus::SignableTransaction::signature_hash(&tx),
            )?;
            let signed = n42_tx_types::N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::new_unhashed(
                tx.into(),
                signature,
            ));
            let encoded_len = signed.encode_2718_len();
            let recovered =
                reth_primitives_traits::Recovered::new_unchecked(signed, sender.address());
            let pooled = n42_engine_types::N42PooledTransaction::new(recovered, encoded_len);
            reth_transaction_pool::TransactionPool::add_transaction(
                &node.pool,
                reth_transaction_pool::TransactionOrigin::Local,
                pooled,
            )
            .await?;
        }

        new_block_at(&node, key.clone(), None, &capturing_consensus, Some(T0 + expected)).await?;
        let header = node.provider.latest_header()?.expect("a head");
        assert_eq!(
            header.number, expected,
            "block {expected} was not accepted by the engine — its QMDB root did not validate",
        );
        assert_eq!(header.timestamp, T0 + expected);
        let deferred = expected >= FORK;
        let own_root = qmdb
            .root_of(&header.hash())
            .expect("validating the block filed its tree");
        let own = n42_engine_types::executed_fields::get(&header.hash())
            .expect("the block's own execution is remembered under its hash");
        assert_eq!(own.state_root, own_root, "the remembered root is the forest's");
        if carries {
            assert!(own.gas_used > 0, "block {expected} must have included the transfer");
            assert_ne!(own_root, previous_root, "a block that writes state must move the QMDB root");
        } else {
            assert_eq!(own.gas_used, 0);
            assert_eq!(own_root, previous_root, "an empty block leaves the root alone");
        }
        let carried = fields_of(header.header());
        if deferred {
            // The header carries the parent's execution: the first gated header
            // repeats its parent's (own) fields, the invariant at the switch.
            assert_eq!(carried, parent_own, "block {expected}'s header carries its parent's execution");
        } else {
            assert_eq!(carried, own, "block {expected}'s header carries its own execution");
        }
        let block = node.provider.block_by_number(expected)?.expect("the block");
        blocks.push(serde_json::json!({
            "number": expected,
            "hash": header.hash(),
            "deferred": deferred,
            "transactions": block
                .body
                .transactions
                .iter()
                .map(|tx| alloy_primitives::Bytes::from(tx.encoded_2718()))
                .collect::<Vec<_>>(),
            "header": header.header(),
            "executed": {
                "stateRoot": own.state_root,
                "receiptsRoot": own.receipts_root,
                "logsBloom": own.logs_bloom,
                "gasUsed": alloy_primitives::U64::from(own.gas_used),
            },
        }));
        previous_root = own_root;
        parent_own = own;
        qmdb.on_canonical(header.hash())?;
    }

    // A restart at the same head restores the forest and continues the same
    // append history, which is what a QMDB chain cannot rebuild from state.
    let head = node.provider.latest_header()?.expect("a head");
    let restarted = QmdbNodeState::new(chainspec.clone(), &dir);
    restarted.initialize((head.number, head.hash()))?;
    assert_eq!(restarted.root_of(&head.hash()), Some(previous_root), "the forest restores the head's own root");
    assert_eq!(
        serde_json::json!(head.state_root),
        blocks[blocks.len() - 2]["executed"]["stateRoot"],
        "and its header carries its parent's"
    );

    // The cross-client vector.
    let vectors = serde_json::json!({
        "description": "Deferred execution across the fork (docs/PHASE_D_DEFERRED_EXECUTION.md): \
            from the first header whose timestamp is at or past deferredExecutionTime, \
            stateRoot / receiptsRoot / logsBloom / gasUsed are the parent's after execution \
            (`executed` is what the block's own execution produced, and is what its child's \
            header carries); before it a header carries its own. Plain EIP-1559 transfers, \
            the priority fee to `feeRecipient` (the APoS signer; the header's miner field is zero), \
            no withdrawals, no block reward. \
            Generated by n42-testing test_deferred_execution__headers_carry_the_parents_execution_across_the_fork.",
        "chainId": chainspec.chain().id(),
        "stateScheme": "qmdb",
        "deferredExecutionTime": fork_time,
        "forkBlock": FORK,
        "signerPrivateKey": B256::from([0x11u8; 32]),
        // APoS: the header's miner field is zero and the fees go to the
        // signer recovered from the seal.
        "signerAddress": accounts.address("A"),
        "feeRecipient": accounts.address("A"),
        "senderPrivateKey": B256::repeat_byte(0x42),
        "genesis": {
            "hash": genesis_hash,
            "header": &chainspec.genesis_header.header(),
            "alloc": &chainspec.genesis.alloc,
        },
        "blocks": blocks,
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/deferred_execution_vectors.json");
    let rendered = serde_json::to_string_pretty(&vectors)? + "\n";
    if std::env::var_os("N42_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().expect("a parent"))?;
        std::fs::write(&path, &rendered)?;
        println!("wrote {}", path.display());
    } else if let Ok(stored) = std::fs::read_to_string(&path) {
        let stored: serde_json::Value = serde_json::from_str(&stored)?;
        assert_eq!(
            vectors, stored,
            "the chain no longer matches {} (N42_WRITE_VECTORS=1 rewrites it)",
            path.display()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}


/// Builds one payload on `parent_hash` at `timestamp` with the node's payload
/// builder and hands it to the engine (`newPayload`), without moving the head:
/// what [`new_block_at`] does short of its forkchoice. Returns the block.
#[cfg(test)]
async fn build_and_submit_on<Node: FullNodeComponents, AddOns: RethRpcAddOns<Node>>(
    node: &FullNode<Node, AddOns>,
    eth_signer_key: &str,
    consensus: &CapturingConsensusBuilder,
    parent_hash: B256,
    timestamp: u64,
) -> eyre::Result<reth_primitives_traits::SealedBlock<n42_tx_types::Block>>
where
    <<<Node as FullNodeTypes>::Types as NodeTypes>::Payload as PayloadTypes>::PayloadAttributes:
        From<reth::rpc::types::engine::PayloadAttributes>,
    <<Node as FullNodeTypes>::Types as NodeTypes>::Primitives: NodePrimitives<Block = n42_tx_types::Block>,
    <<Node as FullNodeTypes>::Types as NodeTypes>::Payload: EngineTypes,
{
    let signer = PrivateKeySigner::from_bytes(&FixedBytes::from_str(eth_signer_key)?)?;
    let attributes = n42_payload_attributes(timestamp, parent_hash, signer.address());
    consensus.arm(eth_signer_key, None)?;
    let payload_id = node
        .payload_builder_handle
        .send_new_payload(reth_payload_builder::BuildNewPayload {
            attributes: attributes.into(),
            parent_hash,
            resources: Default::default(),
        })
        .await
        .map_err(|err| eyre::eyre!("payload job: {err}"))??;
    let payload = node
        .payload_builder_handle
        .resolve_kind(payload_id, PayloadKind::default())
        .await
        .ok_or_else(|| eyre::eyre!("missing payload"))??;
    let block = payload.block().clone();
    let client = node.engine_http_client();
    let execution_payload = ExecutionPayloadV3::from_block_slow(&block.clone().into_block());
    let status = new_payload(&client, execution_payload).await?;
    eyre::ensure!(status.is_valid(), "block {} on {parent_hash}: {status:?}", block.number());
    Ok(block)
}

/// What one run of [`deferred_chain`] builds.
#[cfg(test)]
struct DeferredChainRun {
    /// `deferredExecutionDepth`, or `None` to leave the key out.
    depth: Option<u64>,
    /// The gate: block `fork_block`'s timestamp (0 = at genesis).
    fork_block: u64,
    /// Canonical blocks 1..=last.
    last: u64,
    /// The canonical blocks with a transfer.
    carries: &'static [u64],
    /// Also build the sibling fork (depth 2): 4f and 5f on block 3, both
    /// empty (so 4f differs from a block 4 that carries a transfer), after
    /// the canonical chain.
    fork: bool,
    /// Scratch directory tag.
    tag: &'static str,
}

/// The deferred-execution dev chain at a given depth: APoS-sealed, QMDB,
/// fixed keys and timestamps (block n at T0 + n), so it reproduces byte for
/// byte. Every block is built by the node's payload builder and imported by
/// its engine; every header is checked against the rule
/// (`n42_engine_types::hotstuff_consensus::ancestor_executed_fields`, the
/// check `HotStuffConsensus::validate_header_against_parent` and the
/// follower's vote road make) at the run's depth and, for the refusal, at the
/// other depth. Returns the vectors document.
#[cfg(test)]
async fn deferred_chain(run: DeferredChainRun) -> eyre::Result<serde_json::Value> {
    use alloy_eips::eip2718::Encodable2718;
    use n42_qmdb_reth::{executed_fields::ExecutedFields, with_declared_state_scheme, QmdbNodeState};
    use reth_provider::BlockReader;

    reth_tracing::init_test_tracing();
    let runtime = Runtime::test();
    let mut accounts = TesterAccountPool::new();
    accounts
        .accounts
        .insert("A".to_string(), secp256k1::SecretKey::from_secret_bytes([0x11u8; 32])?);
    let base = CliqueTest { signers: vec!["A".to_string()], ..Default::default() };
    let mut chainspec = base.gen_chainspec(&mut accounts);
    let sender = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42))?;
    chainspec.genesis.alloc.insert(
        sender.address(),
        alloy_genesis::GenesisAccount { balance: U256::from(10u128.pow(18)), ..Default::default() },
    );
    const T0: u64 = 1_750_000_000;
    let fork_time = if run.fork_block == 0 { 0 } else { T0 + run.fork_block };
    chainspec.genesis.config.extra_fields.insert_value("stateScheme".to_string(), "qmdb")?;
    chainspec.genesis.config.extra_fields.insert_value("deferredExecutionTime".to_string(), fork_time)?;
    if let Some(depth) = run.depth {
        chainspec.genesis.config.extra_fields.insert_value("deferredExecutionDepth".to_string(), depth)?;
    }
    let depth = reth_chainspec::qmdb::check_deferred_execution_depth(&chainspec.genesis)?;
    let chainspec = Arc::new(with_declared_state_scheme(chainspec)?);

    let dir = std::env::temp_dir().join(format!("n42-deferred-{}-{}", run.tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let qmdb = QmdbNodeState::new(chainspec.clone(), &dir);
    let mut node_config = NodeConfig::new(chainspec.clone())
        .with_network(NetworkArgs {
            discovery: DiscoveryArgs { disable_discovery: true, ..DiscoveryArgs::default() },
            ..NetworkArgs::default()
        })
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_dev(DevArgs {
            dev: false,
            consensus_signer_private_key: Some(B256::random().to_string()),
            ..Default::default()
        });
    node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;
    // Nothing persisted while the test runs: the fork reorgs below block 4.
    node_config.engine.persistence_threshold = 64;
    let capturing_consensus = CapturingConsensusBuilder::default();
    let types = N42Node::with_qmdb(Some(qmdb.clone()));
    let NodeHandle { node, .. } = {
        let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
        NodeBuilder::new(node_config)
            .map_chainspec(n42_header::N42ChainSpec::from)
            .testing_node(runtime.clone())
            .with_types::<N42Node>()
            .with_components(
                types
                    .components_builder()
                    .consensus(capturing_consensus.clone())
                    .payload(
                        n42_engine_types::N42PayloadServiceBuilder::new(capturing_consensus.clone())
                            .with_qmdb(Some(qmdb.clone())),
                    ),
            )
            .with_add_ons(types.add_ons())
            .launch()
            .await?
    };
    let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
    qmdb.initialize((0, genesis_hash))?;

    let fields_of = |h: &alloy_consensus::Header| ExecutedFields {
        state_root: h.state_root,
        receipts_root: h.receipts_root,
        logs_bloom: h.logs_bloom,
        gas_used: h.gas_used,
        requests_hash: n42_engine_types::executed_fields::NO_REQUESTS_HASH,
    };
    let send = |signer: &PrivateKeySigner, nonce: u64| -> eyre::Result<n42_engine_types::N42PooledTransaction> {
        let tx = alloy_consensus::TxEip1559 {
            chain_id: chainspec.chain().id(),
            nonce,
            gas_limit: 21_000,
            max_fee_per_gas: 10_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: alloy_primitives::TxKind::Call(Address::with_last_byte(0x77)),
            value: U256::from(1_000u64),
            ..Default::default()
        };
        let signature =
            alloy_signer::SignerSync::sign_hash_sync(signer, &alloy_consensus::SignableTransaction::signature_hash(&tx))?;
        let signed = n42_tx_types::N42TxEnvelope::from(reth_ethereum_primitives::TransactionSigned::new_unhashed(
            tx.into(),
            signature,
        ));
        let encoded_len = signed.encode_2718_len();
        let recovered = reth_primitives_traits::Recovered::new_unchecked(signed, signer.address());
        Ok(n42_engine_types::N42PooledTransaction::new(recovered, encoded_len))
    };
    let key = hex::encode(accounts.secret_key("A").to_secret_bytes());
    let genesis_sealed = chainspec.genesis_header.clone();
    // Every block's own result and sealed header, by hash, genesis included.
    let mut own: std::collections::HashMap<B256, ExecutedFields> = std::collections::HashMap::new();
    let mut sealed_by_hash: std::collections::HashMap<B256, reth_primitives_traits::SealedHeader<n42_header::N42Header>> =
        std::collections::HashMap::new();
    own.insert(genesis_hash, fields_of(&genesis_sealed));
    sealed_by_hash.insert(genesis_hash, SealedHeader::new(n42_header::N42Header::from(genesis_sealed.header().clone()), genesis_hash));
    let block_json = |header: &reth_primitives_traits::SealedHeader<n42_header::N42Header>,
                      deferred: bool,
                      own: &ExecutedFields,
                      transactions: Vec<alloy_primitives::Bytes>| {
        serde_json::json!({
            "number": header.number,
            "hash": header.hash(),
            "deferred": deferred,
            "transactions": transactions,
            "header": header.header(),
            "executed": {
                "stateRoot": own.state_root,
                "receiptsRoot": own.receipts_root,
                "logsBloom": own.logs_bloom,
                "gasUsed": alloy_primitives::U64::from(own.gas_used),
            },
        })
    };
    // The rule, as consensus and the vote road apply it, at `at_depth`.
    let expected_at = |known: &std::collections::HashMap<B256, reth_primitives_traits::SealedHeader<n42_header::N42Header>>,
                       header: &reth_primitives_traits::SealedHeader<n42_header::N42Header>,
                       at_depth: u64| {
        let parent = &known[&header.parent_hash];
        n42_engine_types::hotstuff_consensus::ancestor_executed_fields(&chainspec.genesis, parent, at_depth)
    };

    let mut nonce = 0u64;
    let mut blocks = Vec::new();
    let mut canonical: Vec<reth_primitives_traits::SealedHeader<n42_header::N42Header>> = vec![sealed_by_hash[&genesis_hash].clone()];
    for number in 1..=run.last {
        if run.carries.contains(&number) {
            let pooled = send(&sender, nonce)?;
            nonce += 1;
            reth_transaction_pool::TransactionPool::add_transaction(
                &node.pool,
                reth_transaction_pool::TransactionOrigin::Local,
                pooled,
            )
            .await?;
        }
        new_block_at(&node, key.clone(), None, &capturing_consensus, Some(T0 + number)).await?;
        let header = node.provider.latest_header()?.expect("a head");
        eyre::ensure!(header.number == number, "block {number} was not accepted by the engine");
        let mine = n42_engine_types::executed_fields::get(&header.hash()).expect("the block's own result is recorded");
        eyre::ensure!(qmdb.root_of(&header.hash()) == Some(mine.state_root), "the recorded root is the forest's");
        let deferred = number >= run.fork_block;
        let carried = fields_of(header.header());
        if deferred {
            let source = &canonical[number.saturating_sub(depth) as usize];
            assert_eq!(carried, own[&source.hash()], "block {number} carries result({}) at depth {depth}", source.number);
            assert_eq!(expected_at(&sealed_by_hash, &header, depth), Some(carried), "block {number}: the vote rule accepts it");
        } else {
            assert_eq!(carried, mine, "block {number} carries its own execution before the gate");
        }
        own.insert(header.hash(), mine);
        sealed_by_hash.insert(header.hash(), header.clone());
        canonical.push(header.clone());
        let block = node.provider.block_by_number(number)?.expect("the block");
        blocks.push(block_json(
            &header,
            deferred,
            &mine,
            block.body.transactions.iter().map(|tx| alloy_primitives::Bytes::from(tx.encoded_2718())).collect(),
        ));
        qmdb.on_canonical(header.hash())?;
    }

    // The mixed-fleet refusal on real blocks: at the other depth a header
    // whose two candidate ancestors' results differ is refused.
    if depth == 2 && run.fork_block == 0 {
        for number in [3u64, 4] {
            let header = &canonical[number as usize];
            assert_ne!(
                expected_at(&sealed_by_hash, header, 1),
                Some(fields_of(header.header())),
                "a depth-1 node refuses block {number} of a depth-2 chain"
            );
        }
    }

    // The sibling fork (design 4.7): 4f and 5f on block 3, empty, so
    // result(4f) differs from result(4) (which carries a transfer).
    let mut fork = Vec::new();
    if run.fork {
        eyre::ensure!(depth == 2 && run.last >= 6 && run.carries.contains(&4), "the fork vector is the depth-2 one");
        let three = canonical[3].hash();
        let four_f = build_and_submit_on(&node, &key, &capturing_consensus, three, T0 + 104).await?;
        // The head moves to 4f (genesis stays the finalized block), so 5f can
        // be built on it.
        let client = node.engine_http_client();
        forkchoice_updated(
            &client,
            reth::rpc::types::engine::ForkchoiceState {
                head_block_hash: four_f.hash(),
                safe_block_hash: genesis_hash,
                finalized_block_hash: genesis_hash,
            },
        )
        .await?;
        // The reorg gives the canonical chain's dropped transactions back to
        // the pool, asynchronously; 5f must not depend on when. Wait for the
        // pool to settle, then empty it, so 5f is empty on every run.
        let settle_until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut last_seen = (usize::MAX, std::time::Instant::now());
        while std::time::Instant::now() < settle_until {
            let size = reth_transaction_pool::TransactionPool::pool_size(&node.pool).total;
            if size != last_seen.0 {
                last_seen = (size, std::time::Instant::now());
            } else if last_seen.1.elapsed() >= std::time::Duration::from_millis(500) && size > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let pending: Vec<B256> = reth_transaction_pool::TransactionPool::all_transactions(&node.pool)
            .all()
            .map(|tx| *tx.hash())
            .collect();
        let _ = reth_transaction_pool::TransactionPool::remove_transactions(&node.pool, pending);
        let five_f = build_and_submit_on(&node, &key, &capturing_consensus, four_f.hash(), T0 + 105).await?;
        eyre::ensure!(five_f.body().transactions.is_empty() && four_f.body().transactions.is_empty(), "the fork is empty");
        let sides = [four_f, five_f];
        for side in &sides {
            let header = side.sealed_header().clone();
            let mine = n42_engine_types::executed_fields::get(&header.hash()).expect("the sibling's own result");
            own.insert(header.hash(), mine);
            sealed_by_hash.insert(header.hash(), header.clone());
            assert_eq!(expected_at(&sealed_by_hash, &header, 2), Some(fields_of(header.header())), "the vote rule accepts {}", header.number);
            fork.push(block_json(
                &header,
                true,
                &mine,
                side.body().transactions.iter().map(|tx| alloy_primitives::Bytes::from(tx.encoded_2718())).collect(),
            ));
        }
        let (four, five, six) = (&canonical[4], &canonical[5], &canonical[6]);
        let (four_f, five_f) = (sides[0].sealed_header(), sides[1].sealed_header());
        assert_ne!(own[&four.hash()], own[&four_f.hash()], "the siblings executed different bodies");
        assert_eq!(fields_of(four_f.header()), own[&canonical[2].hash()], "4 and 4f carry result(2)");
        assert_eq!(fields_of(four.header()), fields_of(four_f.header()));
        assert_eq!(fields_of(five_f.header()), own[&canonical[3].hash()], "5 and 5f carry result(3)");
        assert_eq!(fields_of(five.header()), fields_of(five_f.header()));
        assert_ne!(five.parent_hash, five_f.parent_hash, "with different parents");
        assert_eq!(fields_of(six.header()), own[&four.hash()], "6 on 5 carries result(4), never result(4f)");
        assert_ne!(fields_of(six.header()), own[&four_f.hash()]);
    }

    let vectors = serde_json::json!({
        "description": "Deferred execution at depth 2 (docs/DEFERRED_DEPTH_2_DESIGN.md): with \
            deferredExecutionTime 0 and deferredExecutionDepth 2 the header of block N carries the result of \
            its parent's parent (stateRoot / receiptsRoot / logsBloom / gasUsed after executing that block); \
            blocks 1 and 2 carry the genesis header's own four fields. `executed` is what the block's own \
            execution produced, carried by the header two blocks later on the same chain. `fork` holds two \
            empty blocks on block 3 of `blocks` (4f, and 5f on 4f; block 4 carries a transfer): 4f carries \
            result(2) like block 4, 5f carries result(3) like block 5 with a different parent, and block 6 \
            (on 5) carries result(4), not result(4f). Plain EIP-1559 transfers, the priority fee to `feeRecipient` (the APoS \
            signer; the header's miner field is zero), no withdrawals, no block reward. \
            Generated by n42-testing test_deferred_execution_depth_2__headers_carry_the_grandparents_execution.",
        "chainId": chainspec.chain().id(),
        "stateScheme": "qmdb",
        "deferredExecutionTime": fork_time,
        "deferredExecutionDepth": depth,
        "signerPrivateKey": B256::from([0x11u8; 32]),
        "signerAddress": accounts.address("A"),
        "feeRecipient": accounts.address("A"),
        "senderPrivateKey": B256::repeat_byte(0x42),
        "genesis": {
            "hash": genesis_hash,
            "header": &chainspec.genesis_header.header(),
            "alloc": &chainspec.genesis.alloc,
        },
        "blocks": blocks,
        "fork": fork,
    });
    let _ = std::fs::remove_dir_all(&dir);
    Ok(vectors)
}

/// Depth 1 set explicitly (`"deferredExecutionDepth": 1`) builds and checks
/// exactly the blocks the depth-1 vectors hold
/// (`testdata/deferred_execution_vectors.json`, written before the depth
/// existed): the depth parameter changed nothing at depth 1.
#[tokio::test(flavor = "multi_thread")]
async fn test_deferred_execution__an_explicit_depth_one_builds_the_same_blocks() -> eyre::Result<()> {
    let vectors = deferred_chain(DeferredChainRun {
        depth: Some(1),
        fork_block: 3,
        last: 6,
        carries: &[2, 3, 5],
        fork: false,
        tag: "explicit-d1",
    })
    .await?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/deferred_execution_vectors.json");
    let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    assert_eq!(vectors["genesis"]["hash"], stored["genesis"]["hash"], "the same genesis");
    assert_eq!(vectors["blocks"], stored["blocks"], "the same blocks, byte for byte");
    Ok(())
}

/// T12 of docs/DEFERRED_DEPTH_2_DESIGN.md: a QMDB dev chain with
/// `deferredExecutionDepth` 2 from genesis. Seven blocks with transfers in
/// 1 to 5, each built by the payload builder and imported by the
/// engine; every header carries the result two behind it (blocks 1 and 2 the
/// genesis fields) and passes the vote rule at depth 2, while a depth-1 node
/// would refuse it; plus the sibling-fork vector. The run is
/// `testdata/deferred_execution_vectors_d2.json`, the fixture gov5 checks
/// against: `N42_WRITE_VECTORS=1` rewrites it (run this test alone then: the
/// depth-1 vectors test reads the same variable), otherwise it is compared.
#[tokio::test(flavor = "multi_thread")]
async fn test_deferred_execution_depth_2__headers_carry_the_grandparents_execution() -> eyre::Result<()> {
    let vectors = deferred_chain(DeferredChainRun {
        depth: Some(2),
        fork_block: 0,
        last: 7,
        carries: &[1, 2, 3, 4, 5],
        fork: true,
        tag: "d2",
    })
    .await?;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/deferred_execution_vectors_d2.json");
    let rendered = serde_json::to_string_pretty(&vectors)? + "\n";
    if std::env::var_os("N42_WRITE_VECTORS").is_some() {
        std::fs::write(&path, &rendered)?;
        println!("wrote {}", path.display());
    } else {
        let stored: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(vectors, stored, "the chain no longer matches {} (N42_WRITE_VECTORS=1 rewrites it)", path.display());
    }
    Ok(())
}

/// A 0x50 (Ed25519) transfer on a chain whose genesis enables the type: the
/// pool admits it, the builder mines it, the stored block and receipt carry
/// the type. This is the path the fleet smoke test exercises, in one process.
#[tokio::test(flavor = "multi_thread")]
async fn test_altsig_transfer__is_mined_and_typed_0x50() -> eyre::Result<()> {
    use n42_qmdb_reth::{with_declared_state_scheme, QmdbNodeState};
    use n42_tx_types::{alt_sig::sender_of, ALG_ED25519};
    use reth_provider::{BlockReader, ReceiptProvider};

    reth_tracing::init_test_tracing();
    let runtime = Runtime::test();
    let mut accounts = TesterAccountPool::new();
    let base = CliqueTest {
        signers: vec!["A".to_string()],
        ..Default::default()
    };
    let mut chainspec = base.gen_chainspec(&mut accounts);

    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let pubkey = alloy_primitives::Bytes::copy_from_slice(ed_key.verifying_key().as_bytes());
    let ed_sender = sender_of(ALG_ED25519, &pubkey);
    chainspec.genesis.alloc.insert(
        ed_sender,
        alloy_genesis::GenesisAccount {
            balance: U256::from(10u128.pow(18)),
            ..Default::default()
        },
    );
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("stateScheme".to_string(), "qmdb")?;
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("altSigTx".to_string(), true)?;
    let chainspec = with_declared_state_scheme(chainspec)?;
    assert!(reth_chainspec::qmdb::alt_sig_tx_enabled(&chainspec.genesis), "the flag is read back");
    let chainspec = Arc::new(chainspec);

    let dir = std::env::temp_dir().join(format!("n42-altsig-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let qmdb = QmdbNodeState::new(chainspec.clone(), &dir);

    let mut node_config = NodeConfig::new(chainspec.clone())
        .with_network(NetworkArgs {
            discovery: DiscoveryArgs {
                disable_discovery: true,
                ..DiscoveryArgs::default()
            },
            ..NetworkArgs::default()
        })
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_dev(DevArgs {
            dev: false,
            consensus_signer_private_key: Some(B256::random().to_string()),
            ..Default::default()
        });
    node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;

    let capturing_consensus = CapturingConsensusBuilder::default();
    let types = N42Node::with_qmdb(Some(qmdb.clone()));
    // Held from before this test's own launch (which writes `true`) through
    // its own block-1 import (which reads the flag while validating the 0x50
    // transfer): the one window in the suite where the value actually has to
    // stay `true`. Every other node-launching test only takes this lock
    // briefly around its own `launch()` (see `ALT_SIG_FLAG_LOCK`), so this
    // does not serialize the suite -- just excludes other launches from this
    // test's critical section.
    let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
    let NodeHandle { node, .. } = NodeBuilder::new(node_config)
        .map_chainspec(n42_header::N42ChainSpec::from)
        .testing_node(runtime.clone())
        .with_types::<N42Node>()
        .with_components(
            types
                .components_builder()
                .consensus(capturing_consensus.clone())
                .payload(
                    n42_engine_types::N42PayloadServiceBuilder::new(capturing_consensus.clone())
                        .with_qmdb(Some(qmdb.clone())),
                ),
        )
        .with_add_ons(types.add_ons())
        .launch()
        .await?;
    let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
    qmdb.initialize((0, genesis_hash))?;
    assert!(n42_tx_types::alt_sig_enabled(), "the node read the genesis flag");

    let tx = n42_tx_types::TxAltSig {
        chain_id: chainspec.chain().id(),
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 21_000,
        to: Address::with_last_byte(0x77),
        value: U256::from(1_000u64),
        input: Default::default(),
        access_list: Default::default(),
        alg_type: ALG_ED25519,
        pubkey,
    }
    .sign_ed25519(&ed_key);
    let tx_hash = *tx.hash();
    let signed = n42_tx_types::N42TxEnvelope::from(tx);
    let encoded_len = alloy_eips::eip2718::Encodable2718::encode_2718_len(&signed);
    let recovered = reth_primitives_traits::Recovered::new_unchecked(signed, ed_sender);
    let pooled = n42_engine_types::N42PooledTransaction::new(recovered, encoded_len);
    let outcome = reth_transaction_pool::TransactionPool::add_transaction(
        &node.pool,
        reth_transaction_pool::TransactionOrigin::Local,
        pooled,
    )
    .await;
    assert!(outcome.is_ok(), "the pool admits a 0x50 transaction on this chain: {outcome:?}");
    let status = reth_transaction_pool::TransactionPool::pool_size(&node.pool);
    assert_eq!(status.pending, 1, "the transaction is pending, not queued: {status:?}");

    let key = hex::encode(accounts.secret_key("A").to_secret_bytes());
    new_block(&node, key, None, &capturing_consensus).await?;
    let header = node.provider.latest_header()?.expect("a head");
    assert_eq!(header.number, 1);
    assert_eq!(header.gas_used, 21_000, "block 1 must have included the 0x50 transfer");
    let block = node.provider.block(1u64.into())?.expect("block 1 is stored");
    assert_eq!(block.body.transactions.len(), 1);
    assert!(block.body.transactions[0].is_alt_sig());
    assert_eq!(*block.body.transactions[0].hash(), tx_hash);
    let receipts = node.provider.receipts_by_block(1u64.into())?.expect("receipts of block 1");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].tx_type, n42_tx_types::N42TxType::AltSig);
    assert!(receipts[0].success);
    qmdb.on_canonical(header.hash())?;

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// A 0x05 (Falcon-512) transfer on a chain whose `pqTxBlock` is 2: the pool
/// refuses it while block 1 is next and admits it after, the builder mines it,
/// the stored block and receipt carry the type, and the RPC finds it.
#[tokio::test(flavor = "multi_thread")]
async fn test_falcon_transfer__is_mined_and_typed_0x05() -> eyre::Result<()> {
    use n42_qmdb_reth::{with_declared_state_scheme, QmdbNodeState};
    use pqcrypto_traits::sign::PublicKey as _;
    use n42_tx_types::ALG_FALCON512;
    use reth_provider::{BlockReader, ReceiptProvider};

    reth_tracing::init_test_tracing();
    let runtime = Runtime::test();
    let mut accounts = TesterAccountPool::new();
    let base = CliqueTest {
        signers: vec!["A".to_string()],
        ..Default::default()
    };
    let mut chainspec = base.gen_chainspec(&mut accounts);

    let (public, secret) = pqcrypto_falcon::falconpadded512::keypair();
    let pubkey = alloy_primitives::Bytes::copy_from_slice(public.as_bytes());
    let ed_sender = Address::from_slice(&alloy_primitives::keccak256(&pubkey)[12..]);
    let other = PrivateKeySigner::random();
    for funded in [ed_sender, other.address()] {
        chainspec.genesis.alloc.insert(
            funded,
            alloy_genesis::GenesisAccount { balance: U256::from(10u128.pow(18)), ..Default::default() },
        );
    }
    // Room for one 0x05 transaction a block.
    chainspec.genesis.gas_limit = 100_000;
    let mut header = chainspec.genesis_header.clone_header();
    header.gas_limit = 100_000;
    chainspec.genesis_header = SealedHeader::seal_slow(header);
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("stateScheme".to_string(), "qmdb")?;
    chainspec
        .genesis
        .config
        .extra_fields
        .insert_value("pqTxBlock".to_string(), 2)?;
    let chainspec = with_declared_state_scheme(chainspec)?;
    assert_eq!(reth_chainspec::qmdb::pq_tx_block(&chainspec.genesis), Ok(Some(2)), "the height is read back");
    let chainspec = Arc::new(chainspec);

    let dir = std::env::temp_dir().join(format!("n42-falcon-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let qmdb = QmdbNodeState::new(chainspec.clone(), &dir);

    let mut node_config = NodeConfig::new(chainspec.clone())
        .with_network(NetworkArgs {
            discovery: DiscoveryArgs {
                disable_discovery: true,
                ..DiscoveryArgs::default()
            },
            ..NetworkArgs::default()
        })
        .with_unused_ports()
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http())
        .with_dev(DevArgs {
            dev: false,
            consensus_signer_private_key: Some(B256::random().to_string()),
            ..Default::default()
        });
    node_config.engine.cross_block_cache_size = TEST_CROSS_BLOCK_CACHE_MB;

    let capturing_consensus = CapturingConsensusBuilder::default();
    let types = N42Node::with_qmdb(Some(qmdb.clone()));
    // `pqTxBlock` is process-wide as the 0x50 flag is: held to the end.
    let _alt_sig_guard = ALT_SIG_FLAG_LOCK.lock().await;
    let NodeHandle { node, .. } = NodeBuilder::new(node_config)
        .map_chainspec(n42_header::N42ChainSpec::from)
        .testing_node(runtime.clone())
        .with_types::<N42Node>()
        .with_components(
            types
                .components_builder()
                .consensus(capturing_consensus.clone())
                .payload(
                    n42_engine_types::N42PayloadServiceBuilder::new(capturing_consensus.clone())
                        .with_qmdb(Some(qmdb.clone())),
                ),
        )
        .with_add_ons(types.add_ons())
        .launch()
        .await?;
    let genesis_hash = node.provider.block_hash(0)?.expect("genesis is stored");
    qmdb.initialize((0, genesis_hash))?;
    assert!(n42_tx_types::pq_tx_valid_at(2) && !n42_tx_types::pq_tx_valid_at(1), "the node read the genesis height");

    let falcon = |nonce| n42_tx_types::TxFalcon {
        chain_id: chainspec.chain().id(),
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 21_000,
        to: Address::with_last_byte(0x77),
        value: U256::from(1_000u64),
        input: Default::default(),
        access_list: Default::default(),
        alg_type: ALG_FALCON512,
        pubkey_mode: 0,
        pubkey: pubkey.clone(),
    }
    .sign_falcon(&secret);
    let tx = falcon(0);
    let tx_hash = *tx.hash();
    let raw = alloy_eips::eip2718::Encodable2718::encoded_2718(&tx);
    let signed = <n42_tx_types::N42TxEnvelope as alloy_eips::eip2718::Decodable2718>::decode_2718_exact(&raw)?;
    assert_eq!(reth_primitives_traits::SignerRecoverable::recover_signer(&signed)?, ed_sender);
    let mut invalid = raw.clone();
    *invalid.last_mut().unwrap() ^= 1;
    assert!(reth_rpc_api::EthApiServer::send_raw_transaction(node.eth_api(), invalid.into()).await.is_err(),
        "RPC must reject invalid Falcon signatures before pool admission");
    let key = hex::encode(accounts.secret_key("A").secret_bytes());
    let early = reth_rpc_api::EthApiServer::send_raw_transaction(node.eth_api(), raw.clone().into()).await;
    assert!(early.is_err(), "block 1 is next: {early:?}");
    new_block(&node, key.clone(), None, &capturing_consensus).await?;
    let first = node.provider.latest_header()?.expect("a head");
    qmdb.on_canonical(first.hash())?;
    for _ in 0..100 {
        if n42_tx_types::pq_tx_admitted() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let submitted = reth_rpc_api::EthApiServer::send_raw_transaction(node.eth_api(), raw.into()).await?;
    assert_eq!(submitted, tx_hash, "RPC returns the canonical signed wire hash");
    let pooled = reth_rpc_api::EthApiServer::transaction_by_hash(node.eth_api(), tx_hash).await?.expect("found in the pool");
    let pooled = serde_json::to_value(pooled)?;
    assert_eq!((&pooled["type"], &pooled["gas"], &pooled["blockHash"]), (&"0x5".into(), &"0x5208".into(), &serde_json::Value::Null));
    let pending = Some(alloy_eips::BlockId::pending());
    assert_eq!(reth_rpc_api::EthApiServer::transaction_count(node.eth_api(), ed_sender, pending).await?, U256::from(1u64));
    let request = reth::rpc::types::TransactionRequest::default().from(ed_sender).to(Address::with_last_byte(0x77)).value(U256::from(1u64));
    assert_eq!(reth_rpc_api::EthApiServer::estimate_gas(node.eth_api(), request.into(), None, None, None).await?, U256::from(21_000u64));
    let status = reth_transaction_pool::TransactionPool::pool_size(&node.pool);
    assert_eq!(status.pending, 1, "the transaction is pending, not queued: {status:?}");

    // Another block 1, made while the pool holds the transaction for block 2.
    let signer = PrivateKeySigner::from_bytes(&FixedBytes::from_str(&key)?)?.address();
    capturing_consensus.arm(&key, None)?;
    let sibling = node
        .payload_builder_handle
        .send_new_payload(reth_payload_builder::BuildNewPayload {
            attributes: n42_payload_attributes(first.timestamp + 1, genesis_hash, signer).into(),
            parent_hash: genesis_hash,
            resources: Default::default(),
        })
        .await??;
    let sibling = node.payload_builder_handle.resolve_kind(sibling, PayloadKind::default()).await.expect("a payload")?;
    assert_eq!((sibling.block().number, sibling.block().parent_hash), (1, genesis_hash));
    assert_eq!(sibling.block().body().transactions.len(), 0, "block 1 is below pqTxBlock");
    assert!(reth_transaction_pool::TransactionPool::contains(&node.pool, &tx_hash), "it stays in the pool");

    new_block(&node, key.clone(), None, &capturing_consensus).await?;
    let header = node.provider.latest_header()?.expect("a head");
    assert_eq!(header.number, 2);
    assert_eq!(header.gas_used, 21_000, "block 2 must have included the 0x05 transfer");
    let block = node.provider.block(2u64.into())?.expect("block 2 is stored");
    assert_eq!(block.body.transactions.len(), 1);
    assert!(matches!(block.body.transactions[0], n42_tx_types::N42TxEnvelope::Falcon(_)));
    assert_eq!(*block.body.transactions[0].hash(), tx_hash);
    let receipts = node.provider.receipts_by_block(2u64.into())?.expect("receipts of block 2");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].tx_type, n42_tx_types::N42TxType::Falcon);
    assert!(receipts[0].success);
    qmdb.on_canonical(header.hash())?;
    assert_eq!(reth_rpc_api::EthApiServer::balance(node.eth_api(), Address::with_last_byte(0x77), None).await?, U256::from(1_000u64));
    assert_eq!(reth_rpc_api::EthApiServer::transaction_count(node.eth_api(), ed_sender, None).await?, U256::from(1u64));
    let paid_gas = U256::from(21_000u64) * U256::from(header.base_fee_per_gas.unwrap() + 1_000_000_000);
    let expected_balance = U256::from(10u128.pow(18)) - U256::from(1_000u64) - paid_gas;
    assert_eq!(reth_rpc_api::EthApiServer::balance(node.eth_api(), ed_sender, None).await?, expected_balance);
    let mined = reth_rpc_api::EthApiServer::transaction_by_hash(node.eth_api(), tx_hash).await?.expect("found in block 2");
    let mined = serde_json::to_value(mined)?;
    assert_eq!((&mined["blockNumber"], &mined["from"]), (&"0x2".into(), &serde_json::to_value(ed_sender)?));

    // Two more and a cheaper type 0x02: block 3 takes the first and the type
    // 0x02, block 4 the second.
    for nonce in [1, 2] {
        let raw = alloy_eips::eip2718::Encodable2718::encoded_2718(&falcon(nonce));
        reth_rpc_api::EthApiServer::send_raw_transaction(node.eth_api(), raw.into()).await?;
    }
    let cheap = alloy_consensus::TxEip1559 {
        chain_id: chainspec.chain().id(),
        gas_limit: 21_000,
        max_fee_per_gas: 10_000_000_000,
        max_priority_fee_per_gas: 500_000_000,
        to: Address::with_last_byte(0x78).into(),
        ..Default::default()
    };
    let signature =
        alloy_signer::SignerSync::sign_hash_sync(&other, &alloy_consensus::SignableTransaction::signature_hash(&cheap))?;
    let cheap = reth_ethereum_primitives::TransactionSigned::new_unhashed(cheap.into(), signature);
    let raw = alloy_eips::eip2718::Encodable2718::encoded_2718(&cheap);
    reth_rpc_api::EthApiServer::send_raw_transaction(node.eth_api(), raw.into()).await?;
    for (number, types) in [(3u64, vec![5u8, 2]), (4, vec![5])] {
        new_block(&node, key.clone(), None, &capturing_consensus).await?;
        qmdb.on_canonical(node.provider.latest_header()?.expect("a head").hash())?;
        let block = node.provider.block(number.into())?.expect("the block is stored");
        assert_eq!(n42_tx_types::pq_tx_limit(number, block.header.gas_limit), 1);
        let got: Vec<u8> = block.body.transactions.iter().map(alloy_consensus::Typed2718::ty).collect();
        assert_eq!(got, types, "block {number}");
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
