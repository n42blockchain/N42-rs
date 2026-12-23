// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Block validation for a chain driven by HotStuff-2 — gov5's rules, so a
//! block accepted here is a block a Go member accepts, and the other way
//! round.
//!
//! What this checks that reth's Ethereum consensus does not: the header extra
//! layout (`N42H ‖ view ‖ [QC] ‖ seal`), and a receipts root computed gov5's
//! way (`hash.DeriveSha`: keccak over concatenated receipt encodings). What it
//! deliberately does not check that reth's does: the 32-byte extra-data bound
//! (gov5 headers carry at least 108 bytes), and the empty-list ommers hash
//! (gov5's producer leaves it zero). Everything fork-dependent — withdrawals,
//! blob gas, requests, base fee, gas limit ramp, timestamp ordering — is
//! Ethereum's and is checked as Ethereum checks it.
//!
//! The seal is not verified here, matching gov5's `VerifyHeader`. Whether a
//! block is *the* block is consensus's decision, made on the hash; the seal
//! is available to anyone who wants to attribute it — see
//! [`n42_h2_consensus::verify_seal`].
//!
//! This engine also plays the payload builder's consensus role: [`prepare`]
//! lays out the header a leader's block starts from, and [`seal`] leaves it
//! alone — the view and the seal are stamped by the validator process, which
//! is the only one that knows them.
//!
//! [`prepare`]: reth_consensus::Consensus::prepare
//! [`seal`]: reth_consensus::Consensus::seal

use alloy_consensus::{BlockHeader as _, Header as AlloyHeader, TxReceipt};
use n42_header::N42Header as Header;
use alloy_primitives::{logs_bloom, Address, B256, U256};
use n42_consensus_traits::{AposError, AposResult, SignerManager};
use n42_h2_consensus::{
    gov5_receipts_root, gov5_rewards_root, validate_gov5_h2_header, validate_gov5_header_tail, HeaderTailRules,
    withdrawals_to_rewards, HeaderRules,
    HeaderExtra, ReceiptView, SimulatedCommitteePool,
};
use reth_chainspec::{EthChainSpec, EthereumHardforks};
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_consensus_common::validation::{
    validate_4844_header_standalone, validate_cancun_gas, validate_header_base_fee,
    validate_header_gas,
};
use reth_ethereum_consensus::EthBeaconConsensus;
use reth_primitives_traits::constants::MAXIMUM_GAS_LIMIT_BLOCK;
use n42_tx_types::{Block as EthBlock, BlockBody as EthBlockBody, N42Primitives as EthPrimitives, Receipt};
use reth_execution_types::BlockExecutionResult;
use reth_primitives_traits::{BlockBody as _, GotExpected, RecoveredBlock, SealedBlock, SealedHeader};
use std::sync::{Arc, RwLock};

// gov5's HotStuff-2 block rules, for reth.
thread_local! {
    /// A transactions root already computed and checked for the block being
    /// validated on this thread, so the body check does not compute it again
    /// (163,000 encodings and a trie at the bench tier). Set only for the
    /// span of `validate_block_pre_execution_with_tx_root`.
    static KNOWN_TX_ROOT: std::cell::Cell<Option<B256>> = const { std::cell::Cell::new(None) };
}

#[derive(Debug)]
pub struct HotStuffConsensus<ChainSpec> {
    chain_spec: Arc<ChainSpec>,
    /// The Ethereum rules this shares: everything about a header that is not
    /// HotStuff's business.
    ethereum: EthBeaconConsensus<ChainSpec>,
    /// The signer address the operator configured, if any. Kept for the
    /// operator's information; on a HotStuff chain the block's beneficiary is
    /// the fee recipient the leader names, not a local key.
    signer: RwLock<Option<Address>>,
    /// The chain's committee pool, when its genesis enables one: every
    /// header's parent beacon root must be the Blake3 of the parent's
    /// committee evidence, which the pool rebuilds from the parent header.
    committee: Option<Arc<SimulatedCommitteePool>>,
    /// The mixed production standard's profile-1 header rules, when the
    /// chain runs profile 1 ([`chain_header_rules`]); the default checks
    /// nothing more than before.
    header_rules: Box<HeaderRules>,
    /// The chain's `hotstuff` block on a profile-1 genesis: the source of the
    /// reward list every block must pay ([`Self::check_profile1_rewards`]).
    /// `None` off profile 1, where the rewards are not checked here.
    profile1_rewards: Option<Arc<n42_qmdb_reth::HotStuffGenesisConfig>>,
}

/// The header rules of the chain `genesis` describes: profile 1's on a
/// profile-1 genesis (`n42_qmdb_reth::profile1::header_rules`), the default
/// -- today's behaviour, byte for byte -- on every other. The consensus
/// engine and the engine validator read it from here.
pub fn chain_header_rules<C: EthChainSpec>(chain_spec: &C) -> HeaderRules {
    let mut rules = n42_qmdb_reth::profile1::header_rules(chain_spec.genesis());
    if rules.is_profile1() {
        // The H2-v4 identity the embedded QC is signed under (B1, E13).
        rules.chain = Some(n42_h2_primitives::consensus::H2V4ChainIdentity {
            chain_id: chain_spec.chain().id(),
            genesis_hash: chain_spec.genesis_hash(),
        });
    }
    rules
}

/// The committee links [`HotStuffConsensus::prefetch_committee_links`]
/// computed ahead, by the parent's (number, hash, receipts root): the link is
/// a pure function of the three, so a kept one is the one the check would
/// compute. One chain per process; bounded (cleared when full).
static COMMITTEE_LINKS: std::sync::LazyLock<std::sync::Mutex<CommitteeLinks>> =
    std::sync::LazyLock::new(Default::default);

/// Parent `(number, hash, receipts root)` -> the committee link its child carries.
type CommitteeLinks = std::collections::HashMap<(u64, B256, B256), B256>;

/// [`COMMITTEE_LINKS`]' bound.
const COMMITTEE_LINKS_MAX: usize = 4096;

/// The parent beacon root a child of the parent `(number, hash,
/// receipts_root)` must carry: kept by a prefetch, or computed now.
fn committee_link(
    pool: &SimulatedCommitteePool,
    number: u64,
    hash: B256,
    receipts_root: B256,
) -> Result<B256, n42_h2_consensus::committee_pool::CommitteePoolError> {
    let key = (number, hash, receipts_root);
    if let Some(root) = COMMITTEE_LINKS.lock().unwrap_or_else(|p| p.into_inner()).remove(&key) {
        return Ok(root);
    }
    pool.parent_beacon_root(number, &hash, &receipts_root)
}

/// A header whose parent beacon root is not the parent's committee evidence.
#[derive(Debug, thiserror::Error)]
#[error("parent beacon root {got} is not the parent's committee evidence {expected}")]
pub struct CommitteeLinkError {
    /// What the header carries.
    pub got: B256,
    /// The Blake3 of the parent's evidence.
    pub expected: B256,
}

/// Why the committee pool a genesis declares could not be put in force.
/// Every variant refuses the start: running on without the pool would skip
/// the parent beacon root's committee link.
#[derive(Debug, thiserror::Error)]
pub enum CommitteePoolSetupError {
    /// The genesis enables a committee pool (or is a profile-1 genesis,
    /// where it is mandatory) but its `hotstuff` block does not read.
    #[error("genesis declares a committee pool but its hotstuff block does not read: {0}")]
    Config(String),
    /// `hotstuff.committeePool` is enabled but the pool cannot be built
    /// (a seed that is not 32-byte hex, an empty pool, a committee larger
    /// than the pool, a key that does not derive).
    #[error("genesis hotstuff.committeePool cannot be built: {0}")]
    Build(String),
    /// A profile-1 genesis without an enabled `hotstuff.committeePool`
    /// (A19 makes it mandatory).
    #[error("profile-1 genesis has no hotstuff.committeePool (mandatory under A19)")]
    MissingOnProfile1,
}

/// A profile-1 block whose withdrawals are not the rewards its header
/// implies ([`HotStuffConsensus`]'s body check): refused at import, as gov5
/// refuses it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("profile 1: block {number} pays rewards {got:?}, the header implies {expected:?}")]
pub struct Profile1RewardsMismatch {
    /// The block number.
    pub number: u64,
    /// The rewards the body pays: (recipient, wei), in order.
    pub got: Vec<(Address, U256)>,
    /// The rewards the header implies: (recipient, wei), in order.
    pub expected: Vec<(Address, U256)>,
}

/// Whether `genesis` declares a committee pool that must be in force: a
/// profile-1 genesis always does (A19), any other one when its raw
/// `hotstuff.committeePool.enabled` is `true`. Read from the raw JSON so a
/// `hotstuff` block that does not deserialize still answers.
pub fn genesis_declares_committee_pool(genesis: &alloy_genesis::Genesis) -> bool {
    if reth_chainspec::qmdb::is_profile1(genesis) {
        return true;
    }
    genesis
        .config
        .extra_fields
        .get(n42_qmdb_reth::hotstuff::HOTSTUFF_KEY)
        .and_then(|hotstuff| hotstuff.get("committeePool"))
        .and_then(|pool| pool.get("enabled"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// The committee pool `genesis` runs: `None` only when it declares none
/// ([`genesis_declares_committee_pool`]); an error, never `None`, when it
/// declares one that cannot be built.
pub fn genesis_committee_pool(
    genesis: &alloy_genesis::Genesis,
) -> Result<Option<SimulatedCommitteePool>, CommitteePoolSetupError> {
    let declared = genesis_declares_committee_pool(genesis);
    let config = match n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(genesis) {
        Ok(config) => config,
        Err(err) if declared => return Err(CommitteePoolSetupError::Config(err.to_string())),
        Err(_) => return Ok(None),
    };
    match config.committee_pool() {
        Ok(Some(pool)) => Ok(Some(pool)),
        Ok(None) if declared => Err(CommitteePoolSetupError::MissingOnProfile1),
        Ok(None) => Ok(None),
        Err(err) => Err(CommitteePoolSetupError::Build(err)),
    }
}

impl<ChainSpec: EthChainSpec + EthereumHardforks> HotStuffConsensus<ChainSpec> {
    /// Rules for `chain_spec`.
    ///
    /// Refused when the genesis enables a committee pool that cannot be
    /// built, or is a profile-1 genesis without one (A19): a node that ran
    /// without the pool would accept headers whose parent beacon root is not
    /// linked to the parent's committee evidence ([`genesis_committee_pool`]).
    pub fn new(chain_spec: Arc<ChainSpec>) -> Result<Self, CommitteePoolSetupError> {
        let committee = genesis_committee_pool(chain_spec.genesis())?.map(Arc::new);
        let header_rules = chain_header_rules(chain_spec.as_ref());
        let profile1_rewards = if reth_chainspec::qmdb::is_profile1(chain_spec.genesis()) {
            let config = n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(chain_spec.genesis())
                .map_err(|e| CommitteePoolSetupError::Config(e.to_string()))?;
            Some(Arc::new(config))
        } else {
            None
        };
        Ok(Self {
            ethereum: EthBeaconConsensus::new(chain_spec.clone()),
            chain_spec,
            signer: RwLock::new(None),
            committee,
            header_rules: Box::new(header_rules),
            profile1_rewards,
        })
    }

    /// The same rules under the profile-1 header rules `rules`.
    pub fn with_header_rules(mut self, rules: HeaderRules) -> Self {
        self.header_rules = Box::new(rules);
        self
    }

    /// The profile-1 header rules in force (the default when the chain is
    /// not profile 1).
    pub const fn header_rules(&self) -> &HeaderRules {
        &self.header_rules
    }

    /// Computes the committee links ([`committee_link`]) of the given parents
    /// on rayon's pool and keeps them for the header checks that follow. A
    /// run of committed blocks is checked one after the other, and each check
    /// otherwise spends ~0.5 ms signing its parent's simulated evidence.
    /// Nothing on a chain without a committee pool.
    pub fn prefetch_committee_links(&self, parents: &[(u64, B256, B256)]) {
        use rayon::prelude::*;
        let Some(pool) = &self.committee else {
            return;
        };
        let links: Vec<_> = parents
            .par_iter()
            .filter_map(|&(number, hash, receipts_root)| {
                pool.parent_beacon_root(number, &hash, &receipts_root)
                    .ok()
                    .map(|root| ((number, hash, receipts_root), root))
            })
            .collect();
        let mut memo = COMMITTEE_LINKS.lock().unwrap_or_else(|p| p.into_inner());
        if memo.len() + links.len() > COMMITTEE_LINKS_MAX {
            memo.clear();
        }
        memo.extend(links);
    }

    /// The same rules without the profile-1 header's two signature checks
    /// (the embedded QC and the proposer's seal, which the header rules make
    /// only when they carry the proposer schedule). For a committed range the
    /// caller has already authenticated by a verified commit QC
    /// (`n42Engine_importRange`, `docs/P1_CATCHUP_PERF.md` step 6); every
    /// other rule is the same.
    pub fn without_header_signatures(&self) -> Self {
        let mut rules = (*self.header_rules).clone();
        rules.proposers = None;
        // The same pool, never rebuilt: the committee link is not a
        // signature check and stays in force.
        Self {
            ethereum: EthBeaconConsensus::new(self.chain_spec.clone()),
            chain_spec: self.chain_spec.clone(),
            signer: RwLock::new(None),
            committee: self.committee.clone(),
            header_rules: Box::new(rules),
            profile1_rewards: self.profile1_rewards.clone(),
        }
    }

    /// Profile 1: the block's withdrawals must be exactly the rewards the
    /// header implies, as the leader pays them
    /// ([`n42_qmdb_reth::HotStuffGenesisConfig::block_rewards`] of the
    /// header's beneficiary) and as gov5 derives them for import
    /// (`Profile1HeaderRewards`): `devBlockReward` to the coinbase, then the
    /// same amount to `devFaucetAddress` when set and non-zero; nothing when
    /// the reward is zero. Recipients, amounts, count and order are compared
    /// as gov5 commits them (address and wei; the withdrawal index fields are
    /// not part of the commitment). Matching `withdrawalsRoot` alone is not
    /// enough: the root commits to whatever list the leader chose. Nothing
    /// off profile 1.
    fn check_profile1_rewards(
        &self,
        body: &EthBlockBody,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        let Some(config) = self.profile1_rewards.as_ref() else {
            return Ok(());
        };
        let expected = config.block_rewards(header.beneficiary);
        let got = body.withdrawals.as_ref().map(|w| withdrawals_to_rewards(w.as_slice())).unwrap_or_default();
        if got != expected {
            return Err(ConsensusError::other(Profile1RewardsMismatch { number: header.number, got, expected }));
        }
        Ok(())
    }

    /// The committee pool the chain runs, if any.
    pub fn committee_pool(&self) -> Option<&SimulatedCommitteePool> {
        self.committee.as_deref()
    }

    /// The chain.
    pub const fn chain_spec(&self) -> &Arc<ChainSpec> {
        &self.chain_spec
    }
}

/// gov5's receipts root and the logs bloom, from what execution produced.
/// The `N42_DEFERRED_MISMATCH` log lines for a block whose carried deferred
/// execution fields differ from this node's own: one line per differing
/// field, `carried` being the header's value and `own` this node's.
#[allow(clippy::too_many_arguments)]
pub fn deferred_mismatch_lines(
    number: u64,
    hash: B256,
    parent_number: u64,
    parent_hash: B256,
    carried: &crate::executed_fields::ExecutedFields,
    own: &crate::executed_fields::ExecutedFields,
    coinbase: Address,
    leader_index: Option<u64>,
    view: Option<u64>,
) -> Vec<String> {
    let opt = |v: Option<u64>| v.map_or_else(|| "unknown".to_string(), |v| v.to_string());
    let mut fields: Vec<(&str, String, String)> = Vec::new();
    if carried.state_root != own.state_root {
        fields.push(("state_root", format!("{:?}", carried.state_root), format!("{:?}", own.state_root)));
    }
    if carried.receipts_root != own.receipts_root {
        fields.push(("receipts_root", format!("{:?}", carried.receipts_root), format!("{:?}", own.receipts_root)));
    }
    if carried.logs_bloom != own.logs_bloom {
        fields.push(("logs_bloom", format!("{:?}", carried.logs_bloom), format!("{:?}", own.logs_bloom)));
    }
    if carried.gas_used != own.gas_used {
        fields.push(("gas_used", carried.gas_used.to_string(), own.gas_used.to_string()));
    }
    if carried.requests_hash != own.requests_hash {
        fields.push(("requests_hash", format!("{:?}", carried.requests_hash), format!("{:?}", own.requests_hash)));
    }
    fields
        .into_iter()
        .map(|(field, c, o)| {
            format!(
                "N42_DEFERRED_MISMATCH number={number} hash={hash:?} parent_number={parent_number} parent_hash={parent_hash:?} field={field} carried={c} own={o} coinbase={coinbase:?} leader_index={} view={}",
                opt(leader_index),
                opt(view)
            )
        })
        .collect()
}

/// Why a header failed the deferred-execution check.
#[derive(Debug, thiserror::Error)]
pub enum DeferredExecutionError {
    /// The carried ancestor's execution result (the parent's at depth 1, the
    /// parent's parent's at depth 2) is not known here: it was not executed
    /// on this node and the chain holds no receipts for it yet. Names the
    /// ancestor's hash.
    #[error("deferred execution: the parent {0}'s execution result is not known here {marker}", marker = n42_h2_consensus::NO_VERDICT_PARENT_UNKNOWN)]
    ParentUnknown(B256),
    /// The header's execution fields are not the carried ancestor's result.
    #[error("deferred execution: header carries {got:?} for parent {parent}, this node executed {expected:?}")]
    Mismatch {
        /// The ancestor whose result the header carries (the parent at depth 1).
        parent: B256,
        /// What the header says.
        got: Box<crate::executed_fields::ExecutedFields>,
        /// What this node executed.
        expected: Box<crate::executed_fields::ExecutedFields>,
    },
}

/// Whether `error` is the deferred check's [`DeferredExecutionError::ParentUnknown`].
pub fn is_parent_unknown(error: &ConsensusError) -> bool {
    matches!(error, ConsensusError::Other(inner)
        if matches!(inner.downcast_ref::<DeferredExecutionError>(), Some(DeferredExecutionError::ParentUnknown(_))))
}

/// Whether the chain's `requestsHash` is a deferred field (AM25,
/// `docs/MIXED_PRODUCTION_STANDARD.md`): on a profile-1 chain header N carries
/// the EIP-7685 requests hash of block N-1's execution. On every other chain
/// a header carries its own requests hash, checked after execution, and the
/// deferred fields' requests hash is the neutral
/// [`crate::executed_fields::NO_REQUESTS_HASH`].
pub fn requests_hash_deferred(genesis: &alloy_genesis::Genesis) -> bool {
    reth_chainspec::qmdb::is_profile1(genesis)
}

/// The requests hash a block's execution files among its deferred fields:
/// EIP-7685's hash of `requests` on a profile-1 chain (AM25), the neutral
/// [`crate::executed_fields::NO_REQUESTS_HASH`] on every other chain.
pub fn executed_requests_hash(genesis: &alloy_genesis::Genesis, requests: &alloy_eips::eip7685::Requests) -> B256 {
    if requests_hash_deferred(genesis) {
        requests.requests_hash()
    } else {
        crate::executed_fields::NO_REQUESTS_HASH
    }
}

/// The execution result a header past the fork must carry for `parent`:
/// the parent's own header if the parent is before the fork (its header
/// carries its own execution), the registry otherwise.
pub fn parent_executed_fields(genesis: &alloy_genesis::Genesis, parent: &SealedHeader<Header>) -> Option<crate::executed_fields::ExecutedFields> {
    ancestor_executed_fields(genesis, parent, 1)
}

/// The hash of the block whose execution result a child of `parent` carries
/// at `depth` (`docs/DEFERRED_DEPTH_2_DESIGN.md` section 1.1): the parent at
/// depth 1, the parent's parent at depth 2. By hash on the child's own chain,
/// never by number.
pub fn ancestor_hash(parent: &SealedHeader<Header>, depth: u64) -> B256 {
    if depth <= 1 {
        parent.hash()
    } else {
        parent.parent_hash
    }
}

/// The execution result a header past the fork must carry when its parent
/// is `parent` and the chain's deferred-execution depth is `depth`: the
/// result of the ancestor at that distance on the child's own chain.
///
/// Depth 1 is [`parent_executed_fields`]: the parent's own header before the
/// fork or at genesis, the registry under the parent's hash otherwise.
pub fn ancestor_executed_fields(
    genesis: &alloy_genesis::Genesis,
    parent: &SealedHeader<Header>,
    depth: u64,
) -> Option<crate::executed_fields::ExecutedFields> {
    if depth != 1 {
        // Depth 2 and above (`n42_h2_consensus::deferred_depth`): the chain's
        // gate is at genesis (`deferredExecutionDepth` is refused otherwise),
        // so every block carries a deferred result; blocks 1..=D carry the
        // genesis result, which the parent's own header carries too.
        // The parent's own result is what the child's children will carry.
        crate::executed_fields::touch(&parent.hash());
        return n42_h2_consensus::deferred_depth::expected_fields(
            &parent_link(parent),
            depth,
            crate::executed_fields::fields_from_child_header(parent.header()),
            crate::executed_fields::get,
        )
        .ok();
    }
    // The genesis header carries the genesis state by definition, whatever
    // the fork time says; so does every header before the fork.
    if parent.number == 0 || !reth_chainspec::qmdb::deferred_execution_active_at(genesis, parent.timestamp) {
        // On profile 1 the genesis header's requests hash (B8: sha256 of no
        // requests) is what block 1 carries.
        return Some(crate::executed_fields::fields_from_child_header_deferring_requests(
            parent.header(),
            requests_hash_deferred(genesis),
        ));
    }
    crate::executed_fields::get(&parent.hash())
}

/// What the depth rule needs of a parent header.
pub fn parent_link(parent: &SealedHeader<Header>) -> n42_h2_consensus::deferred_depth::ParentLink {
    n42_h2_consensus::deferred_depth::ParentLink {
        number: parent.number,
        hash: parent.hash(),
        parent_hash: parent.parent_hash,
    }
}

/// Whether a child of `parent` at `depth` reads its expected fields from the
/// registry (as opposed to the parent's own header at the chain start or
/// before the fork): what a caller that waits for the ancestor's result asks
/// first.
pub fn ancestor_result_is_recorded(genesis: &alloy_genesis::Genesis, parent: &SealedHeader<Header>, depth: u64) -> bool {
    if depth <= 1 {
        return parent.number > 0 && reth_chainspec::qmdb::deferred_execution_active_at(genesis, parent.timestamp);
    }
    matches!(
        n42_h2_consensus::deferred_depth::result_source(&parent_link(parent), depth),
        Ok(n42_h2_consensus::deferred_depth::ResultSource::Recorded(_))
    )
}

/// How long [`parent_executed_fields_or_built`] waits for a parent that is
/// still finishing behind its own seal. Generous: it is a stall guard, not a
/// budget, and the parent's finish is ~65 ms at the bench tier.
pub const PARENT_FIELDS_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// [`parent_executed_fields`], falling back to the hash the *builder* gave
/// the parent and waiting for it.
///
/// A block's execution is filed under the builder's hash the moment its build
/// ends (`payload.rs`, both finishes) and copied to the hash consensus sealed
/// only when the own-block hand-off runs -- which is after the leader has
/// proposed the block. Anything that builds on that block earlier than the
/// hand-off therefore asks under a hash nothing has filed yet, and the build
/// chain (`N42_BUILD_CHAIN`) does exactly that: it starts the next build at
/// the parent's early seal, ~275 ms before the hand-off.
///
/// Measured on loop193 W1b: 289 of 347 refused chained builds were this, all
/// of them blocks the parallel step left empty -- an empty block skips the
/// early seal, and the ordinary finish was the one path that looked only
/// under the sealed hash. The refusal came 0.4-1.3 ms after the request,
/// which is how it was told apart from a wait that timed out.
///
/// The found fields are filed under the sealed hash as well, so the next
/// caller on that parent needs no fallback.
pub fn parent_executed_fields_or_built(
    genesis: &alloy_genesis::Genesis,
    parent: &SealedHeader<Header>,
    parent_built: Option<B256>,
    timeout: std::time::Duration,
) -> Option<crate::executed_fields::ExecutedFields> {
    ancestor_executed_fields_or_built(genesis, parent, parent_built, 1, timeout)
}

/// [`ancestor_executed_fields`], falling back to the hash the builder gave
/// the ancestor (`ancestor_built`) and waiting for it there; the found fields
/// are filed under the ancestor's sealed hash as well. At depth 1 this is
/// [`parent_executed_fields_or_built`].
pub fn ancestor_executed_fields_or_built(
    genesis: &alloy_genesis::Genesis,
    parent: &SealedHeader<Header>,
    ancestor_built: Option<B256>,
    depth: u64,
    timeout: std::time::Duration,
) -> Option<crate::executed_fields::ExecutedFields> {
    if let Some(fields) = ancestor_executed_fields(genesis, parent, depth) {
        return Some(fields);
    }
    let built = ancestor_built?;
    let fields = crate::executed_fields::wait_for(&built, timeout)?;
    crate::executed_fields::remember(ancestor_hash(parent, depth), fields);
    Some(fields)
}

pub fn gov5_receipt_root_bloom(receipts: &[Receipt]) -> ReceiptRootBloom {
    let root = gov5_receipts_root(receipts.iter().map(|receipt| ReceiptView {
        success: receipt.success,
        cumulative_gas_used: receipt.cumulative_gas_used,
        logs: &receipt.logs,
    }));
    let bloom = logs_bloom(receipts.iter().flat_map(|receipt| receipt.logs().iter()));
    (root, bloom)
}

/// Which trailing header fields the chain's schedule asks for at `timestamp`:
/// gov5's Glamsterdam and MobileAnchor gates, read from the genesis.
pub fn header_tail_rules(genesis: &alloy_genesis::Genesis, timestamp: u64) -> HeaderTailRules {
    HeaderTailRules {
        slot_number: reth_chainspec::qmdb::glamsterdam_active_at(genesis, timestamp),
        mobile_registry_root: reth_chainspec::qmdb::mobile_registry_root_in_header_at(genesis, timestamp),
    }
}

/// The header a leader's block starts from, before the builder fills in
/// execution outputs: HotStuff's fixed fields, and a view-0 extra layout the
/// validator process overwrites with the real view and seal.
pub fn prepare_hotstuff_header<H: alloy_consensus::BlockHeader + alloy_primitives::Sealable>(parent: &SealedHeader<H>) -> AlloyHeader {
    AlloyHeader {
        parent_hash: parent.hash(),
        number: parent.number() + 1,
        ommers_hash: B256::ZERO,
        difficulty: U256::ZERO,
        nonce: Default::default(),
        extra_data: HeaderExtra::for_view(0).encode(),
        ..Default::default()
    }
}

impl<ChainSpec> HeaderValidator<Header> for HotStuffConsensus<ChainSpec>
where
    ChainSpec: EthChainSpec<Header = Header> + EthereumHardforks + core::fmt::Debug + Send + Sync,
{
    fn validate_header(&self, header: &SealedHeader<Header>) -> Result<(), ConsensusError> {
        let header = header.header();
        if header.number == 0 {
            // Genesis carries no consensus fields, in gov5 as here.
            return Ok(());
        }
        validate_gov5_h2_header(header).map_err(|err| ConsensusError::Other(Arc::new(err)))?;
        // The slot number and `mobileRegistryRoot`, present exactly when the
        // genesis schedule says so; the root's value is not checked
        // (`validate_gov5_header_tail`).
        validate_gov5_header_tail(header, header_tail_rules(self.chain_spec.genesis(), header.timestamp))
            .map_err(|err| ConsensusError::Other(Arc::new(err)))?;

        if reth_chainspec::qmdb::deferred_execution_active_at(self.chain_spec.genesis(), header.timestamp) {
            // The header's gas used is an ancestor's execution, bounded by
            // that ancestor's limit, not this header's: the limit may step
            // between the two (gov5 `verifyHeaderWithBatch`; audit 2026-10
            // round 3, R3-C1). Checked against the parent below.
            if header.gas_limit > MAXIMUM_GAS_LIMIT_BLOCK {
                return Err(ConsensusError::HeaderGasLimitExceedsMax { gas_limit: header.gas_limit });
            }
        } else {
            validate_header_gas(header)?;
        }
        validate_header_base_fee(header, &self.chain_spec)?;

        let timestamp = header.timestamp;
        if self.chain_spec.is_shanghai_active_at_timestamp(timestamp) {
            if header.withdrawals_root.is_none() {
                return Err(ConsensusError::WithdrawalsRootMissing);
            }
        } else if header.withdrawals_root.is_some() {
            return Err(ConsensusError::WithdrawalsRootUnexpected);
        }

        if self.chain_spec.is_cancun_active_at_timestamp(timestamp) {
            validate_4844_header_standalone(
                header,
                self.chain_spec
                    .blob_params_at_timestamp(timestamp)
                    .unwrap_or_else(alloy_eips::eip7840::BlobParams::cancun),
            )?;
        } else if header.blob_gas_used.is_some() {
            return Err(ConsensusError::BlobGasUsedUnexpected);
        } else if header.excess_blob_gas.is_some() {
            return Err(ConsensusError::ExcessBlobGasUnexpected);
        } else if header.parent_beacon_block_root.is_some() {
            return Err(ConsensusError::ParentBeaconBlockRootUnexpected);
        }

        if self.chain_spec.is_prague_active_at_timestamp(timestamp) {
            if header.requests_hash.is_none() {
                return Err(ConsensusError::RequestsHashMissing);
            }
        } else if header.requests_hash.is_some() {
            return Err(ConsensusError::RequestsHashUnexpected);
        }

        // Profile 1 (B1-B3, B5, B6, B8-B12, A23): the strict layout, the
        // constant fields, one requests-hash spelling, and the seal when the
        // rules know the proposers. Nothing on another chain.
        self.header_rules.check_header(header).map_err(|err| ConsensusError::Other(Arc::new(err)))?;

        Ok(())
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader<Header>,
        parent: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        // Hash and number linkage, timestamp strictly after the parent, gas
        // limit ramp, base fee, blob gas: gov5 checks the first two and
        // relies on every producer deriving the rest the same way, which is
        // what checking them here guarantees for blocks this node accepts.
        if self.header_rules.is_profile1() {
            // Profile 1 replaces Ethereum's parent rules (B4, O7): a
            // timestamp equal to the parent's is valid, where reth's
            // `validate_against_parent_timestamp` wants it strictly greater.
            // Everything else Ethereum checks is checked here at least as
            // strictly: the link, the base fee (B14), the gas limit (A23:
            // equal to the constant, so the ramp holds) and, through B9's
            // zeros, the blob gas.
            self.header_rules
                .check_against_parent(header, parent, parent.hash())
                .map_err(|err| ConsensusError::Other(Arc::new(err)))?;
        } else {
            self.ethereum.validate_header_against_parent(header, parent)?;
        }
        // Deferred execution: the header's execution fields are the parent's
        // result, which this node executed (or, before the fork, which the
        // parent's own header carries). The first header past the fork
        // therefore repeats its parent's fields, the invariant at the switch.
        if reth_chainspec::qmdb::deferred_execution_active_at(self.chain_spec.genesis(), header.timestamp) {
            // `deferredExecutionDepth`: the parent's result at depth 1, the
            // parent's parent's at depth 2 (docs/DEFERRED_DEPTH_2_DESIGN.md).
            let depth = reth_chainspec::qmdb::deferred_execution_depth_at(self.chain_spec.genesis(), header.timestamp);
            // gov5's bound: the parent's limit (at depth 1 the parent is the
            // block executed; deeper, the fields check below binds gas used
            // to the ancestor's own execution).
            if depth == 1 && header.gas_used > parent.gas_limit {
                return Err(ConsensusError::HeaderGasUsedExceedsGasLimit {
                    gas_used: header.gas_used,
                    gas_limit: parent.gas_limit,
                });
            }
            let ancestor = ancestor_hash(parent, depth);
            let expected = ancestor_executed_fields(self.chain_spec.genesis(), parent, depth)
                .ok_or_else(|| ConsensusError::Other(Arc::new(DeferredExecutionError::ParentUnknown(ancestor))))?;
            // On profile 1 the requests hash is among them (AM25).
            let got = crate::executed_fields::fields_from_child_header_deferring_requests(
                header,
                requests_hash_deferred(self.chain_spec.genesis()),
            );
            if got != expected {
                // Cross-client divergence log: one ERROR line per differing
                // field. Leader index and view are not known at this point.
                for line in deferred_mismatch_lines(
                    header.number,
                    header.hash(),
                    parent.number,
                    parent.hash(),
                    &got,
                    &expected,
                    header.beneficiary,
                    None,
                    None,
                ) {
                    tracing::error!("{}", line);
                }
                return Err(ConsensusError::Other(Arc::new(DeferredExecutionError::Mismatch {
                    parent: ancestor,
                    got: Box::new(got),
                    expected: Box::new(expected),
                })));
            }
        }
        // The committee-evidence link, exactly as gov5's `VerifyHeader`
        // checks it: the parent beacon root is the Blake3 of the parent's
        // evidence, zero when the parent is genesis.
        if let Some(pool) = &self.committee {
            let expected = committee_link(pool, parent.number, parent.hash(), parent.receipts_root)
                .map_err(|err| ConsensusError::Other(Arc::new(err)))?;
            let got = header.parent_beacon_block_root.unwrap_or_default();
            if got != expected {
                return Err(ConsensusError::Other(Arc::new(CommitteeLinkError { got, expected })));
            }
        }
        Ok(())
    }
}

impl<ChainSpec> Consensus<EthBlock> for HotStuffConsensus<ChainSpec>
where
    ChainSpec: EthChainSpec<Header = Header> + EthereumHardforks + core::fmt::Debug + Send + Sync,
{
    /// A carried ancestor's result not known here is no verdict on the block:
    /// reth then does not remember it as an invalid header, and the block is
    /// validated again once the result is filed. A `Mismatch` stays a
    /// verdict (restart files a re-executed result or stops; it never guesses).
    fn is_transient_error(&self, error: &ConsensusError) -> bool {
        is_parent_unknown(error)
    }

    fn validate_body_against_header(
        &self,
        body: &EthBlockBody,
        header: &SealedHeader<Header>,
    ) -> Result<(), ConsensusError> {
        // gov5's producer leaves the ommers hash zero; its genesis, and this
        // node's Ethereum-profile history, carry the empty-list hash. A body
        // never has ommers on this chain, so either value is "none".
        let ommers_hash = body.calculate_ommers_root();
        if header.ommers_hash == B256::ZERO && !body.ommers.is_empty() {
            // Zero says "none"; a body that brings ommers under it is lying.
            return Err(ConsensusError::BodyOmmersHashDiff(
                GotExpected {
                    got: ommers_hash,
                    expected: header.ommers_hash,
                }
                .into(),
            ));
        }
        if header.ommers_hash != B256::ZERO && header.ommers_hash != ommers_hash {
            return Err(ConsensusError::BodyOmmersHashDiff(
                GotExpected {
                    got: ommers_hash,
                    expected: header.ommers_hash,
                }
                .into(),
            ));
        }

        let tx_root = match KNOWN_TX_ROOT.with(|known| known.get()) {
            // A root the caller has already computed and matched against the
            // sealed hash (the payload's conversion did): not computed twice.
            Some(root) => root,
            // `N42_FRAME_BLOCKS=1`: the frame tree when a layout this node
            // can check covers the body (one it verified or built for that
            // root, or its frame index's), the MPT root otherwise -- aligned
            // or not is each block's own property.
            None if crate::frame_blocks::active() => {
                use alloy_consensus::transaction::TxHashRef as _;
                let hashes: Vec<B256> = body.transactions.iter().map(|tx| *tx.tx_hash()).collect();
                crate::frame_blocks::root_for_body(Some(header.transactions_root), &hashes, || body.calculate_tx_root()).0
            }
            None => body.calculate_tx_root(),
        };
        if header.transactions_root != tx_root {
            return Err(ConsensusError::BodyTransactionRootDiff(
                GotExpected {
                    got: tx_root,
                    expected: header.transactions_root,
                }
                .into(),
            ));
        }

        // gov5 fills `withdrawalsRoot` with its rewards commitment — keccak
        // of the block's rewards, of nothing when none were paid — while
        // Ethereum's is the withdrawals trie root. The block's withdrawals
        // are its rewards (`rewards_to_withdrawals`); either spelling of the
        // same list is accepted, a header claiming another list is refused.
        match (header.withdrawals_root, body.withdrawals.as_ref()) {
            (Some(header_root), Some(withdrawals)) => {
                let trie_root = body.calculate_withdrawals_root().unwrap_or_default();
                let gov5_root = Some(gov5_rewards_root(withdrawals_to_rewards(withdrawals.as_slice())));
                // Profile 1 (B6): the rewards commitment only.
                let trie_accepted = !self.header_rules.is_profile1() && header_root == trie_root;
                if !trie_accepted && Some(header_root) != gov5_root {
                    return Err(ConsensusError::BodyWithdrawalsRootDiff(
                        GotExpected {
                            got: trie_root,
                            expected: header_root,
                        }
                        .into(),
                    ));
                }
            }
            (Some(_), None) => return Err(ConsensusError::BodyWithdrawalsMissing),
            (None, Some(_)) => return Err(ConsensusError::WithdrawalsRootUnexpected),
            (None, None) => {}
        }
        self.check_profile1_rewards(body, header)
    }

    fn validate_block_pre_execution(&self, block: &SealedBlock<EthBlock>) -> Result<(), ConsensusError> {
        self.validate_body_against_header(block.body(), block.sealed_header())?;
        if self.chain_spec.is_shanghai_active_at_timestamp(block.timestamp())
            && block.body().withdrawals.is_none()
        {
            return Err(ConsensusError::BodyWithdrawalsMissing);
        }
        if self.chain_spec.is_cancun_active_at_timestamp(block.timestamp()) {
            validate_cancun_gas(block)?;
        }
        Ok(())
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<EthBlock>,
        transaction_root: Option<B256>,
    ) -> Result<(), ConsensusError> {
        KNOWN_TX_ROOT.with(|known| known.set(transaction_root));
        let result = self.validate_block_pre_execution(block);
        KNOWN_TX_ROOT.with(|known| known.set(None));
        result
    }

    fn prepare(&self, parent_header: &SealedHeader) -> Result<AlloyHeader, ConsensusError> {
        Ok(prepare_hotstuff_header(parent_header))
    }

    fn seal(&self, _header: &mut AlloyHeader) -> Result<(), ConsensusError> {
        // The validator process stamps the view and signs the seal; the
        // execution layer has neither.
        Ok(())
    }

    fn set_eth_signer_by_key(&self, eth_signer_key: Option<String>) -> Result<(), ConsensusError> {
        self.set_signer_key(eth_signer_key)
            .map_err(|err| ConsensusError::Other(Arc::new(err)))
    }

    fn get_eth_signer_address(&self) -> Result<Option<Address>, ConsensusError> {
        Ok(*self
            .signer
            .read()
            .map_err(|_| ConsensusError::Other(Arc::new(AposError::Other("signer lock poisoned".into()))))?)
    }
}

impl<ChainSpec> FullConsensus<EthPrimitives> for HotStuffConsensus<ChainSpec>
where
    ChainSpec: EthChainSpec<Header = Header> + EthereumHardforks + core::fmt::Debug + Send + Sync,
{
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<EthBlock>,
        result: &BlockExecutionResult<Receipt>,
        _receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        let _ = block_access_list_hash;
        let header = block.header();
        if reth_chainspec::qmdb::deferred_execution_active_at(self.chain_spec.genesis(), header.timestamp) {
            // The header describes the parent; this block's own result is
            // what its child's header will be checked against. The requests
            // hash is not deferred (section 9 of the proposal): it is this
            // block's own and is held to the EIP here as before the fork --
            // except on a profile-1 chain, where it is deferred too (AM25):
            // this block's requests hash is filed with its receipts and its
            // child's header is checked against it.
            // An execution that did not cover the block has nothing to say
            // about it: recording its partial receipts (empty, gas 0) over the
            // build's put every header the leader made afterwards on the
            // followers' reject list (loop151). The cause was not an abort: a
            // header-only own-block payload, executed when its executed insert
            // had been dropped as outdated, was executed for the zero
            // transactions it listed (reth counts the payload's transactions,
            // not the kept block's); the payload now lists them
            // (`payload_serve`, loop158). An incomplete result here means
            // something else is wrong, and its state went into the tree:
            // reported loudly.
            let transactions = block.body().transactions.len();
            if result.receipts.len() != transactions {
                tracing::error!(
                    target: "n42::hotstuff",
                    number = header.number, block = ?block.hash(), transactions, receipts = result.receipts.len(), gas_used = result.gas_used,
                    "an incomplete execution result under deferred execution; its receipts are not recorded"
                );
                return self.validate_requests_hash(header, result);
            }
            let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&result.receipts);
            crate::executed_fields::remember_receipts_with_requests(
                block.hash(),
                receipts_root,
                logs_bloom,
                result.gas_used,
                executed_requests_hash(self.chain_spec.genesis(), &result.requests),
            );
            return self.validate_requests_hash(header, result);
        }
        if header.gas_used != result.gas_used {
            return Err(ConsensusError::BlockGasUsed {
                gas: GotExpected {
                    got: result.gas_used,
                    expected: header.gas_used,
                },
                gas_spent_by_tx: block
                    .body()
                    .transactions
                    .iter()
                    .zip(&result.receipts)
                    .enumerate()
                    .map(|(i, (_, receipt))| (i as u64, receipt.cumulative_gas_used))
                    .collect(),
            });
        }

        // The caller's precomputed root is the Merkle-Patricia one; this
        // chain commits to gov5's. Recomputed here, cheaply: it is a keccak
        // over the receipts, not a trie.
        let (receipts_root, logs_bloom) = gov5_receipt_root_bloom(&result.receipts);
        if header.receipts_root != receipts_root {
            return Err(ConsensusError::BodyReceiptRootDiff(
                GotExpected {
                    got: receipts_root,
                    expected: header.receipts_root,
                }
                .into(),
            ));
        }
        if header.logs_bloom != logs_bloom {
            return Err(ConsensusError::BodyBloomLogDiff(
                GotExpected {
                    got: logs_bloom,
                    expected: header.logs_bloom,
                }
                .into(),
            ));
        }

        self.validate_requests_hash(header, result)?;
        Ok(())
    }
}

impl<ChainSpec> HotStuffConsensus<ChainSpec>
where
    ChainSpec: EthChainSpec<Header = Header> + EthereumHardforks + core::fmt::Debug + Send + Sync,
{
    /// The block's EIP-7685 requests hash against the execution's requests.
    fn validate_requests_hash(&self, header: &Header, result: &BlockExecutionResult<Receipt>) -> Result<(), ConsensusError> {
        // EIP-7685, as on Ethereum: a Prague header carries the hash of the
        // requests its block produced, sha256 of nothing when there are none.
        if self.header_rules.is_profile1() {
            // Profile 1 (B8 as amended by AM25): the requests hash is a
            // deferred field. A block that produces requests is valid; its
            // requests hash is filed with its receipts and its child's header
            // carries it (`validate_header_against_parent` checks the carried
            // value). Here only the presence; the content is ignored, nothing
            // is credited from a request on the native chain.
            let _ = result;
            header.requests_hash.ok_or(ConsensusError::RequestsHashMissing)?;
            return Ok(());
        }
        if self.chain_spec.is_prague_active_at_timestamp(header.timestamp) {
            let Some(header_hash) = header.requests_hash else {
                return Err(ConsensusError::RequestsHashMissing);
            };
            let expected = result.requests.requests_hash();
            if header_hash != expected {
                return Err(ConsensusError::BodyRequestsHashDiff(
                    GotExpected {
                        got: expected,
                        expected: header_hash,
                    }
                    .into(),
                ));
            }
        }
        Ok(())
    }
}

impl<ChainSpec: Send + Sync> SignerManager for HotStuffConsensus<ChainSpec> {
    fn set_signer_key(&self, key: Option<String>) -> AposResult<()> {
        let address = match key {
            None => None,
            Some(key) => {
                let signer = key
                    .parse::<alloy_signer_local::PrivateKeySigner>()
                    .map_err(|e| AposError::InvalidSignerKey(e.to_string()))?;
                Some(signer.address())
            }
        };
        *self
            .signer
            .write()
            .map_err(|_| AposError::Other("signer lock poisoned".into()))? = address;
        Ok(())
    }

    /// Always `None`: the beneficiary of a HotStuff block is the fee recipient
    /// the leader named in its payload attributes, which is what gov5's
    /// `Prepare` sets `Coinbase` to. A local key must not override it, or two
    /// execution layers would build different blocks from the same request.
    fn get_signer_address(&self) -> AposResult<Option<Address>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deferred_mismatch_line_per_differing_field() {
        use crate::executed_fields::ExecutedFields;
        use alloy_primitives::Bloom;
        let own = ExecutedFields {
            state_root: B256::repeat_byte(1),
            receipts_root: B256::repeat_byte(2),
            logs_bloom: Bloom::repeat_byte(3),
            gas_used: 7,
            requests_hash: B256::repeat_byte(4),
        };
        let (h, ph, cb) = (B256::repeat_byte(0xaa), B256::repeat_byte(0xbb), Address::repeat_byte(0xcc));
        let lines = |c: &ExecutedFields, l, v| deferred_mismatch_lines(10, h, 9, ph, c, &own, cb, l, v);
        assert!(lines(&own, None, None).is_empty());
        let prefix = format!(
            "N42_DEFERRED_MISMATCH number=10 hash={h:?} parent_number=9 parent_hash={ph:?} field="
        );
        let suffix = format!(" coinbase={cb:?} leader_index=unknown view=unknown");
        let cases: [(&str, ExecutedFields, String, String); 5] = [
            ("state_root", ExecutedFields { state_root: B256::repeat_byte(9), ..own }, format!("{:?}", B256::repeat_byte(9)), format!("{:?}", own.state_root)),
            ("receipts_root", ExecutedFields { receipts_root: B256::repeat_byte(9), ..own }, format!("{:?}", B256::repeat_byte(9)), format!("{:?}", own.receipts_root)),
            ("logs_bloom", ExecutedFields { logs_bloom: Bloom::repeat_byte(9), ..own }, format!("{:?}", Bloom::repeat_byte(9)), format!("{:?}", own.logs_bloom)),
            ("gas_used", ExecutedFields { gas_used: 8, ..own }, "8".into(), "7".into()),
            ("requests_hash", ExecutedFields { requests_hash: B256::repeat_byte(9), ..own }, format!("{:?}", B256::repeat_byte(9)), format!("{:?}", own.requests_hash)),
        ];
        for (name, carried, c, o) in cases {
            let got = lines(&carried, None, None);
            assert_eq!(got, vec![format!("{prefix}{name} carried={c} own={o}{suffix}")]);
        }
        // Two differing fields give two lines; known leader and view print.
        let both = ExecutedFields { gas_used: 8, state_root: B256::ZERO, ..own };
        let got = lines(&both, Some(2), Some(31));
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|l| l.ends_with(" leader_index=2 view=31")));
    }
    // The tests write Ethereum headers; the node's header wraps them.
    use alloy_consensus::Header;
    type N42Sealed = SealedHeader<n42_header::N42Header>;

    fn n42_sealed(header: Header, hash: B256) -> N42Sealed {
        SealedHeader::new(header.into(), hash)
    }

    fn n42_seal_slow(header: Header) -> N42Sealed {
        SealedHeader::seal_slow(header.into())
    }
    use alloy_consensus::EMPTY_OMMER_ROOT_HASH;
    use alloy_primitives::Log;
    use n42_h2_consensus::GOV5_NIL_HASH;

    /// A genesis on which every header carries its parent's execution.
    fn deferred_genesis() -> alloy_genesis::Genesis {
        let mut genesis = alloy_genesis::Genesis::default();
        genesis.config.extra_fields.insert(
            reth_chainspec::qmdb::DEFERRED_EXECUTION_TIME_KEY.to_owned(),
            serde_json::json!(0),
        );
        genesis
    }

    fn fields(byte: u8) -> crate::executed_fields::ExecutedFields {
        crate::executed_fields::ExecutedFields {
            state_root: B256::repeat_byte(byte),
            receipts_root: B256::repeat_byte(byte + 1),
            logs_bloom: Default::default(),
            gas_used: 21_000,
            requests_hash: crate::executed_fields::NO_REQUESTS_HASH,
        }
    }

    /// The build chain's refusal, in one test: a parent this node built and
    /// has not yet handed to the engine has its execution filed under the
    /// hash the *builder* gave it and under no other, and a build that asks
    /// only under the hash consensus sealed gets nothing.
    ///
    /// This is what 289 of 347 refused chained builds on loop193 W1b were.
    /// The header a chain builds on is sealed ~275 ms before the own-block
    /// hand-off copies the fields across, so the fallback is not an
    /// optimisation -- without it the ordinary finish cannot build on a
    /// parent of this node's own making at all.
    #[test]
    fn a_parent_filed_under_the_builders_hash_is_found_through_the_fallback() {
        let genesis = deferred_genesis();
        // Distinct per test: the registry is process-wide.
        let built_hash = B256::repeat_byte(0x71);
        let sealed = n42_sealed(
            Header { number: 41, timestamp: 1_700_000_000, ..Default::default() },
            B256::repeat_byte(0x72),
        );
        let wait = std::time::Duration::from_millis(50);

        // Nothing filed anywhere: the build must fail, not hang.
        let at = std::time::Instant::now();
        assert_eq!(parent_executed_fields_or_built(&genesis, &sealed, Some(built_hash), wait), None);
        assert!(at.elapsed() >= wait, "a parent that never arrives is waited for, then refused");

        // As the builder leaves it: under the hash it gave the block.
        crate::executed_fields::remember(built_hash, fields(0xA0));
        assert_eq!(
            parent_executed_fields(&genesis, &sealed),
            None,
            "the sealed hash is what the hand-off files, and it has not run"
        );
        assert_eq!(
            parent_executed_fields_or_built(&genesis, &sealed, Some(built_hash), wait),
            Some(fields(0xA0))
        );
        // And filed under the sealed hash on the way out, so the next build
        // on this parent -- and the header check -- need no fallback.
        assert_eq!(parent_executed_fields(&genesis, &sealed), Some(fields(0xA0)));

        // Without a builder hash there is nothing to fall back to.
        let other = n42_sealed(
            Header { number: 42, timestamp: 1_700_000_001, ..Default::default() },
            B256::repeat_byte(0x73),
        );
        assert_eq!(parent_executed_fields_or_built(&genesis, &other, None, wait), None);
    }

    /// Depth as a parameter: at depth 1 the general form is the parent's
    /// result exactly, on a genesis parent, a pre-fork parent, a recorded
    /// parent and an unknown one (docs/DEFERRED_DEPTH_2_DESIGN.md step 0).
    #[test]
    fn at_depth_one_the_ancestor_is_the_parent() {
        let mut late_fork = alloy_genesis::Genesis::default();
        late_fork.config.extra_fields.insert(
            reth_chainspec::qmdb::DEFERRED_EXECUTION_TIME_KEY.to_owned(),
            serde_json::json!(1_000u64),
        );
        let recorded = n42_sealed(
            Header { number: 7, timestamp: 2_000, parent_hash: B256::repeat_byte(0x5e), ..Default::default() },
            B256::repeat_byte(0x5f),
        );
        crate::executed_fields::remember(recorded.hash(), fields(0x50));
        let carried = Header { state_root: B256::repeat_byte(0x52), gas_used: 9, ..Default::default() };
        let parents = [
            n42_sealed(Header { number: 0, ..carried.clone() }, B256::repeat_byte(0x53)),
            n42_sealed(Header { number: 3, timestamp: 10, ..carried.clone() }, B256::repeat_byte(0x54)),
            recorded,
            n42_sealed(Header { number: 8, timestamp: 2_001, ..carried }, B256::repeat_byte(0x55)),
        ];
        for genesis in [deferred_genesis(), late_fork] {
            for parent in &parents {
                assert_eq!(ancestor_executed_fields(&genesis, parent, 1), parent_executed_fields(&genesis, parent));
                assert_eq!(ancestor_hash(parent, 1), parent.hash());
                assert_eq!(
                    ancestor_executed_fields_or_built(&genesis, parent, None, 1, std::time::Duration::ZERO),
                    parent_executed_fields_or_built(&genesis, parent, None, std::time::Duration::ZERO),
                );
            }
        }
    }

    /// A genesis whose headers carry the result two blocks back, from genesis.
    fn depth_two_genesis() -> alloy_genesis::Genesis {
        let mut genesis = deferred_genesis();
        genesis.config.extra_fields.insert(
            reth_chainspec::qmdb::DEFERRED_EXECUTION_DEPTH_KEY.to_owned(),
            serde_json::json!(2),
        );
        genesis
    }

    fn carrying(mut header: Header, f: crate::executed_fields::ExecutedFields) -> Header {
        header.state_root = f.state_root;
        header.receipts_root = f.receipts_root;
        header.logs_bloom = f.logs_bloom;
        header.gas_used = f.gas_used;
        header
    }

    /// T2: at depth 2 blocks 1 and 2 carry the genesis fields (no lookup),
    /// block 3 the result of block 1, a later block its grandparent's by hash;
    /// two sibling parents of one grandparent give equal expected fields,
    /// different grandparents different ones; an unknown grandparent none.
    #[test]
    fn at_depth_two_the_ancestor_is_the_grandparent() {
        let genesis = depth_two_genesis();
        assert_eq!(reth_chainspec::qmdb::deferred_execution_depth_at(&genesis, 1), 2);
        let genesis_fields = fields(0x80);
        let block0 = n42_sealed(carrying(Header::default(), genesis_fields), alloy_primitives::keccak256(b"depth-two-consensus-0x81"));
        // Block 1 carries the genesis result; so would block 2 (its parent is 1).
        let block1 = n42_sealed(
            carrying(Header { number: 1, timestamp: 1, parent_hash: block0.hash(), ..Default::default() }, genesis_fields),
            alloy_primitives::keccak256(b"depth-two-consensus-0x82"),
        );
        assert_eq!(ancestor_executed_fields(&genesis, &block0, 2), Some(genesis_fields), "block 1");
        assert_eq!(ancestor_executed_fields(&genesis, &block1, 2), Some(genesis_fields), "block 2");
        assert!(!ancestor_result_is_recorded(&genesis, &block1, 2));
        // Block 3 (parent 2, grandparent 1): result(1), from the registry.
        let block2 = n42_sealed(
            carrying(Header { number: 2, timestamp: 2, parent_hash: block1.hash(), ..Default::default() }, genesis_fields),
            alloy_primitives::keccak256(b"depth-two-consensus-0x83"),
        );
        assert!(ancestor_result_is_recorded(&genesis, &block2, 2));
        assert_eq!(ancestor_hash(&block2, 2), block1.hash());
        assert_eq!(ancestor_executed_fields(&genesis, &block2, 2), None, "result(1) not recorded yet");
        crate::executed_fields::remember(block1.hash(), fields(0x84));
        crate::executed_fields::remember(block2.hash(), fields(0x86));
        assert_eq!(ancestor_executed_fields(&genesis, &block2, 2), Some(fields(0x84)), "block 3 carries result(1)");
        // Two siblings at height 2 on block 1: their children expect the same.
        let sibling = n42_sealed(
            Header { number: 2, timestamp: 3, parent_hash: block1.hash(), ..Default::default() },
            alloy_primitives::keccak256(b"depth-two-consensus-0x87"),
        );
        assert_eq!(ancestor_executed_fields(&genesis, &sibling, 2), ancestor_executed_fields(&genesis, &block2, 2));
        // A parent on another grandparent expects that one's result.
        let other = n42_sealed(
            Header { number: 3, timestamp: 4, parent_hash: block2.hash(), ..Default::default() },
            alloy_primitives::keccak256(b"depth-two-consensus-0x88"),
        );
        assert_eq!(ancestor_executed_fields(&genesis, &other, 2), Some(fields(0x86)));
        // At depth 1 the same parents expect their own results.
        assert_eq!(ancestor_executed_fields(&genesis, &block2, 1), Some(fields(0x86)));
        // The builder's fallback at depth 2: the grandparent filed under its
        // builder hash only is found and filed under the sealed hash.
        let unknown = n42_sealed(
            Header { number: 9, timestamp: 9, parent_hash: alloy_primitives::keccak256(b"depth-two-consensus-0x89"), ..Default::default() },
            alloy_primitives::keccak256(b"depth-two-consensus-0x8a"),
        );
        let wait = std::time::Duration::from_millis(20);
        assert_eq!(ancestor_executed_fields_or_built(&genesis, &unknown, None, 2, wait), None);
        crate::executed_fields::remember(alloy_primitives::keccak256(b"depth-two-consensus-0x8b"), fields(0x8c));
        assert_eq!(
            ancestor_executed_fields_or_built(&genesis, &unknown, Some(alloy_primitives::keccak256(b"depth-two-consensus-0x8b")), 2, wait),
            Some(fields(0x8c))
        );
        assert_eq!(crate::executed_fields::get(&alloy_primitives::keccak256(b"depth-two-consensus-0x89")), Some(fields(0x8c)));
        // A depth outside the rule has no expected fields.
        assert_eq!(ancestor_executed_fields(&genesis, &block2, 3), None);
    }

    /// Whether this is the process `test` of `module` has to itself; the caller
    /// goes on only then. Otherwise runs the test alone in a new process and
    /// checks that it passed. For a test that floods the registry of execution
    /// results: that is global to the process, and a flood would drop what the
    /// tests beside it have just filed.
    fn in_a_process_of_its_own(module: &str, test: &str) -> bool {
        const MARK: &str = "N42_TEST_OWN_PROCESS";
        if std::env::var_os(MARK).is_some() {
            return true;
        }
        let (_, module) = module.split_once("::").expect("the module path starts with the crate");
        let out = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args([&format!("{module}::{test}"), "--exact", "--nocapture"])
            .env(MARK, "1")
            .output()
            .expect("the test binary runs");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "{test} on its own: {}\n{text}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        false
    }

    /// At depth 2 a child carries its grandparent's result, so checking many
    /// children of one parent reads that one; the parent's own result, which
    /// the grandchildren will carry, must stay as well.
    #[test]
    fn at_depth_two_a_parents_result_outlives_its_children_too() {
        if !in_a_process_of_its_own(module_path!(), "at_depth_two_a_parents_result_outlives_its_children_too") {
            return;
        }
        let genesis = depth_two_genesis();
        let name = |n: u64| alloy_primitives::keccak256([&b"depth-two-many-children"[..], &n.to_be_bytes()].concat());
        let block = |number: u64, parent: u64| {
            n42_sealed(Header { number, timestamp: number, parent_hash: name(parent), ..Default::default() }, name(number))
        };
        let (parent, child) = (block(11, 10), block(12, 11));
        crate::executed_fields::remember(name(10), fields(0x10));
        crate::executed_fields::remember(name(11), fields(0x11));
        for n in 0..300 {
            assert_eq!(ancestor_executed_fields(&genesis, &parent, 2), Some(fields(0x10)), "child {n}");
            crate::executed_fields::remember(name(1_000 + n), fields(0x12));
        }
        assert_eq!(ancestor_executed_fields(&genesis, &child, 2), Some(fields(0x11)), "the grandchild");
    }

    /// T3: the header check at depth 2 accepts result(N-2) and refuses
    /// result(N-1) (the depth-1 value) and result(N-3); a depth-1 chain judges
    /// the same headers the other way -- the mixed-fleet refusal, at unit level.
    #[test]
    fn each_depth_refuses_the_other_depths_header() {
        let d2 = HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(Arc::new(ChainSpecBuilder::mainnet().genesis(depth_two_genesis()).build()))))
            .expect("the genesis committee pool builds");
        let d1 = deferred_consensus();
        let grandparent = alloy_primitives::keccak256(b"depth-two-consensus-0x90");
        crate::executed_fields::remember(grandparent, fields(0x92)); // result(N-2)
        let mut parent_header = carrying(good_header(600, TS_SHANGHAI), fields(0x94)); // carries result(N-3)
        parent_header.gas_used = 0;
        parent_header.parent_hash = grandparent;
        let parent = sealed(parent_header);
        crate::executed_fields::remember(parent.hash(), fields(0x96)); // result(N-1)
        let child_with = |f| {
            let mut child = carrying(good_header(601, TS_SHANGHAI + 3), f);
            child.parent_hash = parent.hash();
            child.base_fee_per_gas = Some(875);
            sealed(child)
        };
        assert!(d2.validate_header_against_parent(&child_with(fields(0x92)), &parent).is_ok());
        for wrong in [fields(0x96), fields(0x94)] {
            let err = d2.validate_header_against_parent(&child_with(wrong), &parent).unwrap_err();
            assert!(matches!(
                other_err::<DeferredExecutionError>(&err),
                Some(DeferredExecutionError::Mismatch { parent, .. }) if *parent == grandparent
            ));
        }
        assert!(d1.validate_header_against_parent(&child_with(fields(0x96)), &parent).is_ok());
        assert!(d1.validate_header_against_parent(&child_with(fields(0x92)), &parent).is_err());
        // An unknown grandparent is named.
        let mut orphan_header = good_header(600, TS_SHANGHAI);
        orphan_header.parent_hash = alloy_primitives::keccak256(b"depth-two-consensus-0x98");
        let orphan = sealed(orphan_header);
        let mut child = good_header(601, TS_SHANGHAI + 3);
        child.parent_hash = orphan.hash();
        child.base_fee_per_gas = Some(875);
        let err = d2.validate_header_against_parent(&sealed(child), &orphan).unwrap_err();
        assert!(matches!(
            other_err::<DeferredExecutionError>(&err),
            Some(DeferredExecutionError::ParentUnknown(h)) if *h == alloy_primitives::keccak256(b"depth-two-consensus-0x98")
        ));
        // No verdict: reth must not remember the block as invalid, and the
        // consensus layer reads the refusal as "retry".
        assert!(Consensus::<EthBlock>::is_transient_error(&d2, &err));
        assert!(n42_h2_consensus::is_no_verdict_parent_unknown(&err.to_string()), "{err}");
        let fields = crate::executed_fields::ExecutedFields {
            state_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: Default::default(),
            gas_used: 0,
            requests_hash: crate::executed_fields::NO_REQUESTS_HASH,
        };
        let mismatch = ConsensusError::Other(Arc::new(DeferredExecutionError::Mismatch {
            parent: B256::ZERO,
            got: Box::new(fields.clone()),
            expected: Box::new(fields),
        }));
        assert!(!Consensus::<EthBlock>::is_transient_error(&d2, &mismatch), "a mismatch is a verdict");
    }

    /// A block before the fork carries its own execution, so neither the
    /// registry nor the fallback is consulted.
    #[test]
    fn a_parent_before_the_fork_answers_from_its_own_header() {
        let mut genesis = alloy_genesis::Genesis::default();
        genesis.config.extra_fields.insert(
            reth_chainspec::qmdb::DEFERRED_EXECUTION_TIME_KEY.to_owned(),
            serde_json::json!(9_000_000_000u64),
        );
        let header = Header {
            number: 41,
            timestamp: 1_700_000_000,
            state_root: B256::repeat_byte(0xC1),
            receipts_root: B256::repeat_byte(0xC2),
            gas_used: 42_000,
            ..Default::default()
        };
        let sealed = n42_sealed(header, B256::repeat_byte(0xC9));
        let found = parent_executed_fields_or_built(&genesis, &sealed, None, std::time::Duration::ZERO)
            .expect("its own header is the answer");
        assert_eq!(found.state_root, B256::repeat_byte(0xC1));
        assert_eq!(found.gas_used, 42_000);
    }

    #[test]
    fn an_empty_block_commits_to_gov5s_nil_hash_and_an_empty_bloom() {
        let (root, bloom) = gov5_receipt_root_bloom(&[]);
        assert_eq!(root, GOV5_NIL_HASH);
        assert!(bloom.is_zero());
    }

    #[test]
    fn the_bloom_still_covers_every_log() {
        let receipt: Receipt = Receipt {
            success: true,
            cumulative_gas_used: 21_000,
            logs: vec![Log::new_unchecked(
                Address::repeat_byte(1),
                vec![B256::repeat_byte(2)],
                alloy_primitives::Bytes::new(),
            )],
            ..Default::default()
        };
        let (root, bloom) = gov5_receipt_root_bloom(std::slice::from_ref(&receipt));
        assert_ne!(root, GOV5_NIL_HASH);
        assert!(bloom.contains_input(alloy_primitives::BloomInput::Raw(Address::repeat_byte(1).as_slice())));
    }

    #[test]
    fn a_prepared_header_is_a_gov5_header_for_view_zero() {
        let parent = n42_seal_slow(Header {
            number: 4,
            ..Default::default()
        });
        let header = prepare_hotstuff_header(&parent);
        assert_eq!(header.number, 5);
        assert_eq!(header.parent_hash, parent.hash());
        assert_eq!(header.ommers_hash, B256::ZERO);
        assert_ne!(header.ommers_hash, EMPTY_OMMER_ROOT_HASH);
        assert_eq!(validate_gov5_h2_header(&header).unwrap().view, 0);
    }

    // ---- validation-rule tests ----

    use alloy_consensus::EMPTY_ROOT_HASH;
    use alloy_eips::eip4895::{Withdrawal, Withdrawals};
    use reth_chainspec::{ChainSpec, ChainSpecBuilder, MAINNET};

    // Mainnet fork times: Shanghai 1681338455, Cancun 1710338135, Prague 1746612311.
    const TS_LONDON: u64 = 1_600_000_000;
    const TS_SHANGHAI: u64 = 1_700_000_000;
    const TS_CANCUN: u64 = 1_720_000_000;
    const TS_PRAGUE: u64 = 1_800_000_000;

    fn consensus() -> HotStuffConsensus<n42_header::N42ChainSpec> {
        HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(MAINNET.clone())))
            .expect("the genesis committee pool builds")
    }

    /// A header the profile and Ethereum's standalone rules accept at `ts`.
    fn good_header(number: u64, ts: u64) -> Header {
        let mut header = Header {
            number,
            timestamp: ts,
            gas_limit: 30_000_000,
            gas_used: 0,
            base_fee_per_gas: Some(1_000),
            ommers_hash: B256::ZERO,
            transactions_root: EMPTY_ROOT_HASH,
            extra_data: HeaderExtra::for_view(number).encode(),
            ..Default::default()
        };
        if ts >= TS_SHANGHAI {
            header.withdrawals_root = Some(EMPTY_ROOT_HASH);
        }
        if ts >= TS_CANCUN {
            header.blob_gas_used = Some(0);
            header.excess_blob_gas = Some(0);
            header.parent_beacon_block_root = Some(B256::ZERO);
        }
        if ts >= TS_PRAGUE {
            header.requests_hash = Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH);
        }
        header
    }

    fn sealed(header: Header) -> N42Sealed {
        n42_seal_slow(header)
    }

    fn other_err<T: std::error::Error + 'static>(err: &ConsensusError) -> Option<&T> {
        match err {
            ConsensusError::Other(inner) => inner.downcast_ref::<T>(),
            _ => None,
        }
    }

    /// gov5's presence rules, read from the genesis schedule: no slot and no
    /// root before Glamsterdam, the slot (equal to the number) from it, and
    /// the registry root as well once MobileAnchor is also active. The root's
    /// value is not checked.
    #[test]
    fn the_slot_number_and_registry_root_follow_the_genesis_schedule() {
        use n42_h2_consensus::HeaderProfileError as E;
        let mut genesis = alloy_genesis::Genesis::default();
        genesis.config.extra_fields.insert(
            reth_chainspec::qmdb::GLAMSTERDAM_TIME_KEY.to_owned(),
            serde_json::json!(TS_PRAGUE + 10),
        );
        genesis.config.extra_fields.insert(
            reth_chainspec::qmdb::MOBILE_ANCHOR_TIME_KEY.to_owned(),
            serde_json::json!(TS_PRAGUE + 20),
        );
        let c = HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(
            ChainSpecBuilder::mainnet().genesis(genesis).build(),
        )))
            .expect("the genesis committee pool builds");
        let with = |header: Header, slot: Option<u64>, root: Option<B256>| {
            SealedHeader::seal_slow(n42_header::N42Header::new(Header { slot_number: slot, ..header }, root))
        };
        let refused = |header: &N42Sealed| c.validate_header(header).map_err(|err| other_err::<E>(&err).map(ToString::to_string));
        let root = Some(B256::repeat_byte(0x24));

        let before = good_header(9, TS_PRAGUE);
        assert!(c.validate_header(&with(before.clone(), None, None)).is_ok());
        assert!(matches!(refused(&with(before.clone(), Some(9), None)), Err(Some(_))));
        assert!(matches!(refused(&with(before, None, root)), Err(Some(_))));

        let glamsterdam = good_header(9, TS_PRAGUE + 10);
        assert!(c.validate_header(&with(glamsterdam.clone(), Some(9), None)).is_ok());
        assert!(matches!(refused(&with(glamsterdam.clone(), None, None)), Err(Some(_))));
        assert!(matches!(refused(&with(glamsterdam.clone(), Some(10), None)), Err(Some(_))));
        assert!(matches!(refused(&with(glamsterdam, Some(9), root)), Err(Some(_))));

        let anchored = good_header(9, TS_PRAGUE + 20);
        assert!(c.validate_header(&with(anchored.clone(), Some(9), root)).is_ok());
        assert!(c.validate_header(&with(anchored.clone(), Some(9), Some(B256::ZERO))).is_ok());
        assert!(matches!(refused(&with(anchored, Some(9), None)), Err(Some(_))));
    }

    #[test]
    fn genesis_header_is_accepted_without_consensus_fields() {
        let c = consensus();
        // No extra data, nonzero difficulty: genesis is exempt from every rule.
        let genesis = Header { number: 0, difficulty: U256::from(9), ..Default::default() };
        assert!(c.validate_header(&sealed(genesis)).is_ok());
    }

    #[test]
    fn a_well_formed_header_is_accepted_at_every_fork() {
        let c = consensus();
        for ts in [TS_LONDON, TS_SHANGHAI, TS_CANCUN, TS_PRAGUE] {
            c.validate_header(&sealed(good_header(5, ts))).unwrap_or_else(|e| panic!("ts {ts}: {e}"));
        }
        // gov5 spells the empty ommers list either way.
        let mut header = good_header(5, TS_SHANGHAI);
        header.ommers_hash = EMPTY_OMMER_ROOT_HASH;
        assert!(c.validate_header(&sealed(header)).is_ok());
        // Difficulty one is allowed as well as zero.
        let mut header = good_header(5, TS_SHANGHAI);
        header.difficulty = U256::from(1);
        assert!(c.validate_header(&sealed(header)).is_ok());
    }

    #[test]
    fn profile_violations_are_refused_as_other_errors() {
        use n42_h2_consensus::HeaderProfileError;
        let c = consensus();
        let cases: Vec<(&str, Header)> = vec![
            ("empty extra", Header { extra_data: Default::default(), ..good_header(5, TS_SHANGHAI) }),
            ("difficulty", Header { difficulty: U256::from(2), ..good_header(5, TS_SHANGHAI) }),
            ("nonce", Header { nonce: 7u64.into(), ..good_header(5, TS_SHANGHAI) }),
            ("ommers", Header { ommers_hash: B256::repeat_byte(3), ..good_header(5, TS_SHANGHAI) }),
        ];
        for (name, header) in cases {
            let err = c.validate_header(&sealed(header)).expect_err(name);
            assert!(other_err::<HeaderProfileError>(&err).is_some(), "{name}: {err:?}");
        }
        let err = c
            .validate_header(&sealed(Header { difficulty: U256::from(2), ..good_header(5, TS_SHANGHAI) }))
            .unwrap_err();
        assert!(matches!(other_err::<HeaderProfileError>(&err), Some(HeaderProfileError::Difficulty(_))));
    }

    #[test]
    fn ethereum_standalone_header_rules_still_apply() {
        let c = consensus();
        let mut header = good_header(5, TS_SHANGHAI);
        header.gas_used = header.gas_limit + 1;
        assert!(matches!(
            c.validate_header(&sealed(header)),
            Err(ConsensusError::HeaderGasUsedExceedsGasLimit { .. })
        ));
        // London is a block-number fork on mainnet: the base fee is demanded from 12,965,000.
        let mut header = good_header(13_000_000, TS_SHANGHAI);
        header.base_fee_per_gas = None;
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::BaseFeeMissing)));
    }

    #[test]
    fn withdrawals_root_presence_follows_shanghai() {
        let c = consensus();
        let mut header = good_header(5, TS_SHANGHAI);
        header.withdrawals_root = None;
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::WithdrawalsRootMissing)));
        let mut header = good_header(5, TS_LONDON);
        header.withdrawals_root = Some(EMPTY_ROOT_HASH);
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::WithdrawalsRootUnexpected)));
    }

    #[test]
    fn blob_fields_follow_cancun() {
        let c = consensus();
        let mut header = good_header(5, TS_SHANGHAI);
        header.blob_gas_used = Some(0);
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::BlobGasUsedUnexpected)));
        let mut header = good_header(5, TS_SHANGHAI);
        header.excess_blob_gas = Some(0);
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::ExcessBlobGasUnexpected)));
        let mut header = good_header(5, TS_SHANGHAI);
        header.parent_beacon_block_root = Some(B256::ZERO);
        assert!(matches!(
            c.validate_header(&sealed(header)),
            Err(ConsensusError::ParentBeaconBlockRootUnexpected)
        ));
        // Past Cancun the standalone 4844 check demands the blob fields.
        let mut header = good_header(5, TS_CANCUN);
        header.blob_gas_used = None;
        assert!(c.validate_header(&sealed(header)).is_err());
    }

    #[test]
    fn requests_hash_presence_follows_prague() {
        let c = consensus();
        let mut header = good_header(5, TS_PRAGUE);
        header.requests_hash = None;
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::RequestsHashMissing)));
        let mut header = good_header(5, TS_CANCUN);
        header.requests_hash = Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH);
        assert!(matches!(c.validate_header(&sealed(header)), Err(ConsensusError::RequestsHashUnexpected)));
    }

    fn parent_and_child() -> (N42Sealed, Header) {
        let parent = sealed(good_header(5, TS_SHANGHAI));
        let mut child = good_header(6, TS_SHANGHAI + 3);
        child.parent_hash = parent.hash();
        // The parent used none of its gas, so the base fee falls by 1/8.
        child.base_fee_per_gas = Some(875);
        (parent, child)
    }

    #[test]
    fn a_child_that_follows_its_parent_is_accepted() {
        let (parent, child) = parent_and_child();
        assert!(consensus().validate_header_against_parent(&sealed(child), &parent).is_ok());
    }

    #[test]
    fn linkage_errors_are_the_ethereum_ones() {
        let c = consensus();
        let (parent, child) = parent_and_child();
        let mut bad = child.clone();
        bad.parent_hash = B256::repeat_byte(9);
        assert!(matches!(
            c.validate_header_against_parent(&sealed(bad), &parent),
            Err(ConsensusError::ParentHashMismatch(_))
        ));
        let mut bad = child.clone();
        bad.number = 9;
        assert!(matches!(
            c.validate_header_against_parent(&sealed(bad), &parent),
            Err(ConsensusError::ParentBlockNumberMismatch { .. })
        ));
        let mut bad = child.clone();
        bad.timestamp = parent.timestamp;
        assert!(matches!(
            c.validate_header_against_parent(&sealed(bad), &parent),
            Err(ConsensusError::TimestampIsInPast { .. })
        ));
        let mut bad = child;
        bad.gas_limit = parent.gas_limit * 2;
        assert!(matches!(
            c.validate_header_against_parent(&sealed(bad), &parent),
            Err(ConsensusError::GasLimitInvalidIncrease { .. })
        ));
    }

    fn profile1_consensus() -> HotStuffConsensus<n42_header::N42ChainSpec> {
        consensus().with_header_rules(HeaderRules::profile1(30_000_000, n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES, None))
    }

    /// B4 / O7 on the execution layer: reth's `validate_against_parent_timestamp`
    /// refuses a child with its parent's timestamp (`linkage_errors_are_the_ethereum_ones`);
    /// a profile-1 chain accepts it and still refuses an earlier one.
    #[test]
    fn b4_profile1_accepts_equal_timestamps_and_refuses_earlier() {
        let c = profile1_consensus();
        let (parent, mut child) = parent_and_child();
        child.timestamp = parent.timestamp;
        child.base_fee_per_gas = Some(n42_h2_consensus::profile1_base_fee(parent.header()));
        c.validate_header_against_parent(&sealed(child.clone()), &parent).expect("equal timestamps");
        assert!(matches!(
            consensus().validate_header_against_parent(&sealed(child.clone()), &parent),
            Err(ConsensusError::TimestampIsInPast { .. })
        ));
        let mut early = child.clone();
        early.timestamp = parent.timestamp - 1;
        let err = c.validate_header_against_parent(&sealed(early), &parent).unwrap_err();
        assert!(other_err::<n42_h2_consensus::Profile1Error>(&err).is_some(), "{err}");
        // A23 on the parent rules: a limit step Ethereum would allow is not
        // the constant (refused standalone by `validate_header`), and B14.
        let mut fee = child;
        fee.base_fee_per_gas = Some(1);
        let err = c.validate_header_against_parent(&sealed(fee), &parent).unwrap_err();
        assert!(err.to_string().contains("B14"), "{err}");
    }

    /// B3 and B8 on the execution layer: the empty-list ommers hash passes
    /// today's rules and not profile 1's; the empty trie root as the requests
    /// hash (AM3's value, superseded by AM24) is refused by profile 1 at
    /// block 1, which carries the genesis's requests hash (AM25: a deferred
    /// field; later headers are checked against the parent's execution).
    #[test]
    fn b3_b8_profile1_refuses_what_the_default_accepts() {
        let mut ommers = good_header(5, TS_PRAGUE);
        ommers.ommers_hash = EMPTY_OMMER_ROOT_HASH;
        consensus().validate_header(&sealed(ommers.clone())).expect("today: either ommers spelling");
        let err = profile1_consensus().validate_header(&sealed(ommers)).unwrap_err();
        assert!(err.to_string().contains("B3"), "{err}");
        let mut requests = good_header(1, TS_PRAGUE);
        requests.requests_hash = Some(alloy_consensus::EMPTY_ROOT_HASH);
        let err = profile1_consensus().validate_header(&sealed(requests)).unwrap_err();
        assert!(err.to_string().starts_with("B8") || err.to_string().contains("B8"), "{err}");
    }

    /// gov5's V1 test genesis (`h2-consensus/testdata/profile1/genesis_8s.json`)
    /// loads to gov5's genesis header, field by field and by hash, and its
    /// header rules are profile 1's.
    #[test]
    fn v1_profile1_genesis_hash_is_gov5s() {
        let genesis: alloy_genesis::Genesis =
            serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/genesis_8s.json")).expect("parses");
        let v1: serde_json::Value =
            serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/header_profile_v1.json")).expect("parses");
        let gov5_rlp = alloy_primitives::hex::decode(v1["genesis"]["rlp"].as_str().unwrap()).unwrap();
        let gov5: n42_header::N42Header = alloy_rlp::Decodable::decode(&mut gov5_rlp.as_slice()).expect("gov5 genesis decodes");
        let spec = n42_header::N42ChainSpec::from(Arc::new(ChainSpec::from(genesis.clone())));
        let ours = spec.sealed_genesis_header();
        let mut differs = Vec::new();
        for (name, a, b) in [
            ("ommers", format!("{:?}", ours.ommers_hash), format!("{:?}", gov5.ommers_hash)),
            ("state_root", format!("{:?}", ours.state_root), format!("{:?}", gov5.state_root)),
            ("tx_root", format!("{:?}", ours.transactions_root), format!("{:?}", gov5.transactions_root)),
            ("receipts_root", format!("{:?}", ours.receipts_root), format!("{:?}", gov5.receipts_root)),
            ("withdrawals_root", format!("{:?}", ours.withdrawals_root), format!("{:?}", gov5.withdrawals_root)),
            ("requests_hash", format!("{:?}", ours.requests_hash), format!("{:?}", gov5.requests_hash)),
            ("bal_hash", format!("{:?}", ours.block_access_list_hash), format!("{:?}", gov5.block_access_list_hash)),
            ("slot_number", format!("{:?}", ours.slot_number), format!("{:?}", gov5.slot_number)),
            ("registry_root", format!("{:?}", ours.mobile_registry_root), format!("{:?}", gov5.mobile_registry_root)),
            ("base_fee", format!("{:?}", ours.base_fee_per_gas), format!("{:?}", gov5.base_fee_per_gas)),
            ("blob", format!("{:?}/{:?}", ours.blob_gas_used, ours.excess_blob_gas), format!("{:?}/{:?}", gov5.blob_gas_used, gov5.excess_blob_gas)),
            ("beacon_root", format!("{:?}", ours.parent_beacon_block_root), format!("{:?}", gov5.parent_beacon_block_root)),
            ("extra", format!("{:?}", ours.extra_data), format!("{:?}", gov5.extra_data)),
        ] {
            if a != b {
                differs.push(format!("{name}: ours {a} gov5 {b}"));
            }
        }
        assert!(differs.is_empty(), "genesis fields differ:\n{}", differs.join("\n"));
        assert_eq!(alloy_rlp::encode(ours.header()), gov5_rlp, "genesis RLP");
        let gov5_hash: B256 = "0x188e9d930cfd43317416b0f65e8f98240ae686407ba806b854e98428c3b490dc".parse().unwrap();
        assert_eq!(ours.hash(), gov5_hash, "our genesis hash");
        assert_eq!(spec.inner().genesis_hash(), gov5_hash, "the Ethereum view names the same hash");
        let rules = chain_header_rules(&spec);
        n42_h2_consensus::validate_profile1_genesis_header(ours.header(), &rules).expect("a profile-1 genesis");
        assert!(rules.is_profile1());
        assert_eq!(rules.chain.map(|c| (c.chain_id, c.genesis_hash)), Some((1144, gov5_hash)));
        assert_eq!(rules.gas_limit, 480_000_000);
        assert_eq!(rules.proposers.as_ref().map(|p| p.validators.len()), Some(4));
    }

    fn deferred_consensus() -> HotStuffConsensus<n42_header::N42ChainSpec> {
        HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(Arc::new(ChainSpecBuilder::mainnet().genesis(deferred_genesis()).build()))))
            .expect("the genesis committee pool builds")
    }

    /// Execution stands at `parent` while 300 blocks are committed ahead of it
    /// and 300 results nobody reads are filed: the child is still checked.
    #[test]
    fn a_child_of_the_applied_head_is_checked_after_300_commits_ahead_of_it() {
        if !in_a_process_of_its_own(module_path!(), "a_child_of_the_applied_head_is_checked_after_300_commits_ahead_of_it") {
            return;
        }
        let c = deferred_consensus();
        let mut parent_header = good_header(710, TS_SHANGHAI);
        parent_header.state_root = B256::repeat_byte(0xD8);
        let parent = sealed(parent_header);
        let expected = fields(0x48);
        let mut child = good_header(711, TS_SHANGHAI + 3);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);
        child.state_root = expected.state_root;
        child.receipts_root = expected.receipts_root;
        child.gas_used = expected.gas_used;
        crate::executed_fields::remember(parent.hash(), expected);
        crate::executed_fields::set_applied_head(parent.hash());
        for n in 0..300u64 {
            crate::executed_fields::set_last_committed(711 + n, alloy_primitives::keccak256(n.to_be_bytes()));
            crate::executed_fields::remember(alloy_primitives::keccak256((1_000 + n).to_be_bytes()), fields(1));
        }
        c.validate_header_against_parent(&sealed(child.clone()), &parent).expect("the applied head's child has a verdict");
        child.state_root = B256::repeat_byte(0xD9);
        let err = c.validate_header_against_parent(&sealed(child), &parent).unwrap_err();
        assert!(!c.is_transient_error(&err), "a wrong child is refused for good: {err}");
    }

    /// 300 children of one parent are checked and their results filed, more
    /// than the registry holds: every one of them has a verdict, for each
    /// check reads the parent's result and so keeps it.
    #[test]
    fn a_child_is_accepted_after_256_siblings_were_filed() {
        if !in_a_process_of_its_own(module_path!(), "a_child_is_accepted_after_256_siblings_were_filed") {
            return;
        }
        let c = deferred_consensus();
        let mut parent_header = good_header(700, TS_SHANGHAI);
        parent_header.state_root = B256::repeat_byte(0xD7);
        let parent = sealed(parent_header);
        let expected = fields(0x47);
        let mut child = good_header(701, TS_SHANGHAI + 3);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);
        child.state_root = expected.state_root;
        child.receipts_root = expected.receipts_root;
        child.gas_used = expected.gas_used;
        crate::executed_fields::remember(parent.hash(), expected);
        for n in 0..=300u64 {
            let mut sibling = child.clone();
            sibling.extra_data = alloy_primitives::keccak256(n.to_be_bytes()).to_vec().into();
            let sibling = sealed(sibling);
            if let Err(err) = c.validate_header_against_parent(&sibling, &parent) {
                panic!("sibling {n}: transient {}: {err}", c.is_transient_error(&err));
            }
            crate::executed_fields::remember(sibling.hash(), fields((n % 200) as u8));
        }
    }

    #[test]
    fn deferred_execution_demands_the_parents_result() {
        let c = deferred_consensus();
        let mut parent_header = good_header(500, TS_SHANGHAI);
        parent_header.state_root = B256::repeat_byte(0xD1);
        let parent = sealed(parent_header);
        let mut child = good_header(501, TS_SHANGHAI + 3);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);

        // Parent's execution is not known here yet.
        let err = c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap_err();
        assert!(matches!(
            other_err::<DeferredExecutionError>(&err),
            Some(DeferredExecutionError::ParentUnknown(h)) if *h == parent.hash()
        ));

        // Known, header carries something else.
        crate::executed_fields::remember(parent.hash(), fields(0x40));
        let err = c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap_err();
        assert!(matches!(other_err::<DeferredExecutionError>(&err), Some(DeferredExecutionError::Mismatch { .. })));

        // Header repeats the parent's result.
        let expected = fields(0x40);
        child.state_root = expected.state_root;
        child.receipts_root = expected.receipts_root;
        child.gas_used = expected.gas_used;
        assert!(c.validate_header_against_parent(&sealed(child), &parent).is_ok());
    }

    /// Audit 2026-10 round 3 (R3-C1): under deferred execution a header's
    /// gas used is its parent's execution, bounded by the parent's limit, not
    /// its own -- gov5 checks it so (`adapter.go`, "the limit may step
    /// between the two"). A full parent followed by a child whose limit
    /// stepped down was refused here and accepted by gov5.
    #[test]
    fn under_deferred_execution_gas_used_is_bounded_by_the_parents_limit() {
        let c = deferred_consensus();
        let parent = sealed(good_header(600, TS_SHANGHAI));
        let mut child = good_header(601, TS_SHANGHAI + 3);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);
        // The largest step down the ramp allows (strictly under 1/1024).
        child.gas_limit = parent.gas_limit - (parent.gas_limit / 1024 - 1);
        let full = crate::executed_fields::ExecutedFields { gas_used: parent.gas_limit, ..fields(0x60) };
        crate::executed_fields::remember(parent.hash(), full);
        child.state_root = full.state_root;
        child.receipts_root = full.receipts_root;
        child.gas_used = full.gas_used;
        assert!(child.gas_used > child.gas_limit);
        assert!(c.validate_header(&sealed(child.clone())).is_ok(), "the standalone rule leaves gas used to the parent");
        assert!(c.validate_header_against_parent(&sealed(child.clone()), &parent).is_ok());

        // Past the parent's own limit is still refused.
        let mut over = parent.header().inner.clone();
        over.number = 602;
        let over_parent = sealed(over);
        let past = crate::executed_fields::ExecutedFields { gas_used: over_parent.gas_limit + 1, ..fields(0x61) };
        crate::executed_fields::remember(over_parent.hash(), past);
        child.parent_hash = over_parent.hash();
        child.number = 603;
        child.state_root = past.state_root;
        child.receipts_root = past.receipts_root;
        child.gas_used = past.gas_used;
        assert!(matches!(
            c.validate_header_against_parent(&sealed(child.clone()), &over_parent),
            Err(ConsensusError::HeaderGasUsedExceedsGasLimit { .. })
        ));
        // Without deferred execution the header's own limit is the bound.
        let mut plain = good_header(5, TS_SHANGHAI);
        plain.gas_used = plain.gas_limit + 1;
        assert!(matches!(
            consensus().validate_header(&sealed(plain)),
            Err(ConsensusError::HeaderGasUsedExceedsGasLimit { .. })
        ));
    }

    #[test]
    fn deferred_execution_after_genesis_parent_repeats_its_header() {
        let c = deferred_consensus();
        let parent = sealed(Header {
            number: 0,
            timestamp: TS_SHANGHAI,
            gas_limit: 30_000_000,
            state_root: B256::repeat_byte(0xE1),
            base_fee_per_gas: Some(1_000),
            ..Default::default()
        });
        let mut child = good_header(1, TS_SHANGHAI + 3);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);
        // The child's state root is not the genesis state root.
        assert!(c.validate_header_against_parent(&sealed(child.clone()), &parent).is_err());
        child.state_root = parent.state_root;
        assert!(c.validate_header_against_parent(&sealed(child), &parent).is_ok());
    }

    #[test]
    fn a_committee_chain_links_the_parent_beacon_root_to_the_parents_evidence() {
        let genesis: alloy_genesis::Genesis =
            serde_json::from_str(include_str!("../../../chainspec/res/genesis/n42_devnet.json")).unwrap();
        let c = HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(Arc::new(ChainSpec::from(genesis)))))
            .expect("the genesis committee pool builds");
        let pool = c.committee_pool().expect("the devnet genesis names a committee pool");

        let mut parent_header = good_header(7, 1_000);
        parent_header.receipts_root = B256::repeat_byte(0x55);
        let parent = sealed(parent_header);
        let expected = pool.parent_beacon_root(parent.number, &parent.hash(), &parent.receipts_root).unwrap();
        assert_ne!(expected, B256::ZERO);

        let mut child = good_header(8, 1_003);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);
        child.blob_gas_used = Some(0);
        child.excess_blob_gas = Some(0);
        child.requests_hash = Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH);
        child.withdrawals_root = Some(EMPTY_ROOT_HASH);
        child.parent_beacon_block_root = Some(expected);
        c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap();

        child.parent_beacon_block_root = Some(B256::repeat_byte(0x66));
        let err = c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap_err();
        let link = other_err::<CommitteeLinkError>(&err).expect("a committee link error");
        assert_eq!(link.expected, expected);
        assert_eq!(link.got, B256::repeat_byte(0x66));

        // A missing root reads as zero, which is not the evidence either.
        child.parent_beacon_block_root = None;
        let err = c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap_err();
        assert_eq!(other_err::<CommitteeLinkError>(&err).unwrap().got, B256::ZERO);

        // A link computed ahead (a committed run's prefetch) gives the same
        // verdicts: the right root passes, a wrong one is still refused with
        // the same expected root.
        let parents = [(parent.number, parent.hash(), parent.receipts_root)];
        c.prefetch_committee_links(&parents);
        child.parent_beacon_block_root = Some(expected);
        c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap();
        c.prefetch_committee_links(&parents);
        child.parent_beacon_block_root = Some(B256::repeat_byte(0x66));
        let err = c.validate_header_against_parent(&sealed(child), &parent).unwrap_err();
        assert_eq!(other_err::<CommitteeLinkError>(&err).unwrap().expected, expected);
    }

    /// The catch-up import's lean rules (no header signatures) keep the
    /// pool: a wrong parent beacon root is still a committee link error.
    #[test]
    fn the_lean_rules_keep_the_committee_link() {
        let genesis: alloy_genesis::Genesis =
            serde_json::from_str(include_str!("../../../chainspec/res/genesis/n42_devnet.json")).unwrap();
        let full = HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(Arc::new(ChainSpec::from(genesis)))))
            .expect("the genesis committee pool builds");
        let c = full.without_header_signatures();
        let pool = c.committee_pool().expect("the lean rules keep the pool");
        let mut parent_header = good_header(7, 1_000);
        parent_header.receipts_root = B256::repeat_byte(0x55);
        let parent = sealed(parent_header);
        let expected = pool.parent_beacon_root(parent.number, &parent.hash(), &parent.receipts_root).unwrap();
        let mut child = good_header(8, 1_003);
        child.parent_hash = parent.hash();
        child.base_fee_per_gas = Some(875);
        child.blob_gas_used = Some(0);
        child.excess_blob_gas = Some(0);
        child.requests_hash = Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH);
        child.withdrawals_root = Some(EMPTY_ROOT_HASH);
        child.parent_beacon_block_root = Some(B256::repeat_byte(0x66));
        let err = c.validate_header_against_parent(&sealed(child.clone()), &parent).unwrap_err();
        assert_eq!(other_err::<CommitteeLinkError>(&err).expect("a committee link error").expected, expected);
        child.parent_beacon_block_root = Some(expected);
        c.validate_header_against_parent(&sealed(child), &parent).unwrap();
    }

    /// gov5's profile-1 V1 genesis with its `hotstuff.committeePool`
    /// replaced by `pool` (`None` removes it).
    fn profile1_genesis_with_pool(pool: Option<serde_json::Value>) -> alloy_genesis::Genesis {
        let mut raw: serde_json::Value =
            serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/genesis_8s.json")).expect("parses");
        let hotstuff = raw["config"]["hotstuff"].as_object_mut().expect("a hotstuff block");
        match pool {
            Some(pool) => hotstuff.insert("committeePool".into(), pool),
            None => hotstuff.remove("committeePool"),
        };
        serde_json::from_value(raw).expect("a genesis")
    }

    fn hotstuff_consensus_for(
        genesis: alloy_genesis::Genesis,
    ) -> Result<HotStuffConsensus<n42_header::N42ChainSpec>, CommitteePoolSetupError> {
        HotStuffConsensus::new(Arc::new(n42_header::N42ChainSpec::from(Arc::new(ChainSpec::from(genesis)))))
    }

    const SEED: &str = "0x0101010101010101010101010101010101010101010101010101010101010101";

    /// A19: on a profile-1 genesis a committee pool that cannot be built --
    /// or none at all -- refuses the consensus, naming the cause; it never
    /// runs on without the parent beacon root's link.
    #[test]
    fn profile1_refuses_a_committee_pool_that_cannot_be_built() {
        let cases = [
            (Some(serde_json::json!({"seedHex": SEED, "poolSize": 8, "committeeSize": 9})), "committee"),
            (Some(serde_json::json!({"seedHex": SEED, "poolSize": 0, "committeeSize": 0})), "committee"),
            (Some(serde_json::json!({"seedHex": "0x1234", "poolSize": 64, "committeeSize": 8})), "seedHex"),
        ];
        for (pool, cause) in cases {
            let genesis = profile1_genesis_with_pool(pool.clone());
            assert!(reth_chainspec::qmdb::is_profile1(&genesis));
            let err = hotstuff_consensus_for(genesis).expect_err("a pool that cannot be built is refused");
            assert!(matches!(err, CommitteePoolSetupError::Build(_)), "{pool:?}: {err:?}");
            assert!(err.to_string().contains(cause), "{pool:?}: {err}");
        }
        let err = hotstuff_consensus_for(profile1_genesis_with_pool(None)).expect_err("A19: the pool is mandatory");
        assert!(matches!(err, CommitteePoolSetupError::MissingOnProfile1), "{err:?}");
    }

    /// A profile-1 pool that builds is in force, in the lean rules too.
    #[test]
    fn profile1_with_a_buildable_pool_keeps_it() {
        let genesis =
            profile1_genesis_with_pool(Some(serde_json::json!({"seedHex": SEED, "poolSize": 64, "committeeSize": 8})));
        let c = hotstuff_consensus_for(genesis).expect("a pool that builds");
        assert_eq!(c.committee_pool().expect("the pool").config().pool_size, 64);
        assert!(c.without_header_signatures().committee_pool().is_some());
    }

    /// Off profile 1: an enabled pool that cannot be built is refused too; a
    /// chain without a pool, or with a disabled one, runs as before.
    #[test]
    fn off_profile1_only_an_enabled_pool_is_required() {
        let with_pool = |pool: serde_json::Value| {
            let mut raw: serde_json::Value =
                serde_json::from_str(include_str!("../../../chainspec/res/genesis/n42_devnet.json")).unwrap();
            raw["config"]["hotstuff"]["committeePool"] = pool;
            let genesis: alloy_genesis::Genesis = serde_json::from_value(raw).unwrap();
            assert!(!reth_chainspec::qmdb::is_profile1(&genesis));
            genesis
        };
        let err = hotstuff_consensus_for(with_pool(
            serde_json::json!({"enabled": true, "seedHex": SEED, "poolSize": 4, "committeeSize": 8}),
        ))
        .expect_err("an enabled pool that cannot be built is refused");
        assert!(matches!(err, CommitteePoolSetupError::Build(_)), "{err:?}");
        let c = hotstuff_consensus_for(with_pool(
            serde_json::json!({"enabled": false, "seedHex": "0x12", "poolSize": 4, "committeeSize": 8}),
        ))
        .expect("a disabled pool is no pool");
        assert!(c.committee_pool().is_none());
        // No hotstuff block at all (mainnet): no pool, no refusal.
        assert!(consensus().committee_pool().is_none());
        assert!(!genesis_declares_committee_pool(&MAINNET.genesis));

        // An enabled pool in a hotstuff block that does not read: declared,
        // so the start is refused rather than run without the link.
        let mut raw: serde_json::Value =
            serde_json::from_str(include_str!("../../../chainspec/res/genesis/n42_devnet.json")).unwrap();
        raw["config"]["hotstuff"]["validators"] = serde_json::json!("not a list");
        let genesis: alloy_genesis::Genesis = serde_json::from_value(raw).unwrap();
        assert!(genesis_declares_committee_pool(&genesis));
        let err = genesis_committee_pool(&genesis).expect_err("declared but unreadable");
        assert!(matches!(err, CommitteePoolSetupError::Config(_)), "{err:?}");
    }

    fn block_of(header: Header, body: EthBlockBody) -> SealedBlock<EthBlock> {
        SealedBlock::seal_slow(EthBlock { header: header.into(), body })
    }

    fn empty_body() -> EthBlockBody {
        EthBlockBody { transactions: vec![], ommers: vec![], withdrawals: None }
    }

    #[test]
    fn body_ommers_are_checked_against_either_spelling_of_none() {
        let c = consensus();
        let body = empty_body();
        let mut header = good_header(5, TS_LONDON);
        // Zero and the empty-list hash both mean "none".
        assert!(c.validate_body_against_header(&body, &sealed(header.clone())).is_ok());
        header.ommers_hash = EMPTY_OMMER_ROOT_HASH;
        assert!(c.validate_body_against_header(&body, &sealed(header.clone())).is_ok());
        // Any other claim is refused.
        header.ommers_hash = B256::repeat_byte(4);
        assert!(matches!(
            c.validate_body_against_header(&body, &sealed(header.clone())),
            Err(ConsensusError::BodyOmmersHashDiff(_))
        ));
        // A body that brings ommers under a zero hash is lying.
        header.ommers_hash = B256::ZERO;
        let with_ommers = EthBlockBody { ommers: vec![Default::default()], ..empty_body() };
        assert!(matches!(
            c.validate_body_against_header(&with_ommers, &sealed(header)),
            Err(ConsensusError::BodyOmmersHashDiff(_))
        ));
    }

    #[test]
    fn body_transactions_root_must_match() {
        let c = consensus();
        let mut header = good_header(5, TS_LONDON);
        header.transactions_root = B256::repeat_byte(8);
        assert!(matches!(
            c.validate_body_against_header(&empty_body(), &sealed(header)),
            Err(ConsensusError::BodyTransactionRootDiff(_))
        ));
    }

    fn withdrawal(index: u64, amount: u64) -> Withdrawal {
        Withdrawal { index, validator_index: 0, address: Address::repeat_byte(index as u8 + 1), amount }
    }

    #[test]
    fn body_withdrawals_accept_the_trie_root_or_gov5s_rewards_root() {
        let c = consensus();
        let list = vec![withdrawal(0, 5), withdrawal(1, 7)];
        let body = EthBlockBody { withdrawals: Some(Withdrawals::new(list.clone())), ..empty_body() };
        let trie_root = body.calculate_withdrawals_root().unwrap();
        let gov5_root = gov5_rewards_root(withdrawals_to_rewards(&list));
        assert_ne!(trie_root, gov5_root);

        let mut header = good_header(5, TS_SHANGHAI);
        header.withdrawals_root = Some(trie_root);
        assert!(c.validate_body_against_header(&body, &sealed(header.clone())).is_ok());
        header.withdrawals_root = Some(gov5_root);
        assert!(c.validate_body_against_header(&body, &sealed(header.clone())).is_ok());
        header.withdrawals_root = Some(B256::repeat_byte(0x99));
        assert!(matches!(
            c.validate_body_against_header(&body, &sealed(header)),
            Err(ConsensusError::BodyWithdrawalsRootDiff(_))
        ));
    }

    #[test]
    fn body_withdrawals_presence_must_agree_with_the_header() {
        let c = consensus();
        let header = good_header(5, TS_SHANGHAI);
        assert!(matches!(
            c.validate_body_against_header(&empty_body(), &sealed(header)),
            Err(ConsensusError::BodyWithdrawalsMissing)
        ));
        let mut header = good_header(5, TS_LONDON);
        header.withdrawals_root = None;
        let body = EthBlockBody { withdrawals: Some(Withdrawals::new(vec![])), ..empty_body() };
        assert!(matches!(
            c.validate_body_against_header(&body, &sealed(header)),
            Err(ConsensusError::WithdrawalsRootUnexpected)
        ));
    }

    #[test]
    fn pre_execution_requires_withdrawals_after_shanghai_and_checks_cancun_gas() {
        let c = consensus();
        let good_body = EthBlockBody { withdrawals: Some(Withdrawals::new(vec![])), ..empty_body() };
        // Withdrawals root None, body None: the body check passes, Shanghai's rule fires.
        let mut header = good_header(5, TS_SHANGHAI);
        header.withdrawals_root = None;
        assert!(matches!(
            c.validate_block_pre_execution(&block_of(header, empty_body())),
            Err(ConsensusError::BodyWithdrawalsMissing)
        ));
        assert!(c.validate_block_pre_execution(&block_of(good_header(5, TS_SHANGHAI), good_body.clone())).is_ok());
        assert!(c.validate_block_pre_execution(&block_of(good_header(5, TS_CANCUN), good_body.clone())).is_ok());
        // Cancun: the header's blob gas must be what the (empty) body consumes.
        let mut header = good_header(5, TS_CANCUN);
        header.blob_gas_used = Some(131_072);
        assert!(c.validate_block_pre_execution(&block_of(header, good_body)).is_err());
    }

    #[test]
    fn a_known_transaction_root_replaces_the_computed_one_for_one_call_only() {
        let c = consensus();
        let known = B256::repeat_byte(0x2A);
        let mut header = good_header(5, TS_LONDON);
        header.transactions_root = known;
        let block = block_of(header, empty_body());
        // The empty body's real root is the empty trie; only the passed root matches.
        assert!(c.validate_block_pre_execution_with_tx_root(&block, Some(known)).is_ok());
        // The thread-local is cleared afterwards.
        assert!(matches!(
            c.validate_block_pre_execution(&block),
            Err(ConsensusError::BodyTransactionRootDiff(_))
        ));
        // A passed root that disagrees with the header is refused.
        assert!(matches!(
            c.validate_block_pre_execution_with_tx_root(&block, Some(B256::repeat_byte(1))),
            Err(ConsensusError::BodyTransactionRootDiff(_))
        ));
        // None falls back to computing it.
        assert!(c.validate_block_pre_execution_with_tx_root(&block, None).is_err());
    }

    /// EIP-7934 (Osaka's 8 MiB RLP block bound) is not a rule of a native
    /// chain: gov5 applies it only in its Engine API `newPayload` handlers,
    /// never on HotStuff import, and the fleet7 bench chain seals blocks of
    /// 20 MB and more with `osakaTime` 0. What bounds a native block's bytes
    /// is the gossip size cap (`N42_MAX_GOSSIP_MB`, `n42_h2_net::max_gossip_size`)
    /// and the gas limit (`docs/PROTOCOL_CONFORMANCE_2026_11.md`, item 1).
    /// This pins it: a block past the bound passes the pre-execution checks.
    #[test]
    fn a_block_past_the_eip7934_bound_is_not_refused_on_a_native_chain() {
        use alloy_consensus::{Signed, TxEip1559};
        use alloy_primitives::{Signature, TxKind};
        use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;
        let c = consensus();
        assert!(c.chain_spec().is_osaka_active_at_timestamp(TS_PRAGUE), "the block is an Osaka block");
        // One transaction carrying 9 MiB of calldata.
        let tx = TxEip1559 {
            chain_id: 1,
            gas_limit: 30_000_000,
            to: TxKind::Call(Address::repeat_byte(1)),
            input: vec![0x42; 9 << 20].into(),
            ..Default::default()
        };
        let signed = Signed::new_unchecked(tx, Signature::test_signature(), B256::ZERO);
        let envelope = n42_tx_types::N42TxEnvelope::Eth(signed.into());
        let body = EthBlockBody { transactions: vec![envelope], ommers: vec![], withdrawals: Some(Withdrawals::new(vec![])) };
        let mut header = good_header(5, TS_PRAGUE);
        header.transactions_root = body.calculate_tx_root();
        let block = block_of(header, body);
        let size = block.rlp_length();
        assert!(size > MAX_RLP_BLOCK_SIZE, "{size} bytes, the bound is {MAX_RLP_BLOCK_SIZE}");
        assert!(c.validate_block_pre_execution(&block).is_ok());
    }

    #[test]
    fn prepare_and_seal_leave_the_view_and_seal_to_the_validator() {
        let c = consensus();
        let parent = sealed(good_header(9, TS_SHANGHAI));
        let mut header = c.prepare(&n42_header::seal_to_alloy(&parent)).unwrap();
        assert_eq!(header.number, 10);
        let before = header.clone();
        c.seal(&mut header).unwrap();
        assert_eq!(header, before);
    }

    #[test]
    fn the_signer_key_is_kept_for_information_and_never_the_beneficiary() {
        let c = consensus();
        assert_eq!(c.get_eth_signer_address().unwrap(), None);
        let key = format!("0x{}", "01".repeat(32));
        c.set_eth_signer_by_key(Some(key.clone())).unwrap();
        let address = c.get_eth_signer_address().unwrap().expect("configured");
        let expected = key.parse::<alloy_signer_local::PrivateKeySigner>().unwrap().address();
        assert_eq!(address, expected);
        // The block's beneficiary never comes from the local key.
        assert_eq!(c.get_signer_address().unwrap(), None);
        c.set_eth_signer_by_key(None).unwrap();
        assert_eq!(c.get_eth_signer_address().unwrap(), None);
    }

    #[test]
    fn a_malformed_signer_key_is_refused_and_leaves_the_old_one() {
        let c = consensus();
        c.set_signer_key(Some(format!("0x{}", "02".repeat(32)))).unwrap();
        let before = c.get_eth_signer_address().unwrap();
        assert!(before.is_some());
        assert!(matches!(c.set_signer_key(Some("nonsense".into())), Err(AposError::InvalidSignerKey(_))));
        let err = c.set_eth_signer_by_key(Some("nonsense".into())).unwrap_err();
        assert!(other_err::<AposError>(&err).is_some());
        assert_eq!(c.get_eth_signer_address().unwrap(), before);
    }

    // ---- post-execution ----

    use alloy_eips::eip7685::Requests;

    fn recovered(header: Header) -> RecoveredBlock<EthBlock> {
        RecoveredBlock::new_unhashed(EthBlock { header: header.into(), body: empty_body() }, vec![])
    }

    fn result_of(receipts: Vec<Receipt>, gas_used: u64) -> BlockExecutionResult<Receipt> {
        BlockExecutionResult { receipts, requests: Requests::default(), gas_used, blob_gas_used: 0 }
    }

    fn log_receipt(gas: u64) -> Receipt {
        Receipt {
            success: true,
            cumulative_gas_used: gas,
            logs: vec![Log::new_unchecked(Address::repeat_byte(7), vec![B256::repeat_byte(1)], Default::default())],
            ..Default::default()
        }
    }

    /// A header whose execution fields match `receipts`.
    fn header_for(receipts: &[Receipt], number: u64, ts: u64) -> Header {
        let (root, bloom) = gov5_receipt_root_bloom(receipts);
        let gas = receipts.last().map_or(0, |r| r.cumulative_gas_used);
        Header { receipts_root: root, logs_bloom: bloom, gas_used: gas, ..good_header(number, ts) }
    }

    #[test]
    fn post_execution_accepts_a_matching_result() {
        let c = consensus();
        let receipts = vec![log_receipt(21_000)];
        let block = recovered(header_for(&receipts, 5, TS_SHANGHAI));
        assert!(c.validate_block_post_execution(&block, &result_of(receipts, 21_000), None, None).is_ok());
        // An empty block commits to gov5's nil hash.
        let block = recovered(header_for(&[], 5, TS_SHANGHAI));
        assert!(c.validate_block_post_execution(&block, &result_of(vec![], 0), None, None).is_ok());
    }

    #[test]
    fn post_execution_refuses_each_mismatch_with_its_own_error() {
        let c = consensus();
        let receipts = vec![log_receipt(21_000)];
        let good = header_for(&receipts, 5, TS_SHANGHAI);

        let block = recovered(good.clone());
        assert!(matches!(
            c.validate_block_post_execution(&block, &result_of(receipts.clone(), 22_000), None, None),
            Err(ConsensusError::BlockGasUsed { .. })
        ));
        let block = recovered(Header { receipts_root: B256::repeat_byte(1), ..good.clone() });
        assert!(matches!(
            c.validate_block_post_execution(&block, &result_of(receipts.clone(), 21_000), None, None),
            Err(ConsensusError::BodyReceiptRootDiff(_))
        ));
        let block = recovered(Header { logs_bloom: Default::default(), ..good });
        assert!(matches!(
            c.validate_block_post_execution(&block, &result_of(receipts, 21_000), None, None),
            Err(ConsensusError::BodyBloomLogDiff(_))
        ));
    }

    /// EIP-8037 on a native chain past `glamsterdamTime`: the header's gas used
    /// is the executor's max(regular, state) and sits below the last receipt's
    /// cumulative gas (gov5's fixture block: 749,700 against 994,536). The
    /// check compares the header with the execution result, never with the
    /// receipts, so such a block is accepted with reth's Amsterdam off.
    #[test]
    fn post_execution_takes_the_header_gas_from_the_result_not_the_receipts() {
        let c = consensus();
        let receipts = vec![log_receipt(994_536)];
        let header = Header { gas_used: 749_700, ..header_for(&receipts, 5, TS_SHANGHAI) };
        let block = recovered(header);
        assert!(c.validate_block_post_execution(&block, &result_of(receipts.clone(), 749_700), None, None).is_ok());
        assert!(matches!(
            c.validate_block_post_execution(&block, &result_of(receipts, 994_536), None, None),
            Err(ConsensusError::BlockGasUsed { .. })
        ));
    }

    #[test]
    fn post_execution_holds_requests_to_the_eip_after_prague() {
        let c = consensus();
        let empty = result_of(vec![], 0);
        let mut header = header_for(&[], 5, TS_PRAGUE);
        // Both spellings of "no requests" are accepted.
        assert!(c.validate_block_post_execution(&recovered(header.clone()), &empty, None, None).is_ok());
        header.requests_hash = Some(Requests::default().requests_hash());
        assert!(c.validate_block_post_execution(&recovered(header.clone()), &empty, None, None).is_ok());
        // Missing.
        header.requests_hash = None;
        assert!(matches!(
            c.validate_block_post_execution(&recovered(header.clone()), &empty, None, None),
            Err(ConsensusError::RequestsHashMissing)
        ));
        // Something else for an empty list.
        header.requests_hash = Some(B256::repeat_byte(5));
        assert!(matches!(
            c.validate_block_post_execution(&recovered(header.clone()), &empty, None, None),
            Err(ConsensusError::BodyRequestsHashDiff(_))
        ));
        // A block that made requests is held to the EIP's hash, not gov5's empty one.
        let mut requests = Requests::default();
        requests.push_request_with_type(0x01, [1u8, 2, 3]);
        let mut with_requests = result_of(vec![], 0);
        with_requests.requests = requests.clone();
        header.requests_hash = Some(requests.requests_hash());
        assert!(c.validate_block_post_execution(&recovered(header.clone()), &with_requests, None, None).is_ok());
        header.requests_hash = Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH);
        assert!(matches!(
            c.validate_block_post_execution(&recovered(header), &with_requests, None, None),
            Err(ConsensusError::BodyRequestsHashDiff(_))
        ));
    }

    #[test]
    fn under_deferred_execution_post_execution_records_the_blocks_receipts() {
        let c = deferred_consensus();
        // Under deferral the header describes the parent, so its fields are not compared.
        let header = Header { receipts_root: B256::repeat_byte(0xAB), ..good_header(600, TS_SHANGHAI) };
        let block = recovered(header);
        let hash = block.hash();
        crate::executed_fields::remember_state_root(hash, B256::repeat_byte(0x77));
        // A result that does not cover the block (1 receipt, 0 transactions) is not recorded.
        let partial = result_of(vec![log_receipt(21_000)], 21_000);
        assert!(c.validate_block_post_execution(&block, &partial, None, None).is_ok());
        assert_eq!(crate::executed_fields::get(&hash), None);
        // A complete one (no transactions, no receipts) is.
        assert!(c.validate_block_post_execution(&block, &result_of(vec![], 0), None, None).is_ok());
        let recorded = crate::executed_fields::get(&hash).expect("recorded");
        assert_eq!(recorded.state_root, B256::repeat_byte(0x77));
        assert_eq!(recorded.receipts_root, GOV5_NIL_HASH);
        assert_eq!(recorded.gas_used, 0);
    }

    #[test]
    fn under_deferred_execution_the_requests_hash_is_still_checked() {
        let c = deferred_consensus();
        let mut header = good_header(601, TS_PRAGUE);
        header.requests_hash = Some(B256::repeat_byte(5));
        assert!(matches!(
            c.validate_block_post_execution(&recovered(header), &result_of(vec![], 0), None, None),
            Err(ConsensusError::BodyRequestsHashDiff(_))
        ));
    }

    /// gov5's profile-1 vector V2 (`h2-consensus/testdata/profile1/gov5/V2`):
    /// the executed block's receipts -- a CREATE with LOG2 + LOG0, a reverted
    /// CREATE, a transfer with the EIP-7708 log -- through the root block
    /// validation compares (`gov5_receipt_root_bloom`).
    #[test]
    fn profile1_v2_receipts_root_through_the_validation_path() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../h2-consensus/testdata/profile1/gov5/V2/roots.json");
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).expect("V2")).expect("json");
        let hex = |value: &serde_json::Value| alloy_primitives::hex::decode(value.as_str().expect("hex")).expect("hex");
        let receipts: Vec<Receipt> = v["receipts"]
            .as_array()
            .expect("receipts")
            .iter()
            .map(|r| Receipt {
                success: r["status"].as_u64() == Some(1),
                cumulative_gas_used: r["cumulativeGasUsed"].as_u64().expect("gas"),
                logs: r["logs"]
                    .as_array()
                    .expect("logs")
                    .iter()
                    .map(|log| {
                        Log::new_unchecked(
                            Address::from_slice(&hex(&log["address"])),
                            log["topics"].as_array().expect("topics").iter().map(|t| B256::from_slice(&hex(t))).collect(),
                            hex(&log["data"]).into(),
                        )
                    })
                    .collect(),
                ..Default::default()
            })
            .collect();
        for row in v["receiptsRoots"].as_array().expect("roots") {
            let picked: Vec<Receipt> = row["receiptIndexes"]
                .as_array()
                .expect("indexes")
                .iter()
                .map(|i| receipts[i.as_u64().expect("index") as usize].clone())
                .collect();
            let (root, _) = gov5_receipt_root_bloom(&picked);
            assert_eq!(root, B256::from_slice(&hex(&row["receiptsRoot"])), "{}", row["name"]);
        }
    }

    /// The profile-1 genesis of the tests above, with a pool that builds:
    /// `devBlockReward` 1 ETH, a non-zero `devFaucetAddress`.
    fn profile1_rewards_consensus() -> HotStuffConsensus<n42_header::N42ChainSpec> {
        hotstuff_consensus_for(profile1_genesis_with_pool(Some(
            serde_json::json!({"seedHex": SEED, "poolSize": 64, "committeeSize": 8}),
        )))
        .expect("a profile-1 consensus")
    }

    const P1_COINBASE: Address = Address::repeat_byte(0xc0);

    /// The rewards a profile-1 block with coinbase `P1_COINBASE` must pay.
    fn p1_due() -> Vec<Withdrawal> {
        let c = profile1_rewards_consensus();
        let config = c.profile1_rewards.as_ref().expect("profile 1");
        n42_h2_consensus::rewards_to_withdrawals(&config.block_rewards(P1_COINBASE)).expect("whole gwei")
    }

    /// A block with coinbase `P1_COINBASE` paying `withdrawals`, whose
    /// `withdrawalsRoot` commits to exactly that list: only the reward rule
    /// can refuse it.
    fn p1_block(withdrawals: Vec<Withdrawal>) -> SealedBlock<EthBlock> {
        let header = Header {
            number: 7,
            timestamp: 1_700_000_000,
            beneficiary: P1_COINBASE,
            transactions_root: EMPTY_ROOT_HASH,
            withdrawals_root: Some(gov5_rewards_root(withdrawals_to_rewards(&withdrawals))),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            ..Default::default()
        };
        let body = EthBlockBody { transactions: vec![], ommers: vec![], withdrawals: Some(Withdrawals::new(withdrawals)) };
        block_of(header, body)
    }

    fn assert_p1_refused(withdrawals: Vec<Withdrawal>, case: &str) {
        let c = profile1_rewards_consensus();
        let err = c.validate_block_pre_execution(&p1_block(withdrawals)).expect_err(case);
        let mismatch = other_err::<Profile1RewardsMismatch>(&err).unwrap_or_else(|| panic!("{case}: {err}"));
        assert_eq!(mismatch.expected, withdrawals_to_rewards(&p1_due()), "{case}");
    }

    #[test]
    fn p1_rewards_the_header_implies_import() {
        let due = p1_due();
        assert_eq!(due.len(), 2, "coinbase and faucet");
        assert_eq!(due[0].address, P1_COINBASE);
        assert_eq!(due[0].amount, 1_000_000_000, "1 ETH in gwei");
        let c = profile1_rewards_consensus();
        c.validate_block_pre_execution(&p1_block(due)).expect("the rewards the header implies");
    }

    #[test]
    fn p1_rewards_to_a_wrong_recipient_are_refused() {
        let mut w = p1_due();
        w[0].address = Address::repeat_byte(0xbd);
        assert_p1_refused(w, "wrong recipient");
    }

    #[test]
    fn p1_rewards_of_a_wrong_amount_are_refused() {
        let mut w = p1_due();
        w[1].amount += 1;
        assert_p1_refused(w, "wrong amount");
    }

    #[test]
    fn p1_rewards_missing_an_entry_are_refused() {
        let mut w = p1_due();
        w.pop();
        assert_p1_refused(w, "missing entry");
    }

    #[test]
    fn p1_rewards_with_an_extra_entry_are_refused() {
        let mut w = p1_due();
        let extra = Withdrawal { index: 2, validator_index: 2, address: Address::repeat_byte(0xee), amount: 1 };
        w.push(extra);
        assert_p1_refused(w, "extra entry");
    }

    #[test]
    fn p1_rewards_in_swapped_order_are_refused() {
        let mut w = p1_due();
        w.swap(0, 1);
        assert_p1_refused(w, "swapped order");
    }

    #[test]
    fn p1_no_rewards_where_they_are_due_are_refused() {
        assert_p1_refused(Vec::new(), "empty where rewards are due");
    }

    /// Off profile 1 the body's withdrawals are only bound to the root.
    #[test]
    fn off_profile1_the_rewards_rule_does_not_apply() {
        let c = consensus();
        assert!(c.profile1_rewards.is_none());
        let withdrawals = vec![Withdrawal { index: 0, validator_index: 0, address: Address::repeat_byte(9), amount: 5 }];
        let mut header = good_header(5, TS_SHANGHAI);
        let body = EthBlockBody { transactions: vec![], ommers: vec![], withdrawals: Some(Withdrawals::new(withdrawals)) };
        header.withdrawals_root = body.calculate_withdrawals_root();
        assert!(c.validate_body_against_header(&body, &sealed(header)).is_ok());
    }

    /// gov5's P1 reward vectors (gov5 `test/p1-reward-vectors` 4fadc0a8,
    /// `internal/testdata/profile1/rewards/p1_reward_vectors.json`, copied
    /// byte for byte; sha256 da66fe51...5388c8): for each header, this node's
    /// derivation (`block_rewards` of the coinbase) is gov5's list, its
    /// commitment is gov5's `withdrawalsRoot`, and a block paying it imports.
    #[test]
    fn gov5_p1_reward_vectors_match_the_derivation_and_import() {
        const RAW: &[u8] = include_bytes!("../testdata/profile1/gov5/rewards/p1_reward_vectors.json");
        let doc: serde_json::Value = serde_json::from_slice(RAW).expect("parses");
        assert_eq!(doc["schema"], "n42-p1-reward-vectors/1");
        let configs = doc["configs"].as_array().expect("configs");
        let vectors = doc["vectors"].as_array().expect("vectors");
        assert_eq!(vectors.len(), 16);
        for v in vectors {
            let name = v["name"].as_str().expect("a name");
            let config = configs.iter().find(|c| c["name"] == v["config"]).expect("the vector's config");
            let mut raw: serde_json::Value =
                serde_json::from_str(include_str!("../../h2-consensus/testdata/profile1/genesis_8s.json")).expect("parses");
            let hotstuff = raw["config"]["hotstuff"].as_object_mut().expect("a hotstuff block");
            hotstuff.insert(
                "committeePool".into(),
                serde_json::json!({"seedHex": SEED, "poolSize": 64, "committeeSize": 8}),
            );
            hotstuff.insert("devBlockReward".into(), config["devBlockReward"].clone());
            hotstuff.insert("devFaucetAddress".into(), config["devFaucetAddress"].clone());
            let c = hotstuff_consensus_for(serde_json::from_value(raw).expect("a genesis")).expect(name);
            let coinbase: Address = v["header"]["coinbase"].as_str().expect("coinbase").parse().expect("address");
            let want: Vec<(Address, U256)> = v["rewards"]
                .as_array()
                .expect("rewards")
                .iter()
                .map(|r| {
                    let address: Address = r["address"].as_str().expect("address").parse().expect("address");
                    let wei: U256 = r["amountWei"].as_str().expect("wei").parse().expect("wei");
                    (address, wei)
                })
                .collect();
            let root: B256 = v["withdrawalsRoot"].as_str().expect("root").parse().expect("root");

            let derived = c.profile1_rewards.as_ref().expect("profile 1").block_rewards(coinbase);
            assert_eq!(derived, want, "{name}: the derived list");
            assert_eq!(gov5_rewards_root(derived.clone()), root, "{name}: the commitment");

            // The import path: the list as withdrawals and back.
            let withdrawals = n42_h2_consensus::rewards_to_withdrawals(&derived).expect("whole gwei");
            assert_eq!(withdrawals_to_rewards(&withdrawals), want, "{name}: through withdrawals");
            let header = Header {
                number: v["header"]["number"].as_u64().expect("number"),
                timestamp: v["header"]["timestamp"].as_u64().expect("timestamp"),
                beneficiary: coinbase,
                transactions_root: EMPTY_ROOT_HASH,
                withdrawals_root: Some(root),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                ..Default::default()
            };
            let body = EthBlockBody { transactions: vec![], ommers: vec![], withdrawals: Some(Withdrawals::new(withdrawals)) };
            c.validate_block_pre_execution(&block_of(header, body)).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}
