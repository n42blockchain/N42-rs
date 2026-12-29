// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Profile 1 of the mixed block production standard, the genesis and
//! configuration layer (`docs/MIXED_PRODUCTION_STANDARD.md`, sections 1 and
//! 5, decisions O4/O8/O9, amendments AM5, AM8-AM12, AM16, AM17, AM22).
//!
//! `"n42Profile": 1` in the genesis `config` is the single switch that says
//! "every rule of profile 1, from block 0" (P2). On such a genesis:
//!
//! - [`profile1`] validates the file fail-closed (P4): a CLOSED key list for
//!   `config`, `config.hotstuff`, `config.hotstuff.committeePool` and each
//!   validator, no legacy activation field, every mandatory field present and
//!   in range, every Ethereum fork field present and 0. It returns the typed
//!   [`Profile1Config`]. [`crate::check_genesis`] calls it, so `n42 node`,
//!   `n42 init` and `h2_validator --chain` refuse such a genesis before
//!   anything starts.
//! - The activation predicates the node already consults answer "on from
//!   block 0" (or "off") without the call sites knowing about the profile:
//!   `reth_chainspec::qmdb` (deferred execution, Amsterdam, `MobileAnchor`,
//!   0x50, frame blocks, QMDB) and [`crate::HotStuffGenesisConfig::from_genesis`]
//!   (timeouts, pacing, rotate-on-timeout, the two-phase vote gate, H2-v4,
//!   the committee pool). [`ACTIVATIONS`] lists them.
//! - [`refuse_start`] and [`refuse_overrides`] hold a start to an
//!   allowlist of the environment it was exec'd with ([`refuse_env`]) and
//!   refuse the flags that could change a consensus-visible value or open a
//!   debug or dev path ([`refuse_flags`]) (P3, J4, AM10, AM35).
//!
//! A genesis without `n42Profile` is untouched by all of this (AM9).

use alloy_genesis::Genesis;
use alloy_primitives::{Address, B256, U256};
pub use reth_chainspec::qmdb::{is_profile1, N42_PROFILE_1, N42_PROFILE_KEY};
use reth_chainspec::qmdb::PQ_TX_BLOCK_KEY;
use serde_json::{Map, Value};
use std::ffi::OsString;

use crate::hotstuff::{parse_decimal_wei, GenesisValidator, HotStuffGenesisConfig, HOTSTUFF_KEY};

// ------------------------------------------------------------------ key lists --
//
// gov5 publishes the authoritative closed key list with the standard genesis
// file (AM12). These tables are built from section 5 and the amendments; diff
// them against gov5's list whenever it changes, and change both together.

/// Every key a profile-1 genesis `config` may carry (section 5). Any other
/// key refuses the start.
pub const CONFIG_KEYS: &[&str] = &[
    "chainId",
    N42_PROFILE_KEY,
    "homesteadBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
    "constantinopleBlock",
    "petersburgBlock",
    "istanbulBlock",
    "berlinBlock",
    "londonBlock",
    "mergeNetsplitBlock",
    "terminalTotalDifficulty",
    "terminalTotalDifficultyPassed",
    "shanghaiTime",
    "cancunTime",
    "pragueTime",
    "osakaTime",
    "amsterdamTime",
    "blobSchedule",
    "consensus",
    "stateScheme",
    HOTSTUFF_KEY,
];

/// The Ethereum fork fields a profile-1 genesis must carry, each `0`: they
/// name the EVM rule set and nothing else (P2, A4). The fork times are
/// mandatory too: [`EQUAL_FORK_TIMES`] and `amsterdamTime`.
pub const ZERO_FORK_FIELDS: &[&str] = &[
    "homesteadBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
    "constantinopleBlock",
    "petersburgBlock",
    "istanbulBlock",
    "berlinBlock",
    "londonBlock",
    "mergeNetsplitBlock",
];

/// The fork times a profile-1 genesis must carry, all four equal and no later
/// than `amsterdamTime`: `reth_chainspec::qmdb::first_execution_time`.
pub const EQUAL_FORK_TIMES: &[&str] = &["shanghaiTime", "cancunTime", "pragueTime", "osakaTime"];

/// Every key `config.hotstuff` carries on profile 1; all are mandatory
/// (section 5 with AM12, AM16, AM22).
pub const HOTSTUFF_KEYS: &[&str] = &[
    "validators",
    "leaderTenure",
    "baseTimeoutMs",
    "maxTimeoutMs",
    "blockIntervalMs",
    "epochLength",
    "deferredExecutionDepth",
    "gasLimit",
    "maxBlockBytes",
    "committeePool",
    "devBlockReward",
    "devFaucetAddress",
];

/// Every key `config.hotstuff.committeePool` carries; all mandatory (A19).
pub const COMMITTEE_POOL_KEYS: &[&str] = &["seedHex", "poolSize", "committeeSize", "rampBlocks"];

/// Every key one `config.hotstuff.validators[i]` carries; both mandatory (A3).
pub const VALIDATOR_KEYS: &[&str] = &["address", "blsKey"];

/// `config` fields that switched a rule on at a time or block on earlier
/// chains. On profile 1 every such rule holds from block 0 and the field is
/// refused (P2, P5), with the rule it named.
pub const LEGACY_CONFIG_FIELDS: &[(&str, &str)] = &[
    ("deferredExecutionTime", "deferred execution is on from block 1 (A10)"),
    ("deferredExecutionDepth", "the depth is config.hotstuff.deferredExecutionDepth (A10, O4)"),
    ("mobileAnchorTime", "MobileAnchor holds from block 0 (A20)"),
    ("glamsterdamTime", "Amsterdam is spelled amsterdamTime (A4, AM1)"),
    ("unchangedAccountNoOpTime", "the unchanged-account no-op rule holds from block 1 (A9)"),
    ("storageNetChangeTime", "the storage net-change rule holds from block 1 (D5)"),
    ("rotateOnTimeoutView", "rotate-on-timeout holds from view 0 (A22)"),
    ("balTime", "element 22 is the 0x80 gap (B12, O6)"),
    ("eofTime", "EOF is off (O10)"),
    ("ltHashTime", "no LtHash summary in profile 1 (AM20)"),
    ("interopV4", "H2-v4 is the only signing profile (A14)"),
    ("twoPhaseVoteGate", "the vote gate of A13 always applies"),
    ("altSigTx", "type 0x50 is not in profile 1 (A11, O3)"),
    ("frameBlocks", "frame blocks are not in profile 1 (A12)"),
    ("fusakaTime", "forks are spelled the Ethereum way (A4)"),
    ("pectraTime", "forks are spelled the Ethereum way (A4)"),
    ("shanghaiBlock", "no block-number forks (A4, P5)"),
    ("cancunBlock", "no block-number forks (A4, P5)"),
];

/// `config.hotstuff` fields of earlier chains that profile 1 replaces or
/// turns into a constant.
pub const LEGACY_HOTSTUFF_FIELDS: &[(&str, &str)] = &[
    ("period", "pacing is blockIntervalMs (A17)"),
    ("baseTimeout", "the field is baseTimeoutMs (A16)"),
    ("maxTimeout", "the field is maxTimeoutMs (A16)"),
    ("rotateOnTimeoutView", "rotate-on-timeout holds from view 0 (A22)"),
    ("twoPhaseVoteGate", "the vote gate of A13 always applies"),
    ("interopV4", "H2-v4 is the only signing profile (A14)"),
    ("fastPropose", "local pacing is not a genesis field (A21)"),
    ("minProposeDelayMs", "local pacing is not a genesis field (A21)"),
    ("ethELCompat", "not a genesis field (A21)"),
    ("deferredExecutionTime", "deferred execution is on from block 1 (A10)"),
];

/// `config.hotstuff.committeePool` fields of earlier chains.
pub const LEGACY_COMMITTEE_POOL_FIELDS: &[(&str, &str)] = &[
    ("enabled", "the committee pool is always on (A19)"),
    ("allowHandover", "no handover in profile 1 (A19)"),
];

/// The deferred-execution depth profile 1 runs (A10, O4). This node also
/// runs depth 2 on its own chains, but no other client does, so on profile 1
/// a depth of 2 is refused as gov5's V8 case `deferred_depth_2` requires.
pub const PROFILE1_DEFERRED_EXECUTION_DEPTH: u64 = 1;

/// The smallest validator set profile 1 runs (A3: `n >= 4`).
pub const MIN_VALIDATORS: usize = 4;

/// One gwei in wei: rewards are paid as EIP-4895 withdrawals (AM12).
const GWEI: u64 = 1_000_000_000;

// -------------------------------------------------------------- activations --

/// Every activation predicate the node consults, what profile 1 makes of it,
/// and the switch it feeds. Documentation and a test target: the switches
/// themselves read the genesis (`reth_chainspec::qmdb`, `HotStuffGenesisConfig`).
pub const ACTIVATIONS: &[(&str, bool, &str)] = &[
    ("deferred execution at hotstuff.deferredExecutionDepth", true, "reth_chainspec::qmdb::deferred_execution_time = Some(0), deferred_execution_depth"),
    ("Amsterdam execution (gov5's Glamsterdam set)", true, "reth_chainspec::qmdb::glamsterdam_execution_time = amsterdamTime; reth's own Amsterdam unscheduled (spec.rs from_genesis)"),
    ("slotNumber header field", true, "reth_chainspec::qmdb::glamsterdam_active_at"),
    ("mobileRegistryRoot header field", true, "reth_chainspec::qmdb::mobile_anchor_time = Some(0)"),
    ("N42-native transaction and EVM rules (no blobs)", true, "reth_chainspec::qmdb::is_n42_native"),
    ("QMDB state commitment", true, "reth_chainspec::qmdb::state_scheme"),
    ("rotate-on-timeout", true, "HotStuffGenesisConfig::rotate_on_timeout_view = Some(0)"),
    ("profile-1 vote rules (Round 1 after check, CommitVote after own import, no progress or direct-only votes, split tags)", true, "HotStuffGenesisConfig::vote_rules -> H2Service::with_vote_rules (two_phase_vote_gate stays off)"),
    ("H2-v4 signing", true, "HotStuffGenesisConfig::interop_v4"),
    ("committee pool / parentBeaconRoot link", true, "HotStuffGenesisConfig::committee_pool (enabled)"),
    ("QC embedding in Extra", true, "unconditional on a --chain validator (h2_validator gov5 profile)"),
    ("unchanged-account no-op, storage net change", true, "unconditional in n42-qmdb-state (no switch)"),
    ("type 0x50 AltSig", false, "reth_chainspec::qmdb::alt_sig_tx_enabled"),
    ("frame blocks", false, "reth_chainspec::qmdb::frame_blocks_enabled"),
    ("type 0x05 Falcon-512, from pqTxBlock on where the genesis names one", false, "reth_chainspec::qmdb::pq_tx_block"),
];

// ------------------------------------------------------------------- errors --

/// Why a genesis or a start-up configuration is refused on profile 1.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Profile1Error {
    /// `n42Profile` set to something other than the integer 1.
    #[error("genesis config {N42_PROFILE_KEY} = {0}: this node implements profile {N42_PROFILE_1} only")]
    UnsupportedProfile(String),
    /// A key outside the closed lists.
    #[error("profile-1 genesis: unknown key {0}; the profile's key list is closed (standard P4, AM12)")]
    UnknownKey(String),
    /// A legacy activation or replaced field.
    #[error("profile-1 genesis: legacy field {path} is refused: {reason} (standard P2)")]
    LegacyField {
        /// Where, e.g. `config.deferredExecutionTime`.
        path: String,
        /// What profile 1 does instead.
        reason: &'static str,
    },
    /// A mandatory field is absent.
    #[error("profile-1 genesis: mandatory field {0} is missing (no default applies)")]
    Missing(String),
    /// A field present with a value outside what profile 1 allows.
    #[error("profile-1 genesis: {path} {reason}")]
    Invalid {
        /// Where.
        path: String,
        /// What is wrong.
        reason: String,
    },
    /// A field of the AM39 `configDigest` table is absent or null (no
    /// default applies); lists every one.
    #[error("profile-1 genesis: refused: missing {0} (AM39: every config field is explicit)")]
    DigestMissing(String),
    /// `extraData` is not 32 bytes long (AM39; empty included).
    #[error("profile-1 genesis: extraData must be the 32-byte configDigest {digest} (AM39), got {len} bytes")]
    ExtraDataLength {
        /// The digest of this config.
        digest: B256,
        /// The length found.
        len: usize,
    },
    /// `extraData` is 32 bytes but not this config's digest (AM39).
    #[error("profile-1 genesis: extraData {extra} is not the configDigest {digest} of this config (AM39)")]
    ExtraDataMismatch {
        /// What the genesis carries.
        extra: alloy_primitives::Bytes,
        /// The digest of this config.
        digest: B256,
    },
    /// A flag that could change a consensus-visible value, or one profile 1
    /// refuses for another reason. Never carries the value.
    #[error(
        "profile 1: {name} is set{detail}: {reason}. On a profile-1 chain the genesis is the only \
         source of consensus-visible values (standard P3, J4, AM10); unset it"
    )]
    Override {
        /// The variable or flag.
        name: String,
        /// What about the value refuses (never the value itself).
        detail: String,
        /// Why it is refused.
        reason: &'static str,
    },
    /// An exec-time environment variable outside profile 1's allowlist
    /// ([`refuse_env`]). Never carries the value.
    #[error(
        "profile 1: environment variable {name} is not allowed: {reason}. A profile-1 start accepts, of \
         the policed families, only N42_SYNC_ANCHOR=enforce, N42_SETTLEMENT_TAGS=split, \
         N42_H2_IDENTIFY_PRIVATE=1, N42_LATE_REBUILD=1 or 0, TWIG_NO_SIMD=1 and the binary's own MALLOC_CONF (standard P3, J4, AM10); unset it (its value is not shown)"
    )]
    EnvNotAllowed {
        /// The variable.
        name: String,
        /// Why it is refused.
        reason: &'static str,
    },
}

fn invalid(path: impl Into<String>, reason: impl Into<String>) -> Profile1Error {
    Profile1Error::Invalid { path: path.into(), reason: reason.into() }
}

// ------------------------------------------------------------------- config --

/// A validated profile-1 genesis: every consensus parameter the profile
/// reads from it (A2), nothing from anywhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile1Config {
    /// `config.chainId` (A1).
    pub chain_id: u64,
    /// The fixed validator set, in QC bitmap order (A3, AM5).
    pub validators: Vec<GenesisValidator>,
    /// Views per leader (A15), at least 1.
    pub leader_tenure: u64,
    /// First view timeout, ms (A16), as the genesis has it; the timers
    /// run on the effective value (AM46) (`HotStuffGenesisConfig::base_timeout`).
    pub base_timeout_ms: u64,
    /// Backoff ceiling, ms (A16), at least `base_timeout_ms`, as the genesis
    /// has it; the timers run on the effective value (AM46).
    pub max_timeout_ms: u64,
    /// Minimum pacing after the parent is held, ms (A17).
    pub block_interval_ms: u64,
    /// Views per epoch (A18), at least 1.
    pub epoch_length: u64,
    /// How many blocks back the execution a header carries is (A10).
    pub deferred_execution_depth: u64,
    /// Every header's gas limit (A23), equal to the genesis header's.
    pub gas_limit: u64,
    /// The block size bound, decoded RLP bytes (B15).
    pub max_block_bytes: u64,
    /// The committee pool (A19).
    pub committee_pool: n42_h2_consensus::CommitteePoolConfig,
    /// Wei per block to the coinbase and to the faucet (A8, AM8): a whole
    /// number of gwei, at most `u64::MAX` gwei.
    pub dev_block_reward_wei: U256,
    /// The faucet, never zero (AM16).
    pub dev_faucet_address: Address,
}

impl Profile1Config {
    /// The header validity rules of this chain (standard section 2, B1-B15):
    /// profile 1 with the chain's gas limit, block size and fixed proposer
    /// schedule (the genesis set, AM5, and its leader tenure, A15). `None`
    /// when a validator's BLS key does not parse (the genesis is then
    /// refused elsewhere).
    pub fn header_rules(&self) -> Option<n42_h2_consensus::HeaderRules> {
        let validators = self
            .validators
            .iter()
            .map(|validator| {
                let bytes = alloy_primitives::hex::decode(validator.bls_key.trim_start_matches("0x")).ok()?;
                let bytes: [u8; 48] = bytes.try_into().ok()?;
                Some(n42_h2_consensus::ValidatorInfo {
                    address: validator.address,
                    bls_public_key: n42_h2_primitives::BlsPublicKey::from_bytes(&bytes).ok()?,
                    p2p_peer_id: None,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(n42_h2_consensus::HeaderRules::profile1(
            self.gas_limit,
            self.max_block_bytes,
            Some(n42_h2_consensus::ProposerSchedule { validators, leader_tenure: self.leader_tenure }),
        ))
    }

    /// The block reward in gwei, as the withdrawals carry it.
    pub fn dev_block_reward_gwei(&self) -> u64 {
        // Validated: whole gwei, at most u64::MAX gwei.
        u64::try_from(self.dev_block_reward_wei / U256::from(GWEI)).unwrap_or(u64::MAX)
    }
}

/// Validates a genesis against profile 1 when it declares it.
///
/// `Ok(None)`: no `n42Profile` key, a pre-profile chain, read as before.
/// `Ok(Some(_))`: a valid profile-1 genesis. `Err(_)`: refused; the message
/// names the key or value at fault.
pub fn profile1(genesis: &Genesis) -> Result<Option<Profile1Config>, Profile1Error> {
    let Some(declared) = genesis.config.extra_fields.get(N42_PROFILE_KEY) else {
        return Ok(None);
    };
    if declared.as_u64() != Some(N42_PROFILE_1) {
        return Err(Profile1Error::UnsupportedProfile(declared.to_string()));
    }
    debug_assert!(is_profile1(genesis));

    // The `config` object as JSON: the typed fields alloy knows (absent ones
    // are skipped when serialised) and every extra field.
    let config = serde_json::to_value(&genesis.config).map_err(|e| invalid("config", e.to_string()))?;
    let config = config.as_object().ok_or_else(|| invalid("config", "is not an object"))?;
    check_keys(config, "config", CONFIG_KEYS, LEGACY_CONFIG_FIELDS, |key, value| {
        // alloy writes `daoForkSupport: false` for every config; only a true
        // one is a key the genesis set.
        (key == "daoForkSupport" && value == &Value::Bool(false)) || key == PQ_TX_BLOCK_KEY
    })?;
    // The one optional activation height, its value checked where it is read.
    reth_chainspec::qmdb::pq_tx_block(genesis).map_err(|err| invalid(format!("config.{PQ_TX_BLOCK_KEY}"), err))?;
    for field in ZERO_FORK_FIELDS {
        let value = u64_field(config, "config", field)?;
        if value != 0 {
            return Err(invalid(format!("config.{field}"), format!("must be 0, found {value}")));
        }
    }
    let amsterdam = u64_field(config, "config", "amsterdamTime")?;
    let first = u64_field(config, "config", EQUAL_FORK_TIMES[0])?;
    for field in EQUAL_FORK_TIMES {
        let value = u64_field(config, "config", field)?;
        if value != first || value > amsterdam {
            return Err(invalid(
                format!("config.{field}"),
                format!("must equal the other three of {EQUAL_FORK_TIMES:?} and be at most amsterdamTime {amsterdam}, found {value}"),
            ));
        }
    }
    match genesis.config.terminal_total_difficulty {
        None => return Err(Profile1Error::Missing("config.terminalTotalDifficulty".into())),
        Some(ttd) if !ttd.is_zero() => {
            return Err(invalid("config.terminalTotalDifficulty", format!("must be 0, found {ttd}")))
        }
        Some(_) => {}
    }
    if !genesis.config.terminal_total_difficulty_passed {
        return Err(invalid("config.terminalTotalDifficultyPassed", "must be true"));
    }
    expect_string(config, "config", "consensus", "hotstuff")?;
    expect_string(config, "config", "stateScheme", "qmdb")?;

    // `config.hotstuff`.
    let hotstuff = object_field(config, "config", HOTSTUFF_KEY)?;
    let hs = "config.hotstuff";
    check_keys(hotstuff, hs, HOTSTUFF_KEYS, LEGACY_HOTSTUFF_FIELDS, |_, _| false)?;
    for key in HOTSTUFF_KEYS {
        if !hotstuff.contains_key(*key) {
            return Err(Profile1Error::Missing(format!("{hs}.{key}")));
        }
    }
    let leader_tenure = u64_field(hotstuff, hs, "leaderTenure")?;
    if leader_tenure == 0 {
        return Err(invalid(format!("{hs}.leaderTenure"), "must be at least 1 (A15, AM12)"));
    }
    let epoch_length = u64_field(hotstuff, hs, "epochLength")?;
    if epoch_length == 0 {
        return Err(invalid(format!("{hs}.epochLength"), "must be at least 1 (A18, AM12)"));
    }
    let block_interval_ms = u64_field(hotstuff, hs, "blockIntervalMs")?;
    if block_interval_ms == 0 {
        return Err(invalid(format!("{hs}.blockIntervalMs"), "must be at least 1 (A17)"));
    }
    let base_timeout_ms = u64_field(hotstuff, hs, "baseTimeoutMs")?;
    if base_timeout_ms == 0 {
        return Err(invalid(format!("{hs}.baseTimeoutMs"), "must be at least 1 (A16)"));
    }
    let max_timeout_ms = u64_field(hotstuff, hs, "maxTimeoutMs")?;
    if max_timeout_ms < base_timeout_ms {
        return Err(invalid(
            format!("{hs}.maxTimeoutMs"),
            format!("{max_timeout_ms} is below baseTimeoutMs {base_timeout_ms} (A16)"),
        ));
    }
    let deferred_execution_depth = reth_chainspec::qmdb::check_deferred_execution_depth(genesis)
        .map_err(|e| invalid(format!("{hs}.deferredExecutionDepth"), e.to_string()))?;
    if deferred_execution_depth != PROFILE1_DEFERRED_EXECUTION_DEPTH {
        return Err(invalid(
            format!("{hs}.deferredExecutionDepth"),
            format!(
                "{deferred_execution_depth} is not implemented on profile 1, which runs depth \
                 {PROFILE1_DEFERRED_EXECUTION_DEPTH} (A10, O4: a deeper depth is a later profile change; gov5 V8 deferred_depth_2)"
            ),
        ));
    }
    let gas_limit = u64_field(hotstuff, hs, "gasLimit")?;
    if gas_limit == 0 {
        return Err(invalid(format!("{hs}.gasLimit"), "must be above 0 (A23)"));
    }
    if gas_limit != genesis.gas_limit {
        return Err(invalid(
            format!("{hs}.gasLimit"),
            format!("{gas_limit} differs from the genesis header's gasLimit {} (A23)", genesis.gas_limit),
        ));
    }
    let max_block_bytes = u64_field(hotstuff, hs, "maxBlockBytes")?;
    if max_block_bytes == 0 || usize::try_from(max_block_bytes).is_err() {
        return Err(invalid(format!("{hs}.maxBlockBytes"), format!("{max_block_bytes} is not a usable size (B15)")));
    }

    // Validators: a closed object each, n >= 4.
    let validators = hotstuff
        .get("validators")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(format!("{hs}.validators"), "must be an array"))?;
    if validators.len() < MIN_VALIDATORS {
        return Err(invalid(
            format!("{hs}.validators"),
            format!("lists {} validators; profile 1 needs at least {MIN_VALIDATORS} (A3)", validators.len()),
        ));
    }
    for (index, validator) in validators.iter().enumerate() {
        let path = format!("{hs}.validators[{index}]");
        let validator = validator.as_object().ok_or_else(|| invalid(&path, "must be an object"))?;
        check_keys(validator, &path, VALIDATOR_KEYS, &[], |_, _| false)?;
        for key in VALIDATOR_KEYS {
            if !validator.contains_key(*key) {
                return Err(Profile1Error::Missing(format!("{path}.{key}")));
            }
        }
    }

    // The committee pool.
    let pool_path = format!("{hs}.committeePool");
    let pool = object_field(hotstuff, hs, "committeePool")?;
    check_keys(pool, &pool_path, COMMITTEE_POOL_KEYS, LEGACY_COMMITTEE_POOL_FIELDS, |_, _| false)?;
    for key in COMMITTEE_POOL_KEYS {
        if !pool.contains_key(*key) {
            return Err(Profile1Error::Missing(format!("{pool_path}.{key}")));
        }
    }

    // The reward: a decimal string of wei, whole gwei, at most u64::MAX gwei.
    let reward_path = format!("{hs}.devBlockReward");
    let dev_block_reward_wei = match hotstuff.get("devBlockReward") {
        Some(Value::String(text)) => parse_decimal_wei(text).map_err(|e| invalid(&reward_path, e))?,
        Some(other) => {
            return Err(invalid(&reward_path, format!("must be a decimal string of wei (AM8), found {other}")))
        }
        None => return Err(Profile1Error::Missing(reward_path)),
    };
    let gwei = U256::from(GWEI);
    if !(dev_block_reward_wei % gwei).is_zero() {
        return Err(invalid(&reward_path, format!("{dev_block_reward_wei} wei is not a whole number of gwei (AM12)")));
    }
    if dev_block_reward_wei / gwei > U256::from(u64::MAX) {
        return Err(invalid(&reward_path, format!("{dev_block_reward_wei} wei is above u64::MAX gwei (AM12, AM16)")));
    }
    let faucet_path = format!("{hs}.devFaucetAddress");
    let dev_faucet_address: Address = hotstuff
        .get("devFaucetAddress")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(&faucet_path, "must be an address string"))?
        .parse()
        .map_err(|e| invalid(&faucet_path, format!("is not an address: {e}")))?;
    if dev_faucet_address.is_zero() {
        return Err(invalid(&faucet_path, "must not be the zero address (AM16)"));
    }

    // The typed reading every consumer uses, normalised for profile 1.
    let typed = HotStuffGenesisConfig::from_genesis_unvalidated(genesis).map_err(|e| invalid(hs, e.to_string()))?;
    typed.validator_set().map_err(|e| invalid(format!("{hs}.validators"), e.to_string()))?;
    let committee_pool = typed
        .committee_pool
        .as_ref()
        .ok_or_else(|| Profile1Error::Missing(pool_path.clone()))?
        .config()
        .map_err(|e| invalid(&pool_path, e))?
        .ok_or_else(|| invalid(&pool_path, "is not enabled"))?;
    // The shape `SimulatedCommitteePool::new` refuses, checked without
    // deriving the pool's keys (200,000 of them on the standard genesis).
    if committee_pool.pool_size == 0
        || committee_pool.committee_size == 0
        || committee_pool.committee_size > committee_pool.pool_size
    {
        return Err(invalid(
            &pool_path,
            format!(
                "poolSize {} / committeeSize {} is not a pool (both above 0, committee within the pool)",
                committee_pool.pool_size, committee_pool.committee_size
            ),
        ));
    }

    // AM39 (replacing A6's empty extraData): a non-empty extraData must be
    // exactly the configDigest of this config. An empty one still parses so
    // the pre-AM39 vectors (V1-V11) replay; `n42 init` and every node start
    // refuse it ([`crate::profile1_digest::check_genesis_config_digest`]).
    // The chain spec parser also checks the digest of the file's raw config.
    if !genesis.extra_data.is_empty() {
        let (digest, _) = crate::profile1_digest::genesis_config_digest(genesis)?;
        crate::profile1_digest::check_extra_data(&genesis.extra_data, digest)?;
    }
    // The genesis header's other constant fields (B3).
    if !genesis.difficulty.is_zero() {
        return Err(invalid("difficulty", "must be 0 (B3)"));
    }
    if genesis.nonce != 0 {
        return Err(invalid("nonce", "must be 0 (B3)"));
    }
    if genesis.mix_hash != B256::ZERO {
        return Err(invalid("mixHash", "must be zero (B3)"));
    }
    if !genesis.coinbase.is_zero() {
        return Err(invalid("coinbase", "must be the zero address (section 5)"));
    }

    // A7's second clause (the first, a storage-only entry, is
    // `n42_qmdb_state::validate_alloc`, applied to every chain).
    for (address, account) in &genesis.alloc {
        if let Some((slot, _)) = account.storage.iter().flatten().find(|(_, value)| **value == B256::ZERO) {
            return Err(invalid(format!("alloc.{address}.storage.{slot}"), "is a zero-valued storage entry (A7)"));
        }
    }

    Ok(Some(Profile1Config {
        chain_id: genesis.config.chain_id,
        validators: typed.validators,
        leader_tenure,
        base_timeout_ms,
        max_timeout_ms,
        block_interval_ms,
        epoch_length,
        deferred_execution_depth,
        gas_limit,
        max_block_bytes,
        committee_pool,
        dev_block_reward_wei,
        dev_faucet_address,
    }))
}

/// Refuses a key outside `allowed`, naming a legacy one with its reason.
fn check_keys(
    object: &Map<String, Value>,
    path: &str,
    allowed: &[&str],
    legacy: &[(&str, &'static str)],
    tolerated: impl Fn(&str, &Value) -> bool,
) -> Result<(), Profile1Error> {
    for (key, value) in object {
        if let Some((_, reason)) = legacy.iter().find(|(name, _)| name == key) {
            return Err(Profile1Error::LegacyField { path: format!("{path}.{key}"), reason });
        }
        if !allowed.contains(&key.as_str()) && !tolerated(key, value) {
            return Err(Profile1Error::UnknownKey(format!("{path}.{key}")));
        }
    }
    Ok(())
}

fn u64_field(object: &Map<String, Value>, path: &str, key: &str) -> Result<u64, Profile1Error> {
    match object.get(key) {
        None | Some(Value::Null) => Err(Profile1Error::Missing(format!("{path}.{key}"))),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| invalid(format!("{path}.{key}"), format!("must be an unsigned integer, found {value}"))),
    }
}

fn object_field<'a>(object: &'a Map<String, Value>, path: &str, key: &str) -> Result<&'a Map<String, Value>, Profile1Error> {
    match object.get(key) {
        None | Some(Value::Null) => Err(Profile1Error::Missing(format!("{path}.{key}"))),
        Some(value) => value.as_object().ok_or_else(|| invalid(format!("{path}.{key}"), "must be an object")),
    }
}

fn expect_string(object: &Map<String, Value>, path: &str, key: &str, want: &str) -> Result<(), Profile1Error> {
    match object.get(key) {
        None | Some(Value::Null) => Err(Profile1Error::Missing(format!("{path}.{key}"))),
        Some(Value::String(found)) if found == want => Ok(()),
        Some(other) => Err(invalid(format!("{path}.{key}"), format!("must be {want:?}, found {other}"))),
    }
}

/// The header validity rules of the chain `genesis` describes: profile 1's
/// ([`Profile1Config::header_rules`]) on a valid profile-1 genesis, the
/// default (today's behaviour, nothing more checked) on every other.
pub fn header_rules(genesis: &Genesis) -> n42_h2_consensus::HeaderRules {
    profile1(genesis)
        .ok()
        .flatten()
        .and_then(|config| {
            // A17 / AM27: the slot grid counts from the genesis timestamp.
            let grid = n42_h2_consensus::SlotGrid::from_interval_ms(genesis.timestamp, config.block_interval_ms);
            config.header_rules().map(|rules| rules.with_slot_grid(grid))
        })
        .unwrap_or_default()
}

/// The fixed block gas limit of a profile-1 genesis (A23): what the builder
/// targets instead of `--builder.gaslimit`. `None` on any other chain.
pub fn fixed_gas_limit(genesis: &Genesis) -> Option<u64> {
    hotstuff_u64(genesis, "gasLimit")
}

/// The block size bound of a profile-1 genesis in bytes (B15): the wire and
/// byte-budget cap instead of `N42_MAX_GOSSIP_MB`. `None` on any other chain.
pub fn max_block_bytes(genesis: &Genesis) -> Option<usize> {
    hotstuff_u64(genesis, "maxBlockBytes").and_then(|bytes| usize::try_from(bytes).ok())
}

fn hotstuff_u64(genesis: &Genesis, key: &str) -> Option<u64> {
    if !is_profile1(genesis) {
        return None;
    }
    genesis.config.extra_fields.get(HOTSTUFF_KEY)?.get(key)?.as_u64()
}

// ------------------------------------------------------- environment, flags --
//
// Profile 1's start-up policy (P3, J4, AM10, AM35), in two halves:
//
// - the environment is an ALLOWLIST over the families this node reads its
//   knobs from ([`refuse_env`]), checked against the environment the process
//   was exec'd with ([`ExecEnv::capture`], the first statement of `main`), not
//   the one left after the binary's own writes;
// - the command line is a denylist of flags and flag families
//   ([`FORBIDDEN_FLAGS`], [`RPC_API_FLAGS`]): clap rejects what it does not
//   know, so only the flags that exist need a rule.

/// When a variable or flag in [`FORBIDDEN_ENV`] / [`FORBIDDEN_FLAGS`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// Present at all, whatever the value (the empty string included).
    Set,
    /// Present with a value that is not one of these (compared trimmed and
    /// case-insensitively). Fail closed: a typo refuses too.
    NotOneOf(&'static [&'static str]),
}

impl When {
    fn refuses(self, value: &str) -> bool {
        match self {
            Self::Set => true,
            Self::NotOneOf(allowed) => {
                let value = value.trim();
                !allowed.iter().any(|ok| ok.eq_ignore_ascii_case(value))
            }
        }
    }

    /// What a refusal says about the value, without the value itself (it may
    /// be a secret, and a log line is readable by more people than the
    /// command line).
    fn detail(self) -> String {
        match self {
            Self::Set => String::new(),
            Self::NotOneOf(allowed) => {
                let allowed: Vec<String> = allowed.iter().map(|ok| format!("{ok:?}")).collect();
                format!(" to a value other than {}", allowed.join(" / "))
            }
        }
    }
}

/// Values that read as "off" for an `n42_env::flag` switch.
const OFF: &[&str] = &["", "0", "false", "off", "no"];

/// One refused setting: the name (a trailing `*` matches a prefix), when it
/// refuses, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// The variable or flag.
    pub name: &'static str,
    /// When it refuses.
    pub when: When,
    /// Why, in one line.
    pub reason: &'static str,
}

impl Rule {
    fn names(self, name: &str) -> bool {
        match self.name.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == self.name,
        }
    }
}

/// The only policed variables a profile-1 start accepts, each with the
/// values it accepts (compared exactly):
///
/// - `N42_SYNC_ANCHOR=enforce`, `N42_SETTLEMENT_TAGS=split`: the defaults,
///   allowed so an operator can state them;
/// - `N42_H2_IDENTIFY_PRIVATE=1`: identify announces no listen address (the
///   netfault proxy's rounds); no consensus-visible value;
/// - `N42_LATE_REBUILD=1` (the default) or `=0`: whether a leader builds its
///   block once more shortly before its slot; the rules for the block are the
///   same;
/// - `TWIG_NO_SIMD=1`: the scalar twig hasher, the same bytes as the SIMD
///   kernels (twig-core reads exactly `1`).
pub const ALLOWED_ENV: &[(&str, &str)] = &[
    ("N42_SYNC_ANCHOR", "enforce"),
    ("N42_SETTLEMENT_TAGS", "split"),
    ("N42_H2_IDENTIFY_PRIVATE", "1"),
    ("N42_LATE_REBUILD", "1"),
    ("N42_LATE_REBUILD", "0"),
    ("TWIG_NO_SIMD", "1"),
];

/// The variable families a profile-1 start polices: every name with one of
/// these prefixes is refused unless [`ALLOWED_ENV`] lists it with its value.
pub const POLICED_ENV_PREFIXES: &[&str] = &["N42_", "RETH_"];

/// Single variables a profile-1 start refuses whatever their value.
pub const REFUSED_ENV: &[Rule] = &[
    Rule { name: "TWIG_NO_SIMD", when: When::Set, reason: "only TWIG_NO_SIMD=1 (the scalar kernel) is accepted" },
    Rule { name: "LD_PRELOAD", when: When::Set, reason: "a preloaded library replaces code of this binary" },
    Rule {
        name: "CONSENSUS_SIGNER_PRIVATE_KEY",
        when: When::Set,
        reason: "a signing key in the environment is readable through /proc/<pid>/environ, and the APoS signer is not part of profile 1",
    },
];

/// The allocator's options: allowed only in exactly the form the binary sets
/// itself ([`ExecEnv::with_own_malloc_conf`]).
pub const MALLOC_CONF: &str = "MALLOC_CONF";

/// Why each well-known `N42_*` / `RETH_*` variable is refused, for the
/// refusal's text; every other name in [`POLICED_ENV_PREFIXES`] is refused
/// too, as "not on the allowlist". The table no longer decides anything.
pub const FORBIDDEN_ENV: &[Rule] = &[
    Rule { name: "N42_PROFILE", when: When::Set, reason: "a knob profile is a benchmark configuration; it is refused before any of its knobs is applied" },
    Rule { name: "N42_MAX_GOSSIP_MB", when: When::Set, reason: "the block size bound is config.hotstuff.maxBlockBytes (B15)" },
    Rule { name: "N42_FRAME_BLOCKS", when: When::NotOneOf(OFF), reason: "frame blocks are not in profile 1 (A12)" },
    Rule { name: "N42_VOTE_TRANSPORT", when: When::NotOneOf(&["", "gossip", "both"]), reason: "every consensus message goes on the gossip topic; direct-only votes are not standard (E16)" },
    Rule { name: "N42_VOTE_BEFORE_SLOT", when: When::NotOneOf(OFF), reason: "no vote before its A13 gate (E8)" },
    Rule { name: "N42_VOTE_BEFORE_IMPORT", when: When::NotOneOf(OFF), reason: "no vote before its A13 gate (E8)" },
    Rule { name: "N42_VOTE_LOG_NOSYNC", when: When::NotOneOf(OFF), reason: "an unsynced vote log can equivocate after a crash (E7)" },
    Rule { name: "N42_BENCH_UNSAFE", when: When::NotOneOf(OFF), reason: "it unlocks paths that skip checks (J4)" },
    Rule { name: "N42_INGEST_VERIFY", when: When::NotOneOf(&["", "all"]), reason: "a node takes another's word for a sender (J4)" },
    Rule { name: "N42_FRAME_GATEWAYS", when: When::Set, reason: "frames attested by a bench gateway key skip checks; no frames in profile 1 (A12, J4)" },
    Rule { name: "N42_SYNC_ANCHOR", when: When::NotOneOf(&["enforce"]), reason: "anchored ranges are enforced (section 3)" },
    Rule { name: "N42_SETTLEMENT_TAGS", when: When::NotOneOf(&["split"]), reason: "safe and finalized are the split tags; legacy reports uncertified blocks as finalized (E14, AM19)" },
    Rule { name: "N42_DEFERRED_DEPTH*", when: When::Set, reason: "the depth is config.hotstuff.deferredExecutionDepth (A10; gov5's name)" },
    Rule { name: "N42_ROCKSDB_NOSYNC", when: When::NotOneOf(OFF), reason: "no profile-1 mode may defer or skip the durable write (AM35)" },
    Rule { name: "N42_P1_*", when: When::Set, reason: "the profile-1 memory defaults are the binary's; it sets them itself" },
    Rule { name: "RETH_DB_SYNC_MODE", when: When::NotOneOf(&["", "durable"]), reason: "safe-no-sync skips the durable write (AM35)" },
    Rule { name: "RETH_ENGINE_PERSISTENCE_THRESHOLD", when: When::NotOneOf(&["", "0"]), reason: "every canonical block is persisted at once on profile 1; a threshold defers the durable write (AM35)" },
    Rule { name: "RETH_*", when: When::Set, reason: "reth's flags are set on the command line, where the profile-1 flag rules see them" },
];

/// The default reason for a policed variable without its own entry.
const NOT_ALLOWED: &str = "profile 1 allows no knob outside its allowlist";

/// The environment a process was exec'd with -- what `/proc/<pid>/environ`
/// shows -- captured before the binary writes any variable of its own
/// (`N42_PROFILE`'s knobs, the profile-1 memory defaults, `RUST_BACKTRACE`,
/// `RAYON_NUM_THREADS`), plus the `MALLOC_CONF` the binary itself restarts
/// with, if any.
///
/// Its `Debug` names the variables and never shows a value.
#[derive(Clone, Default)]
pub struct ExecEnv {
    vars: Vec<(OsString, OsString)>,
    own_malloc_conf: Option<String>,
}

impl std::fmt::Debug for ExecEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecEnv")
            .field("names", &self.vars.iter().map(|(name, _)| name).collect::<Vec<_>>())
            .field("own_malloc_conf", &self.own_malloc_conf)
            .finish()
    }
}

impl ExecEnv {
    /// This process's environment, now. Call it as the first statement of
    /// `main`, before anything writes the environment.
    pub fn capture() -> Self {
        Self { vars: std::env::vars_os().collect(), own_malloc_conf: None }
    }

    /// An environment from `(name, value)` pairs (tests, tools).
    pub fn from_vars<I, K, V>(vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<OsString>,
        V: Into<OsString>,
    {
        Self { vars: vars.into_iter().map(|(name, value)| (name.into(), value.into())).collect(), own_malloc_conf: None }
    }

    /// The exact `MALLOC_CONF` this binary restarts itself with
    /// ([`crate::profile1_memory::profile1_malloc_conf`]); `None` for a
    /// binary that sets none, which then refuses any `MALLOC_CONF`.
    ///
    /// A restarted process sees that value as if the operator had set it; an
    /// operator who sets exactly that value starts exactly the same process
    /// (no restart follows, the allocator has the same options), so the two
    /// are not told apart. Any other operator-set `MALLOC_CONF` is refused,
    /// in the first image, before the restart.
    #[must_use]
    pub fn with_own_malloc_conf(mut self, conf: Option<String>) -> Self {
        self.own_malloc_conf = conf;
        self
    }

    /// The captured variables.
    pub fn vars(&self) -> &[(OsString, OsString)] {
        &self.vars
    }
}

/// Refuses, when `is_p1`, an exec-time environment outside profile 1's
/// allowlist. Off profile 1 it accepts everything.
///
/// The policy, by family (a name outside every family is left alone:
/// `RUST_LOG`, `RUST_BACKTRACE`, `HOME`, `PATH`, `TOKIO_WORKER_THREADS`,
/// `RAYON_NUM_THREADS`, `OTEL_*`, ...):
///
/// - `N42_*`: refused, except the [`ALLOWED_ENV`] pairs with exactly their
///   value (`N42_SYNC_ANCHOR=enforce`, `N42_SETTLEMENT_TAGS=split`,
///   `N42_H2_IDENTIFY_PRIVATE=1`, `N42_LATE_REBUILD=1` or `=0`).
///   `N42_PROFILE`, the `N42_P1_*` memory knobs and every bench knob are
///   refused with the rest.
/// - `RETH_*` (reth's clap `env =` names): refused.
/// - `LD_PRELOAD`, `CONSENSUS_SIGNER_PRIVATE_KEY`: refused; `TWIG_NO_SIMD`
///   refused unless exactly `1`.
/// - `MALLOC_CONF`: accepted only byte for byte as the binary sets it itself
///   ([`ExecEnv::with_own_malloc_conf`]); refused otherwise.
///
/// The refusal names the variable and never its value.
pub fn refuse_env(is_p1: bool, env: &ExecEnv) -> Result<(), Profile1Error> {
    if !is_p1 {
        return Ok(());
    }
    let mut vars: Vec<(String, &OsString)> =
        env.vars.iter().map(|(name, value)| (name.to_string_lossy().into_owned(), value)).collect();
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, value) in vars {
        if ALLOWED_ENV.iter().any(|(ok, want)| *ok == name && value.to_str() == Some(*want)) {
            continue;
        }
        let reason = if POLICED_ENV_PREFIXES.iter().any(|prefix| name.starts_with(prefix)) {
            FORBIDDEN_ENV.iter().find(|rule| rule.names(&name)).map_or(NOT_ALLOWED, |rule| rule.reason)
        } else if name == MALLOC_CONF {
            if env.own_malloc_conf.as_deref().is_some_and(|own| value.to_str() == Some(own)) {
                continue;
            }
            "the allocator's options are the binary's own (narenas and background threads, set by its restart)"
        } else if let Some(rule) = REFUSED_ENV.iter().find(|rule| rule.names(&name)) {
            rule.reason
        } else {
            continue;
        };
        return Err(Profile1Error::EnvNotAllowed { name, reason });
    }
    Ok(())
}

/// Command-line flags refused on a profile-1 chain (a trailing `*` matches
/// a flag family). `n42` and `h2_validator` share one table; a flag one of
/// them does not have is never present there (clap and the validator's
/// parser reject unknown flags). `h2_validator`'s own secret and bench flags
/// are refused by `n42_h2_node::p1_args`.
pub const FORBIDDEN_FLAGS: &[Rule] = &[
    Rule { name: "--builder.gaslimit", when: When::Set, reason: "every header's gas limit is config.hotstuff.gasLimit (A23)" },
    Rule { name: "--block-interval-ms", when: When::Set, reason: "pacing is config.hotstuff.blockIntervalMs (A17)" },
    Rule { name: "--timeout-ms", when: When::Set, reason: "the view timers (base, maximum and back-off) come only from the genesis's config.hotstuff.baseTimeoutMs / maxTimeoutMs (A16)" },
    Rule { name: "--fault-tolerance", when: When::Set, reason: "f = (n - 1) / 3 over the genesis set (A3)" },
    Rule { name: "--chain-id", when: When::Set, reason: "the chain id comes from the genesis (A1)" },
    Rule { name: "--genesis", when: When::Set, reason: "the genesis hash is computed from the genesis file (A1)" },
    Rule { name: "--validators", when: When::Set, reason: "the validator set is config.hotstuff.validators (A3, AM5)" },
    Rule { name: "--straggler-grace-ms", when: When::NotOneOf(&["0"]), reason: "the straggler grace sends progress votes, which are not in profile 1 (E9)" },
    Rule { name: "--engine.persistence-threshold", when: When::NotOneOf(&["0"]), reason: "every canonical block is persisted at once on profile 1; a threshold defers the durable write (AM35)" },
    Rule { name: "--engine.memory-block-buffer-target", when: When::NotOneOf(&["0"]), reason: "every canonical block is persisted at once on profile 1; a buffer target defers the durable write (AM35)" },
    Rule { name: "--db.sync-mode", when: When::NotOneOf(&["durable"]), reason: "safe-no-sync and utterly-no-sync skip the durable write (AM35)" },
    Rule { name: "--debug.*", when: When::Set, reason: "the debug flags drive the engine from another source, skip checks or inject reorgs" },
    Rule { name: "--dev", when: When::Set, reason: "dev mode mines on its own; a profile-1 chain's blocks come from the validator" },
    Rule { name: "--auto-mine", when: When::Set, reason: "dev mode mines on its own; a profile-1 chain's blocks come from the validator" },
    Rule { name: "--dev.*", when: When::Set, reason: "the dev flags configure dev mining, an APoS signer key or the old-chain migrator" },
    Rule { name: "--ethstats", when: When::Set, reason: "a member reports to no stats server" },
    Rule { name: "--engine.allow-unwind-canonical-header", when: When::Set, reason: "a committed block is never unwound" },
    Rule { name: "--engine.state-root-fallback", when: When::Set, reason: "the state root is computed one way on profile 1" },
    Rule { name: "--engine.accept-execution-requests-hash", when: When::Set, reason: "a payload carries its execution requests, not only their hash" },
];

/// RPC module lists checked for [`REFUSED_RPC_MODULES`].
pub const RPC_API_FLAGS: &[&str] = &["--http.api", "--ws.api"];

/// RPC modules refused in [`RPC_API_FLAGS`] on profile 1 (compared
/// case-insensitively; `all` turns every one of them on).
pub const REFUSED_RPC_MODULES: &[&str] = &["admin", "debug", "trace", "all"];

/// Those of [`REFUSED_RPC_MODULES`] an explorer node serves.
pub const EXPLORER_RPC_MODULES: &[&str] = &["debug", "trace"];

/// The addresses the public RPC listens on.
const RPC_ADDR_FLAGS: [&str; 2] = ["--http.addr", "--ws.addr"];

/// The value of `rule`'s flag at `args[position]`, when that argument is the
/// flag: `--flag value` (or no value at the end), `--flag=value`, and for a
/// family (`--debug.*`) any member of it.
fn flag_value<'a>(rule: &Rule, args: &'a [String], position: usize) -> Option<(&'a str, &'a str)> {
    let arg = args[position].as_str();
    let (name, inline) = match arg.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (arg, None),
    };
    if !name.starts_with("--") || !rule.names(name) {
        return None;
    }
    let value = inline.unwrap_or_else(|| args.get(position + 1).map_or("", String::as_str));
    Some((name, value))
}

/// Refuses, when `is_p1`, any of [`FORBIDDEN_FLAGS`] in `args` (both
/// `--flag value` and `--flag=value`) and any of [`REFUSED_RPC_MODULES`] in
/// [`RPC_API_FLAGS`]. The refusal names the flag and never its value.
///
/// An explorer node ([`crate::explorer_node`]) may serve
/// [`EXPLORER_RPC_MODULES`]; its HTTP and WS addresses are loopback ones.
/// Its flag is refused on any other genesis.
pub fn refuse_flags(is_p1: bool, args: &[String]) -> Result<(), Profile1Error> {
    let explorer = args.iter().any(|arg| arg.split('=').next() == Some(crate::explorer_node::FLAG));
    if !is_p1 {
        return if explorer {
            Err(Profile1Error::Override {
                name: crate::explorer_node::FLAG.to_owned(),
                detail: String::new(),
                reason: "only a profile-1 chain has explorer nodes; any other serves debug and trace without it",
            })
        } else {
            Ok(())
        };
    }
    for position in 0..args.len() {
        for flag in RPC_ADDR_FLAGS.into_iter().filter(|_| explorer) {
            let rule = Rule { name: flag, when: When::Set, reason: "" };
            if let Some((name, value)) = flag_value(&rule, args, position)
                && !value.parse::<std::net::IpAddr>().is_ok_and(|addr| addr.is_loopback())
            {
                return Err(Profile1Error::Override {
                    name: name.to_owned(),
                    detail: " to an address other than loopback".to_owned(),
                    reason: "an explorer node (--n42.explorer-node) serves its own machine only",
                });
            }
        }
        for rule in FORBIDDEN_FLAGS {
            if let Some((name, value)) = flag_value(rule, args, position)
                && rule.when.refuses(value)
            {
                return Err(Profile1Error::Override { name: name.to_owned(), detail: rule.when.detail(), reason: rule.reason });
            }
        }
        for flag in RPC_API_FLAGS {
            let rule = Rule { name: flag, when: When::Set, reason: "" };
            if let Some((name, value)) = flag_value(&rule, args, position)
                && let Some(module) = value
                    .split(',')
                    .map(str::trim)
                    .filter(|module| !(explorer && EXPLORER_RPC_MODULES.iter().any(|served| served.eq_ignore_ascii_case(module))))
                    .find(|module| REFUSED_RPC_MODULES.iter().any(|refused| refused.eq_ignore_ascii_case(module)))
            {
                return Err(Profile1Error::Override {
                    name: name.to_owned(),
                    detail: format!(" with the {} module", module.to_ascii_lowercase()),
                    reason: "admin, debug and trace (and `all`, which includes them) are not served by a profile-1 member",
                });
            }
        }
    }
    Ok(())
}

/// Refuses, on a profile-1 genesis, an exec-time environment outside the
/// allowlist ([`refuse_env`]) and a forbidden flag in `args`
/// ([`refuse_flags`]). Does nothing on any other genesis (AM10).
pub fn refuse_overrides(genesis: &Genesis, env: &ExecEnv, args: &[String]) -> Result<(), Profile1Error> {
    let is_p1 = is_profile1(genesis);
    refuse_env(is_p1, env)?;
    refuse_flags(is_p1, args)
}

/// [`refuse_overrides`] over `env` (captured first thing in `main`) and this
/// process's command line: the check `n42` (every command with a chain:
/// `node`, `init`, ...), `n42-init-snapshot` and `h2_validator` run once the
/// chain is parsed.
pub fn refuse_process_overrides(genesis: &Genesis, env: &ExecEnv) -> Result<(), Profile1Error> {
    let args: Vec<String> = std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect();
    refuse_overrides(genesis, env, &args)
}

/// The start-up gate, before the binary writes anything into its own
/// environment, applies `N42_PROFILE` or restarts itself for the allocator:
/// when `--chain` in `args` names a profile-1 genesis file
/// ([`crate::profile1_memory::peek_args`]), [`refuse_env`] and
/// [`refuse_flags`]. `N42_PROFILE` is refused here, so none of its knobs is
/// ever applied on profile 1. The authoritative check on the parsed chain
/// ([`refuse_overrides`]) runs again later on the same `env`.
pub fn refuse_start(env: &ExecEnv, args: &[String]) -> Result<(), Profile1Error> {
    let is_p1 = crate::profile1_memory::peek_args(args);
    refuse_env(is_p1, env)?;
    refuse_flags(is_p1, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_chainspec::{qmdb, EthereumHardforks};
    use reth_cli::chainspec::ChainSpecParser as _;
    use std::path::{Path, PathBuf};

    fn genesis_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../chainspec/res/genesis")
    }

    /// The DRAFT profile-1 genesis: section 5 with the amendments' values and
    /// the four dev validators. gov5 cuts the authoritative file; this one
    /// exists to test loading.
    fn draft_path() -> PathBuf {
        genesis_dir().join("n42_profile1_draft.json")
    }

    fn parse(path: &Path) -> eyre::Result<std::sync::Arc<reth_chainspec::ChainSpec>> {
        crate::N42ChainSpecParser::parse(path.to_str().expect("utf-8 path"))
    }

    fn draft() -> std::sync::Arc<reth_chainspec::ChainSpec> {
        parse(&draft_path()).unwrap_or_else(|e| panic!("the draft loads: {e:#}"))
    }

    #[test]
    fn the_draft_loads_with_the_amendments_values() {
        let spec = draft();
        let config = profile1(&spec.genesis).expect("valid").expect("a profile-1 genesis");
        assert_eq!(config.chain_id, 1144);
        assert_eq!(config.validators.len(), 4);
        assert_eq!(config.leader_tenure, 1);
        assert_eq!(config.base_timeout_ms, 24_000);
        assert_eq!(config.max_timeout_ms, 96_000);
        assert_eq!(config.block_interval_ms, 8_000);
        assert_eq!(config.epoch_length, 10_800);
        assert_eq!(config.deferred_execution_depth, 1);
        assert_eq!(config.gas_limit, 480_000_000);
        assert_eq!(config.max_block_bytes, 64 << 20);
        assert_eq!(config.committee_pool.pool_size, 200_000);
        assert_eq!(config.committee_pool.committee_size, 512);
        assert_eq!(config.dev_block_reward_gwei(), 1_000_000_000);
        assert!(!config.dev_faucet_address.is_zero());
        assert_eq!(fixed_gas_limit(&spec.genesis), Some(480_000_000));
        assert_eq!(max_block_bytes(&spec.genesis), Some(64 << 20));
    }

    /// Every switch the node consults reads "on from block 0" (or "off") on
    /// the draft, through the functions the call sites already use.
    #[test]
    fn every_activation_predicate_is_fed_from_the_profile() {
        let spec = draft();
        let g = &spec.genesis;
        let ts = g.timestamp;
        assert!(qmdb::is_profile1(g));
        assert_eq!(qmdb::deferred_execution_time(g), Some(0));
        assert!(qmdb::deferred_execution_active_at(g, ts));
        assert_eq!(qmdb::check_deferred_execution_depth(g), Ok(1));
        assert_eq!(qmdb::deferred_execution_depth_at(g, ts + 1), 1);
        assert!(qmdb::glamsterdam_active_at(g, ts));
        assert!(qmdb::glamsterdam_execution_active_at(g, ts));
        assert!(qmdb::mobile_registry_root_in_header_at(g, ts));
        assert!(qmdb::is_n42_native(g));
        assert_eq!(qmdb::state_scheme(g), qmdb::StateScheme::Qmdb);
        assert!(!qmdb::alt_sig_tx_enabled(g));
        assert!(!qmdb::frame_blocks_enabled(g));
        assert_eq!(qmdb::pq_tx_block(g), Ok(None));
        // AM1: amsterdamTime is gov5's Glamsterdam set, not reth's bundle.
        assert!(!spec.is_amsterdam_active_at_timestamp(ts));
        assert!(spec.is_osaka_active_at_timestamp(ts));
        let header = spec.genesis_header();
        assert_eq!(header.state_root, qmdb::qmdb_genesis_root(g).expect("a root"));
        // gov5's profile-1 genesis (vector V1): element 22 the 0x80 gap, slot
        // number 0, ommers hash zero, the requests hash EIP-7685's sha256 of nothing.
        assert_eq!(header.block_access_list_hash, None);
        assert_eq!(header.slot_number, Some(0));
        assert_eq!(header.ommers_hash, B256::ZERO);
        assert_eq!(header.requests_hash, Some(alloy_eips::eip7685::EMPTY_REQUESTS_HASH));
        assert!(header.extra_data.is_empty());
        assert_eq!(header.gas_limit, 480_000_000);

        let hotstuff = HotStuffGenesisConfig::from_genesis(g).expect("a hotstuff block");
        assert_eq!(hotstuff.profile1(), profile1(g).expect("valid").as_ref(), "the typed config is attached");
        assert_eq!(hotstuff.rotate_on_timeout_view, Some(0));
        assert!(!hotstuff.two_phase_vote_gate, "VoteRules carries the gate on profile 1");
        assert_eq!(hotstuff.vote_rules(), n42_h2_consensus::VoteRules::PROFILE1);
        assert!(hotstuff.interop_v4);
        // AM46 (as AM45 here): base 24000 stays; max 96000 < 5 * 24000 rises.
        assert_eq!(hotstuff.base_timeout, 24_000);
        assert_eq!(hotstuff.max_timeout, 120_000);
        assert_eq!(hotstuff.period, 8);
        assert_eq!(hotstuff.leader_tenure, 1);
        assert_eq!(hotstuff.epoch_length, 10_800);
        let pool = hotstuff.committee_pool.as_ref().expect("a pool");
        assert!(pool.enabled, "A19: always on");
        assert!(pool.config().expect("a seed").is_some());
        assert_eq!(hotstuff.dev_block_reward, U256::from(10u64).pow(U256::from(18)));
        assert_eq!(hotstuff.block_rewards(Address::repeat_byte(7)).len(), 2);
        assert_eq!(ACTIVATIONS.len(), 15);
    }

    /// `amsterdamTime` is mandatory and may be any whole second; the digest
    /// binds it and the genesis header has the same shape.
    #[test]
    fn amsterdam_time_is_any_whole_second_and_bound_by_the_digest() {
        let raw = std::fs::read_to_string(draft_path()).expect("the draft");
        let with = |time: Value| -> Result<Genesis, String> {
            let mut json: Value = serde_json::from_str(&raw).expect("json");
            json["config"]["amsterdamTime"] = time;
            let genesis: Genesis = serde_json::from_value(json).map_err(|err| err.to_string())?;
            profile1(&genesis).map_err(|err| err.to_string())?.expect("a profile-1 genesis");
            Ok(genesis)
        };
        let digest = |g: &Genesis| crate::profile1_digest::genesis_config_digest(g).expect("a digest");
        let (zero, later) = (with(0.into()).expect("0"), with(1_800_974_423u64.into()).expect("a time"));
        assert_eq!(digest(&zero), digest(&draft().genesis), "0 is the draft's");
        let ((zero_hash, zero_bytes), (later_hash, later_bytes)) = (digest(&zero), digest(&later));
        assert_ne!(zero_hash, later_hash);
        assert_eq!(zero_bytes.len(), later_bytes.len());
        assert_eq!(qmdb::glamsterdam_execution_time(&later), Some(1_800_974_423));
        let spec = reth_chainspec::ChainSpec::from(later);
        assert_eq!(spec.genesis_header(), draft().genesis_header(), "the header names no execution time");
        for refused in [Value::Null, "soon".into(), (-1).into(), serde_json::json!(1.5)] {
            assert!(with(refused.clone()).is_err(), "{refused}");
        }
    }

    /// The four fork times before Amsterdam are one number, at most
    /// `amsterdamTime`; it is in the digest and moves no fork of the spec.
    #[test]
    fn the_four_fork_times_are_one_and_move_no_form() {
        use reth_chainspec::EthereumHardforks as _;
        let raw = std::fs::read_to_string(draft_path()).expect("the draft");
        let with = |times: [Value; 4], amsterdam: u64| -> Result<Genesis, String> {
            let mut json: Value = serde_json::from_str(&raw).expect("json");
            for (field, time) in EQUAL_FORK_TIMES.iter().zip(times) {
                json["config"][*field] = time;
            }
            json["config"]["amsterdamTime"] = amsterdam.into();
            let genesis: Genesis = serde_json::from_value(json).map_err(|err| err.to_string())?;
            profile1(&genesis).map_err(|err| err.to_string())?.expect("a profile-1 genesis");
            Ok(genesis)
        };
        let all = |time: u64| std::array::from_fn(|_| time.into());
        let digest = |g: &Genesis| crate::profile1_digest::genesis_config_digest(g).expect("a digest").0;
        let (zero, later) = (with(all(0), 200).expect("0"), with(all(100), 200).expect("a time"));
        assert_ne!(digest(&zero), digest(&later));
        assert!(with(all(200), 200).is_ok());
        assert!(with(all(201), 200).is_err(), "after Amsterdam");
        for one in 0..4 {
            for other in [Value::from(99), Value::Null, "soon".into(), (-1).into(), serde_json::json!(1.5)] {
                let mut times: [Value; 4] = all(100);
                times[one] = other.clone();
                assert!(with(times, 200).is_err(), "{one} {other}");
            }
        }
        assert_eq!([&zero, &later].map(qmdb::first_execution_time), [0, 100]);
        assert!(qmdb::check_execution_time(&later, 99).is_err());
        assert!(qmdb::check_execution_time(&later, 100).is_ok());
        let [zero, later] = [zero, later].map(reth_chainspec::ChainSpec::from);
        assert!(later.is_osaka_active_at_timestamp(0));
        assert_eq!(later.genesis_header(), zero.genesis_header());
        assert_eq!(later.hardforks, zero.hardforks);
    }

    /// Profile 1 always signs H2-v4 (A14): its genesis does not carry
    /// `interopV4`, and one that does is refused when it is parsed, whatever
    /// the value and in either place. `h2_validator` parses it before it
    /// opens its datadir, so there is no profile-1 start under gov5's legacy
    /// signing. Without `n42Profile` the key decides, and its absence means
    /// legacy.
    #[test]
    fn profile1_signs_h2_v4_and_refuses_the_interop_key() {
        let raw = std::fs::read_to_string(draft_path()).expect("the draft");
        let draft: Value = serde_json::from_str(&raw).expect("JSON");
        assert!(draft["config"][HOTSTUFF_KEY].get("interopV4").is_none());
        let signs_v4 = |genesis: &Value| {
            let genesis: Genesis = serde_json::from_value(genesis.clone()).expect("a genesis");
            HotStuffGenesisConfig::from_genesis(&genesis).expect("a hotstuff block").interop_v4
        };
        assert!(signs_v4(&draft));

        for value in [true, false] {
            let mut in_hotstuff = draft.clone();
            in_hotstuff["config"][HOTSTUFF_KEY]["interopV4"] = value.into();
            let mut in_config = draft.clone();
            in_config["config"]["interopV4"] = value.into();
            for (genesis, path) in [(in_hotstuff, "config.hotstuff.interopV4"), (in_config, "config.interopV4")] {
                let err = crate::N42ChainSpecParser::parse(&genesis.to_string()).expect_err("refused");
                let text = format!("{err:#}");
                assert!(text.contains(path) && text.contains("H2-v4 is the only signing profile"), "{text}");
            }
        }

        let mut pre_profile = draft;
        pre_profile["config"].as_object_mut().expect("an object").remove(N42_PROFILE_KEY);
        assert!(!signs_v4(&pre_profile));
    }

    /// A genesis without `n42Profile` is not a profile-1 genesis and none of
    /// this applies to it: every shipped file still reads `None` here (the
    /// parser test in `chainspec.rs` loads each one).
    #[test]
    fn shipped_pre_profile_geneses_are_untouched() {
        let mut checked = 0;
        for dir in [genesis_dir(), genesis_dir().join("gov5")] {
            for entry in std::fs::read_dir(&dir).expect("the genesis directory") {
                let path = entry.expect("an entry").path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
                if path.extension().is_none_or(|e| e != "json")
                    || name == "n42_devnet_validators.json"
                    || name == "n42_profile1_draft.json"
                {
                    continue;
                }
                let spec = parse(&path).unwrap_or_else(|e| panic!("{name}: {e:#}"));
                assert!(!qmdb::is_profile1(&spec.genesis), "{name}");
                assert_eq!(profile1(&spec.genesis), Ok(None), "{name}");
                if let Ok(hotstuff) = HotStuffGenesisConfig::from_genesis(&spec.genesis) {
                    assert!(hotstuff.profile1().is_none(), "{name}");
                    assert_eq!(hotstuff.vote_rules(), n42_h2_consensus::VoteRules::TODAY, "{name}");
                }
                refuse_overrides(
                    &spec.genesis,
                    &ExecEnv::from_vars([("N42_FRAME_BLOCKS", "1"), ("N42_PROFILE", "x22"), ("MALLOC_CONF", "prof:true")]),
                    &["--builder.gaslimit".to_owned(), "1".to_owned(), "--dev".to_owned(), "--http.api=debug".to_owned()],
                )
                .unwrap_or_else(|e| panic!("{name}: {e}"));
                checked += 1;
            }
        }
        assert!(checked >= 20, "{checked}");
    }

    /// Every refused-genesis fixture (V8's refused cases plus this node's
    /// own) is refused by the parser `n42 node`, `n42 init` and
    /// `h2_validator --chain` use, with a message naming the cause.
    #[test]
    fn every_refused_fixture_is_refused_naming_the_cause() {
        const CASES: &[(&str, &str)] = &[
            ("refused_unknown_config_key", "unknown key config.someNewRuleTime"),
            ("refused_unknown_hotstuff_key", "unknown key config.hotstuff.slotMs"),
            ("refused_unknown_validator_key", "unknown key config.hotstuff.validators[2].peerId"),
            ("refused_legacy_deferred_execution_time", "legacy field config.deferredExecutionTime"),
            ("refused_legacy_mobile_anchor_time", "legacy field config.mobileAnchorTime"),
            ("refused_legacy_alt_sig_tx", "legacy field config.altSigTx"),
            ("refused_legacy_frame_blocks", "legacy field config.frameBlocks"),
            ("refused_legacy_eof_time", "legacy field config.eofTime"),
            ("refused_legacy_rotate_on_timeout_view", "legacy field config.hotstuff.rotateOnTimeoutView"),
            ("refused_legacy_period", "legacy field config.hotstuff.period"),
            ("refused_legacy_pool_enabled", "legacy field config.hotstuff.committeePool.enabled"),
            ("refused_missing_leader_tenure", "mandatory field config.hotstuff.leaderTenure is missing"),
            ("refused_missing_epoch_length", "mandatory field config.hotstuff.epochLength is missing"),
            ("refused_missing_deferred_depth", "mandatory field config.hotstuff.deferredExecutionDepth is missing"),
            ("refused_missing_max_block_bytes", "mandatory field config.hotstuff.maxBlockBytes is missing"),
            ("refused_missing_amsterdam_time", "mandatory field config.amsterdamTime is missing"),
            ("refused_missing_state_scheme", "mandatory field config.stateScheme is missing"),
            ("refused_zero_leader_tenure", "config.hotstuff.leaderTenure must be at least 1"),
            ("refused_zero_epoch_length", "config.hotstuff.epochLength must be at least 1"),
            ("refused_max_timeout_below_base", "config.hotstuff.maxTimeoutMs 1000 is below baseTimeoutMs 24000"),
            ("refused_depth_not_implemented", "deferredExecutionDepth must be 1 or 2, found 3"),
            ("refused_gas_limit_mismatch", "differs from the genesis header's gasLimit 480000000"),
            ("refused_nonzero_fork", "config.cancunTime must equal the other three"),
            ("refused_extra_data", "extraData must be the 32-byte configDigest"),
            ("refused_three_validators", "lists 3 validators"),
            ("refused_reward_not_whole_gwei", "1000000000000000001 wei is not a whole number of gwei"),
            ("refused_reward_above_u64_gwei", "above u64::MAX gwei"),
            ("refused_reward_json_number", "config.hotstuff.devBlockReward: JSON number 1000000000000000000 exceeds 2^53-1"),
            ("refused_zero_faucet", "devFaucetAddress must not be the zero address"),
            ("refused_storage_only_alloc", "nonce 0, zero balance and empty code"),
            ("refused_zero_value_storage", "zero-valued storage entry"),
            ("refused_profile_2", "n42Profile = 2"),
            ("refused_profile_string", "n42Profile = \"1\""),
        ];
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1");
        let on_disk = std::fs::read_dir(&dir)
            .expect("the fixture directory")
            .filter(|entry| {
                // Only the refusal fixtures: the directory also holds valid genesis files
                // (genesis_8s_am39.json, used by scripts/profile1-round.sh).
                let path = entry.as_ref().expect("an entry").path();
                path.extension().is_some_and(|e| e == "json") &&
                    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("refused_"))
            })
            .count();
        assert_eq!(on_disk, CASES.len(), "every refusal fixture has a case and every case a fixture");
        for (name, cause) in CASES {
            let err = parse(&dir.join(format!("{name}.json"))).expect_err(name);
            let message = format!("{err:#}");
            assert!(message.contains(cause), "{name}: {message}");
        }
    }

    /// A17 / `AM27a`: any positive block interval loads, sub-second and
    /// non-whole seconds included, and the header rules carry its grid in
    /// milliseconds; zero is still refused.
    #[test]
    fn any_positive_block_interval_is_accepted() {
        let raw = std::fs::read_to_string(draft_path()).expect("the draft");
        let with_interval = |interval: u64| -> String {
            let mut json: Value = serde_json::from_str(&raw).expect("json");
            json["config"]["hotstuff"]["blockIntervalMs"] = serde_json::json!(interval);
            json.to_string()
        };
        for interval in [30, 1_500, 8_500, 8_000] {
            let spec = crate::N42ChainSpecParser::parse(&with_interval(interval))
                .unwrap_or_else(|e| panic!("{interval} ms loads: {e:#}"));
            let config = profile1(&spec.genesis).expect("valid").expect("a profile-1 genesis");
            assert_eq!(config.block_interval_ms, interval);
            let grid = header_rules(&spec.genesis).slot_grid.expect("a grid");
            assert_eq!((grid.genesis_time, grid.interval_ms), (spec.genesis.timestamp, interval));
            assert_eq!(grid.interval_secs().is_some(), interval % 1000 == 0, "{interval}");
        }
        let err = crate::N42ChainSpecParser::parse(&with_interval(0)).expect_err("zero is refused");
        assert!(format!("{err:#}").contains("blockIntervalMs must be at least 1"), "{err:#}");
    }

    // ------------------------------------------------ gov5's vectors (V1, V8) --

    fn gov5_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/gov5")
    }

    /// gov5's published closed key lists (V8 `allowed-keys.json`) are exactly
    /// this node's tables.
    #[test]
    fn gov5_allowed_keys_equal_the_closed_tables() {
        let raw = std::fs::read_to_string(gov5_dir().join("V8/allowed-keys.json")).expect("V8 allowed keys");
        let allowed: Value = serde_json::from_str(&raw).expect("json");
        let keys = |section: &str| -> std::collections::BTreeSet<String> {
            ["mandatory", "optional"]
                .iter()
                .flat_map(|kind| allowed[section][*kind].as_array().expect("a list").iter())
                .map(|key| key.as_str().expect("a key").to_owned())
                .collect()
        };
        let ours = |table: &[&str]| table.iter().map(|key| (*key).to_owned()).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(keys("config"), ours(CONFIG_KEYS));
        assert_eq!(keys("config.hotstuff"), ours(HOTSTUFF_KEYS));
        assert_eq!(keys("config.hotstuff.committeePool"), ours(COMMITTEE_POOL_KEYS));
        assert_eq!(keys("config.hotstuff.validators[]"), ours(VALIDATOR_KEYS));
        // The one optional key on both sides.
        assert_eq!(allowed["config"]["optional"], serde_json::json!(["blobSchedule"]));
    }

    /// gov5's V1 test genesis (the AM22 values) loads through the parser and
    /// [`profile1`].
    #[test]
    fn gov5_genesis_8s_loads() {
        let spec = parse(&gov5_dir().join("V1/genesis_8s.json")).unwrap_or_else(|e| panic!("genesis_8s: {e:#}"));
        let config = profile1(&spec.genesis).expect("valid").expect("a profile-1 genesis");
        assert_eq!(
            (config.chain_id, config.leader_tenure, config.base_timeout_ms, config.max_timeout_ms),
            (1144, 1, 24_000, 96_000)
        );
        assert_eq!((config.block_interval_ms, config.epoch_length, config.deferred_execution_depth), (8_000, 10_800, 1));
        assert_eq!((config.gas_limit, config.max_block_bytes, config.validators.len()), (480_000_000, 64 << 20, 4));
        let hotstuff = HotStuffGenesisConfig::from_genesis(&spec.genesis).expect("a hotstuff block");
        assert_eq!(hotstuff.profile1(), Some(&config));
    }

    /// The chain spec the CLI parses from a profile-1 genesis file carries
    /// gov5's genesis hash (vector V1, and gov5's first mixed genesis, which
    /// is V1 with another timestamp): the QMDB root rewrite reseals with the
    /// N42 header's elements 22-24, not with alloy's hash.
    #[test]
    fn gov5_genesis_hash_through_the_parser() {
        let v1 = gov5_dir().join("V1/genesis_8s.json");
        let spec = parse(&v1).unwrap_or_else(|e| panic!("genesis_8s: {e:#}"));
        let want: alloy_primitives::B256 =
            "0x188e9d930cfd43317416b0f65e8f98240ae686407ba806b854e98428c3b490dc".parse().expect("a hash");
        assert_eq!(spec.genesis_hash(), want);

        let mut json: Value = serde_json::from_str(&std::fs::read_to_string(&v1).expect("read V1")).expect("json");
        json["timestamp"] = Value::String(format!("{:#x}", 1_795_528_800u64));
        let dir = std::env::temp_dir().join(format!("n42-p1-mixed1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let mixed = dir.join("genesis-mixed-1.json");
        std::fs::write(&mixed, serde_json::to_vec(&json).expect("json")).expect("write");
        let spec = parse(&mixed);
        let _ = std::fs::remove_dir_all(&dir);
        let spec = spec.unwrap_or_else(|e| panic!("mixed-1: {e:#}"));
        let want: alloy_primitives::B256 =
            "0x2a74856704e6c7284ac988bb853f583240de721bbe48bcb864643356f2f0c6e5".parse().expect("a hash");
        assert_eq!(spec.genesis_hash(), want);
    }

    /// Each of gov5's 33 refused geneses (V8 `refused/`, gov5's
    /// `internal/testdata/profile1/refused` byte for byte: one bare genesis
    /// per file, named with gov5's error in `expected_errors.json`) is
    /// refused here. gov5's message is informative; this node names the
    /// field its own way.
    #[test]
    fn gov5_refused_cases_are_refused() {
        let dir = gov5_dir().join("V8/refused");
        let expected: std::collections::BTreeMap<String, String> = serde_json::from_str(
            &std::fs::read_to_string(dir.join("expected_errors.json")).expect("V8 expected errors"),
        )
        .expect("a name -> error map");
        let mut files = 0;
        for entry in std::fs::read_dir(&dir).expect("V8 refused") {
            let name = entry.expect("an entry").file_name().into_string().expect("a utf-8 name");
            if name != "expected_errors.json" {
                assert!(expected.contains_key(&name), "{name} has no expected error");
                files += 1;
            }
        }
        assert_eq!(files, expected.len(), "every listed case has its file");
        for (name, gov5_error) in &expected {
            // The parser `n42 node`, `n42 init` and `h2_validator --chain` use.
            let err = parse(&dir.join(name)).expect_err(name);
            println!("{name}: {err:#} (gov5: {gov5_error})");
        }
        assert_eq!(expected.len(), 33);
    }

    fn env(pairs: &[(&str, &str)]) -> ExecEnv {
        ExecEnv::from_vars(pairs.iter().map(|(k, v)| (*k, *v)))
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    /// A value no refusal may print.
    const SECRET: &str = "s3cret-VALUE-0xdeadbeef";

    /// One variable of every refused class.
    const REFUSED_CLASSES: &[&str] = &[
        "N42_PROFILE",
        "N42_PARALLEL_BUILD",
        "N42_CHECK_BEFORE_SLOT",
        "N42_IMPORT_ONCE",
        "N42_COMPACT_BODY",
        "N42_P1_MEMORY",
        "N42_P1_CORES",
        "N42_TWIG_POOL_FLOOR",
        "N42_H2_IDENTIFY_PRIVATE",
        "N42_LATE_REBUILD",
        "N42_HALT_ON_COMMIT_INVALID",
        "N42_MAX_GOSSIP_MB",
        "N42_SYNC_ANCHOR",
        "N42_SETTLEMENT_TAGS",
        "RETH_ENGINE_BACKFILL_THRESHOLD",
        "RETH_DB_SYNC_MODE",
        "TWIG_NO_SIMD",
        "LD_PRELOAD",
        "CONSENSUS_SIGNER_PRIVATE_KEY",
        "MALLOC_CONF",
    ];

    /// The follower's direct import (and with it the execution of a child on
    /// its parent's output) is a bench path: a profile-1 start refuses every
    /// value of both knobs, which is what keeps the carried-fields race of
    /// docs/OPEN_ISSUES.md off chain 94.
    #[test]
    fn profile_1_refuses_the_follower_direct_import_knobs() {
        let own = Some(crate::profile1_memory::profile1_malloc_conf());
        for name in ["N42_FOLLOWER_DIRECT_IMPORT", "N42_FOLLOWER_EXEC_ON_PARENT_OUTPUT", "N42_FOLLOWER_EXEC_EARLY"] {
            for value in ["1", "0", "true", ""] {
                let vars = env(&[(name, value)]).with_own_malloc_conf(own.clone());
                let err = refuse_env(true, &vars).expect_err(name);
                assert!(
                    matches!(&err, Profile1Error::EnvNotAllowed { name: refused, .. } if refused == name),
                    "{name}={value}: {err:?}"
                );
                refuse_env(false, &vars).unwrap_or_else(|err| panic!("{name}={value} off profile 1: {err}"));
            }
        }
    }

    #[test]
    fn every_refused_env_class_is_refused_on_profile_1_only() {
        let own = Some(crate::profile1_memory::profile1_malloc_conf());
        for name in REFUSED_CLASSES {
            let vars = env(&[(name, SECRET), ("RUST_LOG", "info")]).with_own_malloc_conf(own.clone());
            let err = refuse_env(true, &vars).expect_err(name);
            let text = err.to_string();
            assert!(matches!(&err, Profile1Error::EnvNotAllowed { name: refused, .. } if refused == name), "{name}: {err:?}");
            assert!(text.contains(name), "{name}: {text}");
            assert!(!text.contains(SECRET) && !format!("{err:?}").contains(SECRET), "{name} shows its value: {text}");
            refuse_env(false, &vars).unwrap_or_else(|err| panic!("{name} off profile 1: {err}"));
        }
        // The empty value is refused as well: set is set.
        refuse_env(true, &env(&[("N42_BENCH_UNSAFE", "")])).expect_err("an empty N42_*");
        // A name that is not UTF-8 is still seen by its family.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let name = OsString::from_vec(b"N42_\xffX".to_vec());
            refuse_env(true, &ExecEnv::from_vars([(name, OsString::from("1"))])).expect_err("a non-UTF-8 N42_ name");
        }
    }

    #[test]
    fn allowed_values_pass_and_any_other_value_of_an_allowed_name_refuses() {
        let draft = draft();
        let all_allowed = env(&[
            ("N42_SYNC_ANCHOR", "enforce"),
            ("N42_SETTLEMENT_TAGS", "split"),
            ("N42_H2_IDENTIFY_PRIVATE", "1"),
            ("N42_LATE_REBUILD", "1"),
            ("TWIG_NO_SIMD", "1"),
            // Not policed: logging, the shell's own, thread counts.
            ("RUST_LOG", "info,n42=debug"),
            ("RUST_BACKTRACE", "full"),
            ("HOME", "/home/x"),
            ("PATH", "/usr/bin:/bin"),
            ("RAYON_NUM_THREADS", "4"),
            ("TOKIO_WORKER_THREADS", "4"),
            ("n42_lowercase", "1"),
        ]);
        refuse_env(true, &all_allowed).expect("the allowlist");
        refuse_env(true, &env(&[("N42_LATE_REBUILD", "0")])).expect("the late rebuild may be switched off");
        refuse_overrides(&draft.genesis, &all_allowed, &args(&["node", "--chain", "x.json"])).expect("the allowlist");
        for (name, value) in [
            ("N42_SYNC_ANCHOR", "on"),
            ("N42_SYNC_ANCHOR", "Enforce"),
            ("N42_SYNC_ANCHOR", " enforce"),
            ("N42_SYNC_ANCHOR", ""),
            ("N42_SYNC_ANCHOR", "observe"),
            ("N42_SETTLEMENT_TAGS", "legacy"),
            ("N42_SETTLEMENT_TAGS", "SPLIT"),
            ("N42_SETTLEMENT_TAGS", ""),
            ("N42_H2_IDENTIFY_PRIVATE", "0"),
            ("N42_H2_IDENTIFY_PRIVATE", "true"),
            ("N42_LATE_REBUILD", "2"),
            ("N42_LATE_REBUILD", ""),
            ("TWIG_NO_SIMD", "0"),
            ("TWIG_NO_SIMD", "yes"),
            ("TWIG_NO_SIMD", ""),
        ] {
            let err = refuse_env(true, &env(&[(name, value)])).expect_err(name);
            assert!(err.to_string().contains(name), "{name}={value:?}: {err}");
            refuse_env(false, &env(&[(name, value)])).expect("off profile 1");
        }
    }

    #[test]
    fn only_the_binarys_own_malloc_conf_passes() {
        let own = crate::profile1_memory::profile1_malloc_conf();
        let vars = |value: &str| env(&[(MALLOC_CONF, value)]).with_own_malloc_conf(Some(own.clone()));
        // What the restarted image sees.
        refuse_env(true, &vars(&own)).expect("the self-set form");
        for other in [
            "narenas:999,background_thread:true",
            "narenas:8",
            "prof:true",
            "thp:always",
            "",
            &format!("{own},prof:true"),
            &format!("{own} "),
        ] {
            let err = refuse_env(true, &vars(other)).expect_err(other);
            assert!(err.to_string().contains(MALLOC_CONF), "{err}");
            if !other.is_empty() {
                assert!(!err.to_string().contains(other), "{err}");
            }
            refuse_env(false, &vars(other)).expect("off profile 1");
        }
        // A binary that sets no MALLOC_CONF (n42-init-snapshot) accepts none.
        refuse_env(true, &env(&[(MALLOC_CONF, &own)])).expect_err("no own form");
    }

    /// The view timers on profile 1 come from the genesis alone (A16). The
    /// only command-line override `h2_validator` has is `--timeout-ms` (the
    /// base; the maximum and the back-off have no flag), and fleet7 passes it
    /// as `F7_VIEW_TIMEOUT_MS`. The start-up gate, which runs before any
    /// network or journal activity, refuses it in both spellings on the
    /// profile-1 genesis file and accepts it on the fleet7 and devnet files.
    #[test]
    fn view_timer_overrides_are_refused_at_start_on_profile_1_only() {
        let draft = draft_path();
        let draft = draft.to_str().expect("utf-8");
        for flag in [&["--timeout-ms", "6000"][..], &["--timeout-ms=500"]] {
            let mut start = args(&["--chain", draft, "--index", "0"]);
            start.extend(args(flag));
            let err = refuse_start(&env(&[]), &start).expect_err(flag[0]);
            assert!(
                matches!(&err, Profile1Error::Override { name, .. } if name == "--timeout-ms"),
                "{flag:?}: {err:?}"
            );
            let text = err.to_string();
            assert!(text.contains("view timers"), "{text}");
            assert!(text.contains("baseTimeoutMs / maxTimeoutMs"), "{text}");
            assert!(!text.contains("6000") && !text.contains("500"), "{flag:?} shows its value: {text}");
        }
        // Off profile 1 the same flag passes the gate, unchanged.
        for file in ["n42_fleet7.json", "n42_fleet7_bench.json", "n42_devnet.json"] {
            let path = genesis_dir().join(file);
            assert!(path.exists(), "{file}");
            let start = args(&["--chain", path.to_str().expect("utf-8"), "--index", "0", "--timeout-ms", "6000"]);
            refuse_start(&env(&[]), &start).unwrap_or_else(|err| panic!("{file}: {err}"));
        }
        // No variable sets a view timer today; one added later would be an
        // `N42_*` name, which the allowlist refuses on profile 1 and nowhere
        // else.
        for name in ["N42_VIEW_TIMEOUT_MS", "N42_MAX_TIMEOUT_MS", "N42_TIMEOUT_BACKOFF"] {
            let start = args(&["--chain", draft]);
            let err = refuse_start(&env(&[(name, "6000")]), &start).expect_err(name);
            assert!(matches!(&err, Profile1Error::EnvNotAllowed { name: n, .. } if n == name), "{err:?}");
            refuse_env(false, &env(&[(name, "6000")])).expect("off profile 1");
        }
    }

    #[test]
    fn n42_profile_is_refused_on_profile_1_before_it_is_applied() {
        let draft = draft_path();
        let p1_start = args(&["node", "--chain", draft.to_str().expect("utf-8"), "--http"]);
        let err = refuse_start(&env(&[("N42_PROFILE", "x22")]), &p1_start).expect_err("x22 on profile 1");
        assert!(err.to_string().contains("N42_PROFILE"), "{err}");
        // Off profile 1 the same start passes the gate.
        refuse_start(&env(&[("N42_PROFILE", "x22")]), &args(&["node", "--chain", "dev"])).expect("off profile 1");
        refuse_start(&env(&[("N42_PROFILE", "x22")]), &args(&["node"])).expect("no chain");
        // In process: the gate reads the environment the process holds, as
        // `main` captures it first thing, before `apply_or_exit` could write a
        // single knob.
        // SAFETY: test-only; no other test in this crate reads N42_PROFILE.
        unsafe { std::env::set_var("N42_PROFILE", "x22") };
        let captured = ExecEnv::capture();
        // SAFETY: as above.
        unsafe { std::env::remove_var("N42_PROFILE") };
        let err = refuse_start(&captured, &p1_start).expect_err("x22 in this process");
        assert!(matches!(&err, Profile1Error::EnvNotAllowed { name, .. } if name == "N42_PROFILE"), "{err:?}");
        assert!(!err.to_string().contains("x22"), "{err}");
    }

    #[test]
    fn a_forbidden_flag_refuses_on_profile_1_without_its_value() {
        let spec = draft();
        let g = &spec.genesis;
        for flags in [
            &["node", "--builder.gaslimit", "480000000"][..],
            &["node", "--builder.gaslimit=60000000"],
            &["--block-interval-ms", "500"],
            &["--timeout-ms", "6000"],
            &["--fault-tolerance", "0"],
            &["--chain-id", "1144"],
            &["--genesis", "0x00"],
            &["--validators", "v.json"],
            &["--straggler-grace-ms", "600"],
            &["node", "--engine.persistence-threshold", "8"],
            &["node", "--engine.persistence-threshold=2"],
            &["node", "--engine.memory-block-buffer-target", "6"],
            &["node", "--db.sync-mode", "safe-no-sync"],
            &["node", "--db.sync-mode=utterly-no-sync"],
            &["node", "--debug.tip", "0xabc"],
            &["node", "--debug.skip-fcu=4"],
            &["node", "--debug.terminate"],
            &["node", "--dev"],
            &["node", "--auto-mine"],
            &["node", "--dev.block-time", "4s"],
            &["node", "--dev.consensus-signer-private-key", SECRET],
            &["node", "--dev.consensus-signer-private-key=s3cret-VALUE-0xdeadbeef"],
            &["node", "--dev.migrate-old-chain-data-from-rpc", "http://x"],
            &["node", "--ethstats", "n:s@host:1"],
            &["node", "--engine.allow-unwind-canonical-header"],
            &["node", "--engine.state-root-fallback"],
            &["node", "--engine.accept-execution-requests-hash=true"],
            &["node", "--http.api", "eth,net,web3,txpool,debug"],
            &["node", "--http.api=admin"],
            &["node", "--http.api", "eth, Trace"],
            &["node", "--http.api", "all"],
            &["node", "--ws.api", "eth,debug"],
        ] {
            let err = refuse_overrides(g, &env(&[]), &args(flags)).expect_err(flags[flags.len() - 1]);
            let flag = flags.iter().find(|f| f.starts_with("--")).expect("a flag");
            let flag = flag.split('=').next().expect("a name");
            let text = err.to_string();
            assert!(text.contains(flag), "{flags:?}: {text}");
            assert!(!text.contains(SECRET), "{flags:?} shows its value: {text}");
            refuse_flags(false, &args(flags)).expect("off profile 1");
        }
    }

    #[test]
    fn an_explorer_node_serves_traces_on_loopback_only() {
        let refused = |flags: &[&str]| refuse_flags(true, &args(flags)).expect_err(flags[flags.len() - 1]).to_string();
        let node = "--n42.explorer-node";
        for ok in [
            &["node", node, "--http.api", "eth,net,web3,debug,trace", "--ws.api=eth,Debug"][..],
            &["node", "--http.api=debug", "--http.addr", "127.0.0.1", "--ws.addr=::1", node],
        ] {
            refuse_flags(true, &args(ok)).expect(ok[ok.len() - 1]);
        }
        for (flags, named) in [
            (&["node", node, "--http.api", "eth,admin"][..], "--http.api"),
            (&["node", node, "--ws.api", "all"], "--ws.api"),
            (&["node", node, "--http.addr", "0.0.0.0"], "--http.addr"),
            (&["node", node, "--http.addr=::"], "--http.addr"),
            (&["node", node, "--ws.addr", "192.0.2.1", "--http.api", "debug"], "--ws.addr"),
            (&["node", node, "--ws.addr"], "--ws.addr"),
            (&["node", node, "--dev"], "--dev"),
            // Without the flag as before.
            (&["node", "--http.api", "debug"], "--http.api"),
        ] {
            assert!(refused(flags).contains(named), "{flags:?}");
        }
        refuse_flags(true, &args(&["node", "--http.addr", "0.0.0.0"])).expect("a member's address is its own matter");
        assert!(refuse_flags(false, &args(&["node", node])).is_err());
    }

    #[test]
    fn standard_flags_pass_on_profile_1() {
        let spec = draft();
        refuse_overrides(
            &spec.genesis,
            &env(&[]),
            &args(&[
                "node", "--chain", "x.json", "--straggler-grace-ms", "0", "--http", "--genesis-extra", "1", "--builder.extradata", "n42",
                "--http.api", "eth,net,web3,txpool", "--ws.api=eth", "--development-notes", "--devp2p-x", "--debugx",
                "--engine.state-root-task-timeout", "1s",
                // AM35: 0 and durable are what profile 1 runs anyway.
                "--engine.persistence-threshold", "0", "--engine.memory-block-buffer-target=0", "--db.sync-mode", "durable",
            ]),
        )
        .expect("nothing forbidden");
    }
}
