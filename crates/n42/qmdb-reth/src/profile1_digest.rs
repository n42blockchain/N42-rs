// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The profile-1 `configDigest` (standard amendment AM39, version 1).
//!
//! A profile-1 genesis binds its consensus configuration into the genesis
//! hash: `extraData` is exactly
//! `keccak256("N42P1CFG" || 0x01 || fields)`, with the fields of AM39's
//! table read from the genesis `config` as written, no default applied.
//! The reference encoder is `scripts/p1-config-digest.py`; gov5's is
//! `params/profile1_digest.go`.
//!
//! - [`config_digest`] encodes a `config` object (raw JSON from the file, or
//!   the parsed config serialised back): every field of the table must be
//!   present and non-null, or the config is refused naming every missing one
//!   before anything is encoded.
//! - [`check_extra_data`] refuses an `extraData` that is not exactly the
//!   32-byte digest (empty, another length or another value).
//! - [`check_genesis_config_digest`] is the strict check `n42 init` and
//!   `n42 node` apply: P4 ([`crate::profile1::profile1`]) first, then the
//!   digest. The chain spec parser accepts an empty `extraData` so that the
//!   pre-AM39 vectors (V1-V11) still replay; a non-empty one must already be
//!   the digest there.

use alloy_genesis::Genesis;
use alloy_primitives::{keccak256, B256, U256};
use reth_chainspec::qmdb::PQ_TX_BLOCK_KEY;
use serde_json::{Map, Value};

use crate::profile1::{Profile1Error, N42_PROFILE_KEY};

/// The pre-image's leading bytes.
pub const CONFIG_DIGEST_MAGIC: &[u8; 8] = b"N42P1CFG";

/// The encoding version of a config without `pqTxBlock`.
pub const CONFIG_DIGEST_VERSION: u8 = 1;

/// The encoding version of a config with `pqTxBlock`, whose height follows
/// at the very end as 8 big-endian bytes.
pub const CONFIG_DIGEST_VERSION_PQ: u8 = 2;

/// The Ethereum fork blocks of the table (fields 4-14), in encoding order.
const FORK_BLOCKS: &[&str] = &[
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

/// The fork times of the table (fields 17-21), in encoding order.
const FORK_TIMES: &[&str] = &["shanghaiTime", "cancunTime", "pragueTime", "osakaTime", "amsterdamTime"];

/// `blobSchedule`'s keys: exactly these, in this order (field 22).
const BLOB_FORKS: &[&str] = &["cancun", "prague", "osaka"];

/// Each `blobSchedule` entry's encoded keys, in encoding order.
const BLOB_KEYS: &[&str] = &["target", "max", "baseFeeUpdateFraction"];

/// Every `config` key the table names, in table order.
const CONFIG_FIELDS: &[&str] = &[
    "chainId",
    "n42Profile",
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
    "hotstuff",
];

/// The `config.hotstuff` u64 fields (26-33), in encoding order.
const HOTSTUFF_U64: &[&str] = &[
    "leaderTenure",
    "baseTimeoutMs",
    "maxTimeoutMs",
    "blockIntervalMs",
    "epochLength",
    "deferredExecutionDepth",
    "gasLimit",
    "maxBlockBytes",
];

/// Every `config.hotstuff` key the table names.
const HOTSTUFF_FIELDS: &[&str] = &[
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

/// Every `config.hotstuff.committeePool` key the table names.
const POOL_FIELDS: &[&str] = &["seedHex", "poolSize", "committeeSize", "rampBlocks"];

fn invalid(path: impl Into<String>, reason: impl Into<String>) -> Profile1Error {
    Profile1Error::Invalid { path: path.into(), reason: reason.into() }
}

/// A field's value (`null` when absent; presence is checked first).
fn field(object: &Map<String, Value>, key: &str) -> Value {
    object.get(key).cloned().unwrap_or(Value::Null)
}

/// Present and not `null`.
fn present(object: &Map<String, Value>, key: &str) -> bool {
    object.get(key).is_some_and(|value| !value.is_null())
}

fn as_object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, Profile1Error> {
    value.as_object().ok_or_else(|| invalid(path, "must be an object"))
}

/// The largest integer a JSON number literal may carry (2^53 - 1): larger
/// values must be strings, since Go's `encoding/json`, JavaScript and jq
/// read numbers through float64 (AM39 integer rule 2).
pub const MAX_JSON_NUMBER: u64 = (1 << 53) - 1;

/// A canonical non-negative integer of at most `bits` bits (AM39 integer
/// rules 1 and 2): a JSON number literal up to [`MAX_JSON_NUMBER`], a
/// decimal string ("0", or digits with no leading zero) or a hex string (a
/// lowercase "0x" and at least one hex digit, no leading zero, "0x0" for
/// zero; the digits in either case). Refused: "00", "007", "0x00", "0x",
/// "0X1f", a sign, whitespace, fractions, exponents and overflow.
fn uint(value: &Value, path: &str, bits: usize) -> Result<U256, Profile1Error> {
    let bad = || {
        invalid(
            path,
            format!("{value} is not a canonical non-negative integer (a JSON number up to 2^53-1, \"0\" or decimal digits with no leading zero, or \"0x\" hex with no leading zero) (AM39)"),
        )
    };
    let parsed = match value {
        // Without serde_json's arbitrary precision a fraction or exponent
        // prints with a '.' or 'e', a negative with '-', and a literal above
        // u64 as a float: each fails the digit grammar.
        Value::Number(number) => {
            let text = number.to_string();
            if !is_canonical_decimal(&text) {
                return Err(bad());
            }
            let parsed = U256::from_str_radix(&text, 10).map_err(|_| bad())?;
            if parsed > U256::from(MAX_JSON_NUMBER) {
                return Err(invalid(
                    path,
                    format!("the number literal {value} is above 2^53-1; write it as a string (AM39)"),
                ));
            }
            parsed
        }
        Value::String(text) => {
            if let Some(hex) = text.strip_prefix("0x") {
                if !is_digits(hex, 16) || (hex.len() > 1 && hex.starts_with('0')) {
                    return Err(bad());
                }
                U256::from_str_radix(hex, 16).map_err(|_| bad())?
            } else {
                if !is_canonical_decimal(text) {
                    return Err(bad());
                }
                U256::from_str_radix(text, 10).map_err(|_| bad())?
            }
        }
        _ => return Err(bad()),
    };
    if parsed.bit_len() > bits {
        return Err(invalid(path, format!("{value} does not fit {bits} bits")));
    }
    Ok(parsed)
}

/// "0", or decimal digits with no leading zero.
fn is_canonical_decimal(text: &str) -> bool {
    text == "0" || (is_digits(text, 10) && !text.starts_with('0'))
}

fn u64_value(value: &Value, path: &str) -> Result<u64, Profile1Error> {
    let parsed = uint(value, path, 64)?;
    u64::try_from(parsed).map_err(|_| invalid(path, format!("{value} does not fit 64 bits")))
}

fn is_digits(text: &str, radix: u32) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_digit(radix))
}

/// Raw bytes of a fixed length from a hex string (`0x` optional).
fn fixed(value: &Value, path: &str, len: usize) -> Result<Vec<u8>, Profile1Error> {
    let text = value.as_str().ok_or_else(|| invalid(path, "must be a hex string"))?;
    let bytes = alloy_primitives::hex::decode(text.strip_prefix("0x").unwrap_or(text))
        .map_err(|_| invalid(path, format!("{text:?} is not {len} bytes of hex")))?;
    if bytes.len() != len {
        return Err(invalid(path, format!("{text:?} is not {len} bytes of hex")));
    }
    Ok(bytes)
}

/// A one-byte length, then ASCII.
fn text(value: &Value, path: &str) -> Result<Vec<u8>, Profile1Error> {
    let text = value.as_str().ok_or_else(|| invalid(path, "must be a string"))?;
    if !text.is_ascii() || text.len() > 255 {
        return Err(invalid(path, "must be ASCII of at most 255 bytes"));
    }
    let len = u8::try_from(text.len()).map_err(|_| invalid(path, "must be ASCII of at most 255 bytes"))?;
    let mut out = Vec::with_capacity(text.len() + 1);
    out.push(len);
    out.extend_from_slice(text.as_bytes());
    Ok(out)
}

/// The genesis header fields the standard names (the top level).
const HEADER_KEYS: &[&str] = &[
    "config",
    "nonce",
    "timestamp",
    "extraData",
    "gasLimit",
    "difficulty",
    "mixHash",
    "coinbase",
    "alloc",
    "number",
    "gasUsed",
    "parentHash",
    "baseFeePerGas",
    "excessBlobGas",
    "blobGasUsed",
    "stateRoot",
    "transactionsTrie",
    "receiptTrie",
    "hash",
    "miners",
    "slotNumber",
];

/// An alloc account's fields.
const ACCOUNT_KEYS: &[&str] = &["balance", "nonce", "code", "storage"];

/// Whether a raw genesis declares a profile (`config.n42Profile`, in any
/// case, so a case variant cannot step around P4 and AM39: the key rules
/// then refuse the variant).
pub fn raw_declares_profile(genesis: &Value) -> bool {
    genesis
        .get("config")
        .and_then(Value::as_object)
        .is_some_and(|config| config.keys().any(|key| key.eq_ignore_ascii_case(N42_PROFILE_KEY)))
}

/// AM39's file rules, on the text as written, before any decoding:
/// - no JSON number literal above 2^53-1 anywhere (alloc included);
/// - no key twice in one JSON object anywhere;
/// - no key that differs only in case from a key the standard names at that
///   level (top, `config`, `hotstuff`, `committeePool`, `validators[]`,
///   `blobSchedule` and its entries, an alloc account): refused, never
///   normalised;
/// - rule 3a: alloc keys compare as 20-byte addresses (`0x` optional, any
///   case), an account's storage keys as 32-byte slots, so two spellings of
///   one address or slot are a duplicate.
pub fn check_raw_keys(raw: &str) -> Result<(), Profile1Error> {
    use serde::de::DeserializeSeed as _;
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    Scan { path: String::new() }.deserialize(&mut deserializer).map_err(|e| invalid("genesis", e.to_string()))?;
    deserializer.end().map_err(|e| invalid("genesis", e.to_string()))
}

/// The keys the standard names at `path` (arrays as `[]`).
fn level_keys(path: &str) -> &'static [&'static str] {
    match path {
        "" => HEADER_KEYS,
        "config" => crate::profile1::CONFIG_KEYS,
        "config.hotstuff" => crate::profile1::HOTSTUFF_KEYS,
        "config.hotstuff.committeePool" => crate::profile1::COMMITTEE_POOL_KEYS,
        "config.hotstuff.validators[]" => crate::profile1::VALIDATOR_KEYS,
        "config.blobSchedule" => BLOB_FORKS,
        _ if path.strip_prefix("config.blobSchedule.").is_some_and(|rest| !rest.contains('.')) => BLOB_KEYS,
        _ if path.strip_prefix("alloc.").is_some_and(|rest| !rest.contains('.')) => ACCOUNT_KEYS,
        _ => &[],
    }
}

/// Rule 3a: the width a key at `path` is compared at, as a value, when it
/// is one (alloc: 20-byte addresses; an account's storage: 32-byte slots).
fn value_key_width(path: &str) -> Option<usize> {
    if path == "alloc" {
        return Some(20);
    }
    let account = path.strip_prefix("alloc.")?.strip_suffix(".storage")?;
    (!account.contains('.')).then_some(32)
}

/// A key's value as a `width`-byte big-endian integer: hex with an optional
/// `0x`, any case. `None` when it is not one (left to the parser).
fn key_value(key: &str, width: usize) -> Option<U256> {
    let hex = key.strip_prefix("0x").or_else(|| key.strip_prefix("0X")).unwrap_or(key);
    if !is_digits(hex, 16) || hex.trim_start_matches('0').len() > 2 * width {
        return None;
    }
    U256::from_str_radix(hex, 16).ok()
}

/// One JSON value at `path`, scanned for AM39's file rules.
struct Scan {
    path: String,
}

impl Scan {
    fn number<E: serde::de::Error>(&self, text: impl std::fmt::Display, magnitude_ok: bool) -> Result<(), E> {
        if magnitude_ok {
            Ok(())
        } else {
            Err(E::custom(format!(
                "{}: JSON number {text} exceeds 2^53-1; write it as a string (AM39)",
                self.at()
            )))
        }
    }

    fn at(&self) -> &str {
        if self.path.is_empty() { "genesis" } else { &self.path }
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for Scan {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Scan {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<(), E> {
        self.number(value, value.unsigned_abs() <= MAX_JSON_NUMBER)
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<(), E> {
        self.number(value, value <= MAX_JSON_NUMBER)
    }

    #[allow(clippy::cast_precision_loss)] // 2^53-1 is exact in f64
    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<(), E> {
        self.number(value, value.abs() <= MAX_JSON_NUMBER as f64)
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let path = format!("{}[]", self.path);
        while seq.next_element_seed(Self { path: path.clone() })?.is_some() {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        use serde::de::Error as _;
        let names = level_keys(&self.path);
        let optional = (self.path == "config").then_some(&PQ_TX_BLOCK_KEY);
        let width = value_key_width(&self.path);
        let mut seen = std::collections::HashSet::new();
        let mut values: std::collections::HashMap<U256, String> = std::collections::HashMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.contains(&key) {
                return Err(A::Error::custom(format!("{}: duplicate key {key:?} refused (AM39)", self.at())));
            }
            if let Some(spec) = names.iter().chain(optional).find(|spec| **spec != key && spec.eq_ignore_ascii_case(&key)) {
                return Err(A::Error::custom(format!(
                    "{}: key {key:?} differs only in case from {spec:?}: refused, never normalised (AM39)",
                    self.at()
                )));
            }
            if let Some(width) = width
                && let Some(value) = key_value(&key, width)
            {
                if let Some(first) = values.get(&value) {
                    let what = if width == 20 { "address" } else { "slot" };
                    return Err(A::Error::custom(format!(
                        "{}: duplicate key: {first:?} and {key:?} name the same {what} (AM39 rule 3a)",
                        self.at()
                    )));
                }
                values.insert(value, key.clone());
            }
            let path = if self.path.is_empty() { key.clone() } else { format!("{}.{key}", self.path) };
            map.next_value_seed(Self { path })?;
            seen.insert(key);
        }
        Ok(())
    }
}

/// The `configDigest` of a genesis `config` object and its pre-image.
///
/// Every field of the AM39 table must be present and non-null: a config that
/// omits any is refused, naming all of them, before anything is encoded. A
/// `blobSchedule` key other than `cancun`, `prague`, `osaka` refuses it too.
pub fn config_digest(config: &Map<String, Value>) -> Result<(B256, Vec<u8>), Profile1Error> {
    let hotstuff = match config.get("hotstuff") {
        Some(value) if !value.is_null() => Some(as_object(value, "config.hotstuff")?),
        _ => None,
    };
    let pool = match hotstuff.and_then(|hs| hs.get("committeePool")) {
        Some(value) if !value.is_null() => Some(as_object(value, "config.hotstuff.committeePool")?),
        _ => None,
    };
    let blobs = match config.get("blobSchedule") {
        Some(value) if !value.is_null() => Some(as_object(value, "config.blobSchedule")?),
        _ => None,
    };

    // Presence first, over the whole table.
    let mut missing: Vec<String> = CONFIG_FIELDS.iter().filter(|k| !present(config, k)).map(|k| (*k).to_owned()).collect();
    if let Some(hs) = hotstuff {
        missing.extend(HOTSTUFF_FIELDS.iter().filter(|k| !present(hs, k)).map(|k| format!("hotstuff.{k}")));
    }
    if let Some(pool) = pool {
        missing.extend(POOL_FIELDS.iter().filter(|k| !present(pool, k)).map(|k| format!("hotstuff.committeePool.{k}")));
    }
    let mut entries = Vec::with_capacity(BLOB_FORKS.len());
    if let Some(blobs) = blobs {
        if let Some(key) = blobs.keys().find(|key| !BLOB_FORKS.contains(&key.as_str())) {
            return Err(invalid(
                "config.blobSchedule",
                format!("key {key:?} refused: exactly {} (AM39)", BLOB_FORKS.join(", ")),
            ));
        }
        for fork in BLOB_FORKS {
            match blobs.get(*fork) {
                Some(value) if !value.is_null() => {
                    let entry = as_object(value, &format!("config.blobSchedule.{fork}"))?;
                    missing.extend(
                        BLOB_KEYS.iter().filter(|k| !present(entry, k)).map(|k| format!("blobSchedule.{fork}.{k}")),
                    );
                    entries.push(entry);
                }
                _ => missing.push(format!("blobSchedule.{fork}")),
            }
        }
    }
    if !missing.is_empty() {
        return Err(Profile1Error::DigestMissing(missing.join(", ")));
    }
    // Present by the check above.
    let (Some(hs), Some(pool)) = (hotstuff, pool) else {
        return Err(Profile1Error::DigestMissing("hotstuff".into()));
    };

    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(CONFIG_DIGEST_MAGIC);
    let pq_tx_block = config.get(PQ_TX_BLOCK_KEY);
    out.push(if pq_tx_block.is_some() { CONFIG_DIGEST_VERSION_PQ } else { CONFIG_DIGEST_VERSION });
    out.extend_from_slice(&u64_value(&field(config, "chainId"), "config.chainId")?.to_be_bytes());
    let profile = uint(&field(config, "n42Profile"), "config.n42Profile", 8)?;
    out.push(u8::try_from(profile).map_err(|_| invalid("config.n42Profile", "does not fit 8 bits"))?);
    for key in FORK_BLOCKS {
        out.extend_from_slice(&u64_value(&field(config, key), &format!("config.{key}"))?.to_be_bytes());
    }
    let ttd = uint(&field(config, "terminalTotalDifficulty"), "config.terminalTotalDifficulty", 256)?;
    out.extend_from_slice(&ttd.to_be_bytes::<32>());
    match config.get("terminalTotalDifficultyPassed") {
        Some(Value::Bool(passed)) => out.push(u8::from(*passed)),
        other => {
            return Err(invalid(
                "config.terminalTotalDifficultyPassed",
                format!("must be a JSON bool, found {}", other.cloned().unwrap_or(Value::Null)),
            ))
        }
    }
    for key in FORK_TIMES {
        out.extend_from_slice(&u64_value(&field(config, key), &format!("config.{key}"))?.to_be_bytes());
    }
    for (fork, entry) in BLOB_FORKS.iter().zip(&entries) {
        for key in BLOB_KEYS {
            out.extend_from_slice(
                &u64_value(&field(entry, key), &format!("config.blobSchedule.{fork}.{key}"))?.to_be_bytes(),
            );
        }
    }
    out.extend(text(&field(config, "consensus"), "config.consensus")?);
    out.extend(text(&field(config, "stateScheme"), "config.stateScheme")?);

    let validators = hs
        .get("validators")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("config.hotstuff.validators", "must be an array"))?;
    let count = u16::try_from(validators.len())
        .map_err(|_| invalid("config.hotstuff.validators", format!("{} entries exceed a u16 count", validators.len())))?;
    out.extend_from_slice(&count.to_be_bytes());
    for (index, validator) in validators.iter().enumerate() {
        let path = format!("config.hotstuff.validators[{index}]");
        let validator = as_object(validator, &path)?;
        for key in ["address", "blsKey"] {
            if !present(validator, key) {
                return Err(Profile1Error::DigestMissing(format!("hotstuff.validators[{index}].{key}")));
            }
        }
        out.extend(fixed(&field(validator, "address"), &format!("{path}.address"), 20)?);
        out.extend(fixed(&field(validator, "blsKey"), &format!("{path}.blsKey"), 48)?);
    }
    for key in HOTSTUFF_U64 {
        out.extend_from_slice(&u64_value(&field(hs, key), &format!("config.hotstuff.{key}"))?.to_be_bytes());
    }
    let pool_path = "config.hotstuff.committeePool";
    out.extend(fixed(&field(pool, "seedHex"), &format!("{pool_path}.seedHex"), 32)?);
    for key in ["poolSize", "committeeSize", "rampBlocks"] {
        out.extend_from_slice(&u64_value(&field(pool, key), &format!("{pool_path}.{key}"))?.to_be_bytes());
    }
    let reward = uint(&field(hs, "devBlockReward"), "config.hotstuff.devBlockReward", 256)?;
    out.extend_from_slice(&reward.to_be_bytes::<32>());
    out.extend(fixed(&field(hs, "devFaucetAddress"), "config.hotstuff.devFaucetAddress", 20)?);
    if let Some(height) = pq_tx_block {
        if !height.is_number() {
            return Err(invalid("config.pqTxBlock", format!("must be a JSON number, found {height}")));
        }
        out.extend_from_slice(&u64_value(height, "config.pqTxBlock")?.to_be_bytes());
    }

    Ok((keccak256(&out), out))
}

/// The `configDigest` of a genesis as this node parsed it: its `config`
/// serialised back (alloy writes only the typed fields the file set, and
/// keeps every other field as written), so an omitted field stays omitted.
pub fn genesis_config_digest(genesis: &Genesis) -> Result<(B256, Vec<u8>), Profile1Error> {
    let config = serde_json::to_value(&genesis.config).map_err(|e| invalid("config", e.to_string()))?;
    config_digest(as_object(&config, "config")?)
}

/// The `configDigest` of a genesis file's text, from its `config` object as
/// written (no client parsing in between).
pub fn raw_genesis_config_digest(raw: &str) -> Result<(B256, Vec<u8>), Profile1Error> {
    let genesis: Value = serde_json::from_str(raw).map_err(|e| invalid("genesis", e.to_string()))?;
    let config = genesis.get("config").ok_or_else(|| Profile1Error::DigestMissing("config".into()))?;
    config_digest(as_object(config, "config")?)
}

/// Refuses an `extraData` that is not exactly the 32-byte `digest`: empty,
/// another length or another value.
pub fn check_extra_data(extra: &[u8], digest: B256) -> Result<(), Profile1Error> {
    if extra.len() != B256::len_bytes() {
        return Err(Profile1Error::ExtraDataLength { digest, len: extra.len() });
    }
    if extra != digest.as_slice() {
        return Err(Profile1Error::ExtraDataMismatch { extra: extra.to_vec().into(), digest });
    }
    Ok(())
}

/// The strict AM39 check of `n42 init` and every `n42 node` start: on a
/// profile-1 genesis, P4 first, then `extraData` must be exactly the
/// `configDigest` of the config (an empty one is refused). Any other chain
/// passes.
pub fn check_genesis_config_digest(genesis: &Genesis) -> Result<(), Profile1Error> {
    if crate::profile1::profile1(genesis)?.is_none() {
        return Ok(());
    }
    check_stored_genesis(genesis, &genesis.extra_data)
}

/// The start-up check against the database: the stored genesis header's
/// `extraData` must be the `configDigest` of the chain's config. Any chain
/// that does not declare profile 1 passes.
pub fn check_stored_genesis(genesis: &Genesis, stored_extra_data: &[u8]) -> Result<(), Profile1Error> {
    if !crate::profile1::is_profile1(genesis) {
        return Ok(());
    }
    let (digest, _) = genesis_config_digest(genesis)?;
    check_extra_data(stored_extra_data, digest)
}

/// The full start-up check of the stored genesis header (AM39), run once the
/// database is open and before the engine and RPC start: on a profile-1
/// chain the stored header 0 hashes to the genesis hash of the running
/// config, and its `extraData` is that config's `configDigest`.
pub fn check_stored_genesis_header(
    genesis: &Genesis,
    stored_hash: B256,
    stored_extra_data: &[u8],
    config_genesis_hash: B256,
) -> Result<(), Profile1Error> {
    if !crate::profile1::is_profile1(genesis) {
        return Ok(());
    }
    check_stored_genesis(genesis, stored_extra_data)?;
    if stored_hash != config_genesis_hash {
        return Err(invalid(
            "genesis",
            format!("the stored header 0 hashes to {stored_hash}, not this config's genesis {config_genesis_hash} (AM39)"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_cli::chainspec::ChainSpecParser as _;
    use std::path::{Path, PathBuf};

    /// gov5's AM39 vectors (`internal/testdata/profile1/am39` at b2f80d90,
    /// byte for byte; the seven matrix geneses equal the gate6 copies).
    fn am39_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/gov5/am39")
    }

    fn parse(path: &Path) -> eyre::Result<std::sync::Arc<reth_chainspec::ChainSpec>> {
        crate::N42ChainSpecParser::parse(path.to_str().expect("utf-8 path"))
    }

    fn raw_config(path: &Path) -> Map<String, Value> {
        let genesis: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("json");
        genesis["config"].as_object().expect("a config").clone()
    }

    #[test]
    fn keccak_matches_the_reference_self_checks() {
        assert_eq!(
            keccak256(b"").to_string(),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            keccak256(b"abc").to_string(),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    /// The matrix geneses: 779-byte pre-images and gov5's digests, from the
    /// raw file and from the config as this node parsed it. Their extraData
    /// is empty: the parser accepts them (V1-V11 replay), the strict check
    /// of `n42 init` / `n42 node` refuses them.
    #[test]
    fn matrix_geneses_match_gov5s_expected_digests() {
        let expected: std::collections::BTreeMap<String, Value> = serde_json::from_str(
            &std::fs::read_to_string(am39_dir().join("expected_digests.json")).expect("expected digests"),
        )
        .expect("a name -> digest map");
        assert_eq!(expected.len(), 7);
        for (name, want) in &expected {
            let path = am39_dir().join(name);
            let want_digest: B256 = want["configDigest"].as_str().expect("a digest").parse().expect("a hash");
            let (digest, encoding) = config_digest(&raw_config(&path)).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(encoding.len(), 779, "{name}");
            assert_eq!(want["encodingBytes"], serde_json::json!(779), "{name}");
            assert_eq!(digest, want_digest, "{name}");
            let spec = parse(&path).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            let (typed, typed_encoding) = genesis_config_digest(&spec.genesis).expect("typed digest");
            assert_eq!((typed, typed_encoding), (digest, encoding), "{name}: parsed config encodes the same");
            let err = check_genesis_config_digest(&spec.genesis).expect_err(name);
            assert!(err.to_string().contains("must be the 32-byte configDigest"), "{name}: {err}");
            assert!(err.to_string().contains("got 0 bytes"), "{name}: {err}");
        }
        let digest = |name: &str| config_digest(&raw_config(&am39_dir().join(name))).expect("a digest").0;
        assert_eq!(
            digest("genesis-mxd1.json").to_string(),
            "0x133acd14036c095908ef898daae688cb3e47e8054ee5dfc1c2f40b50cd51fb8e"
        );
        assert_eq!(
            digest("genesis-mxd2.json").to_string(),
            "0x9d4cddff7852cdbdeeaa8fbe8e9fa88c8fd46b2d454382ef32cdb45b2d97f8d3"
        );
    }

    /// mxa1 with extraData = its digest: loads, passes the strict check, and
    /// hashes to gov5's genesis hash (0xc9fbc5b6...ab01); with an empty
    /// extraData both clients give 0x2e52b4ef...270e.
    #[test]
    fn mxa1_am39_genesis_hash() {
        let empty = parse(&am39_dir().join("genesis-mxa1.json")).expect("mxa1 loads");
        assert_eq!(
            empty.genesis_hash().to_string(),
            "0x2e52b4efdb5c522b4cacfa9aa799c3c243f930169f4db8030edcfab89d05270e"
        );
        let spec = parse(&am39_dir().join("genesis-mxa1-am39.json")).unwrap_or_else(|e| panic!("mxa1-am39: {e:#}"));
        check_genesis_config_digest(&spec.genesis).expect("the digest is the extraData");
        check_stored_genesis(&spec.genesis, &spec.genesis_header().extra_data).expect("stored header");
        // The start-up check of header 0 (main.rs, on_component_initialized).
        let header = spec.genesis_header();
        check_stored_genesis_header(&spec.genesis, spec.genesis_hash(), &header.extra_data, spec.genesis_hash())
            .expect("the stored header of this config");
        let err = check_stored_genesis_header(&spec.genesis, empty.genesis_hash(), &header.extra_data, spec.genesis_hash())
            .expect_err("another stored genesis");
        assert!(err.to_string().contains("not this config's genesis"), "{err}");
        let err = check_stored_genesis_header(&spec.genesis, spec.genesis_hash(), &[], spec.genesis_hash())
            .expect_err("an empty stored extraData");
        assert!(err.to_string().contains("got 0 bytes"), "{err}");
        let mxd1 = parse(&am39_dir().join("genesis-mxd1.json")).expect("mxd1 loads");
        let err = check_stored_genesis_header(&mxd1.genesis, spec.genesis_hash(), &header.extra_data, spec.genesis_hash())
            .expect_err("a stored header of another config");
        assert!(err.to_string().contains("is not the configDigest"), "{err}");
        assert_eq!(
            spec.genesis_header().extra_data.as_ref(),
            "0x062330ca91e77245f8d629c1ceb3c7309bf2c765efe59a2a064aaf8156fca358".parse::<B256>().expect("hash").as_slice()
        );
        let hash = spec.genesis_hash().to_string();
        println!("mxa1-am39 genesis hash {hash}");
        assert!(hash.starts_with("0xc9fbc5b6") && hash.ends_with("ab01"), "{hash}");
        assert_eq!(hash, MXA1_AM39_GENESIS_HASH);
    }

    /// The shared vector of `pqTxBlock`: without the key every byte is as
    /// before; with it the version byte is 2 and the height is at the end.
    #[test]
    fn pq_tx_block_is_bound_by_the_digest() {
        let vector: Value = serde_json::from_str(include_str!("../testdata/pq_config_digest.json")).expect("json");
        let genesis = |literal: &str| -> Genesis {
            let raw = std::fs::read_to_string(am39_dir().join("genesis-mxa1.json")).expect("mxa1");
            let mut json: Value = serde_json::from_str(&raw).expect("json");
            json["config"] = vector["config"].clone();
            if !literal.is_empty() {
                json["config"]["pqTxBlock"] = serde_json::from_str(literal).expect("a literal");
            }
            serde_json::from_value(json).expect("a genesis")
        };
        let good = vector["good"].as_array().expect("good");
        assert_eq!(good.len(), 4);
        for case in good {
            let literal = case["pqTxBlock"].as_str().expect("a literal");
            let genesis = genesis(literal);
            let (digest, bytes) = genesis_config_digest(&genesis).unwrap_or_else(|err| panic!("{literal}: {err}"));
            assert_eq!(alloy_primitives::hex::encode(bytes), case["bytes"].as_str().expect("bytes"), "{literal}");
            assert_eq!(digest.to_string(), case["digest"].as_str().expect("a digest"), "{literal}");
            assert_eq!(reth_chainspec::qmdb::pq_tx_block(&genesis), Ok(literal.parse().ok()), "{literal}");
        }
        for literal in vector["refused"].as_array().expect("refused") {
            let genesis = genesis(literal.as_str().expect("a literal"));
            assert!(reth_chainspec::qmdb::pq_tx_block(&genesis).is_err(), "{literal}");
            assert!(genesis_config_digest(&genesis).is_err(), "{literal}");
            assert!(crate::profile1::profile1(&genesis).is_err(), "{literal}");
        }
        assert!(check_raw_keys(r#"{"config":{"pqTxBlock":50}}"#).is_ok());
        assert!(check_raw_keys(r#"{"config":{"pqtxblock":50}}"#).is_err(), "another case is another key");
    }

    /// v1.4 draft (V14-2's activation): a profile-2 genesis must not load on
    /// this binary. Built from mxa1-am39 with `n42Profile` = 2 and an
    /// `extraData` that is the digest of its config under encoding version 2
    /// (the pre-image's version byte and profile byte both 2). The parser and
    /// the strict check refuse it naming the profile; the profile-1 original
    /// loads; a profile-1 config whose `extraData` is a version-2 digest is
    /// refused as a digest mismatch (this node encodes version 1 only).
    #[test]
    fn a_profile_2_genesis_is_refused() {
        let path = am39_dir().join("genesis-mxa1-am39.json");
        let raw = std::fs::read_to_string(&path).expect("mxa1-am39");
        let mut json: Value = serde_json::from_str(&raw).expect("json");

        // Profile 1 as published: loads and passes the strict check.
        let p1 = parse(&path).expect("the profile-1 genesis loads");
        check_genesis_config_digest(&p1.genesis).expect("profile 1 passes the strict check");

        // The digest under encoding version 2: version byte at offset 8.
        let version_2_digest = |config: &Map<String, Value>| {
            let (_, mut encoding) = config_digest(config).expect("encodes");
            assert_eq!(&encoding[..8], CONFIG_DIGEST_MAGIC);
            assert_eq!(encoding[8], CONFIG_DIGEST_VERSION);
            encoding[8] = CONFIG_DIGEST_VERSION + 1;
            keccak256(&encoding)
        };

        // Profile 2 with its version-2 digest.
        json["config"]["n42Profile"] = serde_json::json!(2);
        let config = json["config"].as_object().expect("config").clone();
        let (_, encoding) = config_digest(&config).expect("encodes");
        assert_eq!(encoding[17], 2, "the profile byte follows magic, version and chainId");
        json["extraData"] = Value::String(version_2_digest(&config).to_string());
        let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err("profile 2 is refused at load");
        let message = format!("{err:#}");
        assert!(message.contains("n42Profile = 2: this node implements profile 1 only"), "{message}");

        // The same through the strict check, on a typed genesis.
        let mut typed: Genesis = serde_json::from_value(json.clone()).expect("typed genesis");
        let err = check_genesis_config_digest(&typed).expect_err("the strict check refuses profile 2");
        assert!(err.to_string().contains("this node implements profile 1 only"), "{err}");

        // Profile 1 under a version-2 digest: refused, never read as version 1.
        json["config"]["n42Profile"] = serde_json::json!(1);
        let config = json["config"].as_object().expect("config").clone();
        json["extraData"] = Value::String(version_2_digest(&config).to_string());
        let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err("a version-2 digest is refused");
        assert!(format!("{err:#}").contains("is not the configDigest"), "{err:#}");
        typed = serde_json::from_value(json).expect("typed genesis");
        let err = check_genesis_config_digest(&typed).expect_err("strict check");
        assert!(err.to_string().contains("is not the configDigest"), "{err}");
    }

    /// The full hash this node computes for `genesis-mxa1-am39.json`.
    const MXA1_AM39_GENESIS_HASH: &str = "0xc9fbc5b65a59f60c2f814fd6c2fda63bdef50db70149a9658f2da863bbe3ab01";

    /// The genesis hash of [`chain94_timers_genesis`], pinned with the AM45
    /// derivation switched off (raw timers): the effective ones must not
    /// move it.
    const CHAIN94_TIMERS_GENESIS_HASH: &str = "0x060d7ccd332b781f0e47de89862bb12aeba8d252483b1dfd79ea5748a61d5015";

    /// mxa1-am39 with chain 94's timers (8000, 6000, 30000) and its
    /// extraData resealed to the digest of that raw config.
    fn chain94_timers_genesis() -> (std::sync::Arc<reth_chainspec::ChainSpec>, Map<String, Value>) {
        let path = am39_dir().join("genesis-mxa1-am39.json");
        let mut json: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        json["config"]["hotstuff"]["baseTimeoutMs"] = serde_json::json!(6_000);
        json["config"]["hotstuff"]["maxTimeoutMs"] = serde_json::json!(30_000);
        let config = json["config"].as_object().expect("a config").clone();
        let (digest, _) = config_digest(&config).expect("a digest");
        json["extraData"] = Value::String(digest.to_string());
        let dir = std::env::temp_dir().join(format!("n42-am45-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("genesis-chain94-timers.json");
        std::fs::write(&file, serde_json::to_vec(&json).expect("json")).expect("write");
        let spec = parse(&file);
        let _ = std::fs::remove_dir_all(&dir);
        (spec.unwrap_or_else(|e| panic!("chain-94 timers: {e:#}")), config)
    }

    /// One captured tracing event: level, target, fields in order.
    type Captured = (tracing::Level, String, Vec<(String, String)>);

    /// Every event `f` emits, through a minimal subscriber.
    fn capture_events(f: impl FnOnce()) -> Vec<Captured> {
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};

        struct Fields(Vec<(String, String)>);
        impl Visit for Fields {
            fn record_u64(&mut self, field: &Field, value: u64) {
                self.0.push((field.name().to_string(), value.to_string()));
            }
            fn record_str(&mut self, field: &Field, value: &str) {
                self.0.push((field.name().to_string(), value.to_string()));
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0.push((field.name().to_string(), format!("{value:?}")));
            }
        }
        struct Capture(Arc<Mutex<Vec<Captured>>>);
        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut fields = Fields(Vec::new());
                event.record(&mut fields);
                let meta = event.metadata();
                self.0.lock().expect("lock").push((*meta.level(), meta.target().to_string(), fields.0));
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(events.clone()), f);
        events.lock().expect("lock").clone()
    }

    /// AM45 item 3 (kept by AM46): the effective timers live only in the
    /// pacemaker's fields. The AM39 digest and the genesis hash read the raw genesis
    /// values, on a chain-94-shaped genesis (where both timers change) and
    /// on mxa1-am39 (where `max` changes, 96000 -> 120000).
    #[test]
    fn am45_effective_timers_leave_the_digest_and_the_genesis_hash() {
        let (spec, raw) = chain94_timers_genesis();
        let (digest, _) = config_digest(&raw).expect("a digest");
        check_genesis_config_digest(&spec.genesis).expect("extraData is the raw config's digest");
        assert_eq!(genesis_config_digest(&spec.genesis).expect("typed digest").0, digest);
        assert_eq!(spec.genesis_header().extra_data.as_ref(), digest.as_slice());
        assert_eq!(spec.genesis_hash().to_string(), CHAIN94_TIMERS_GENESIS_HASH);
        // A digest over the effective values would be another digest, which
        // the check above would refuse.
        let mut effective = raw;
        effective["hotstuff"]["baseTimeoutMs"] = serde_json::json!(12_000);
        effective["hotstuff"]["maxTimeoutMs"] = serde_json::json!(60_000);
        assert_ne!(config_digest(&effective).expect("a digest").0, digest);

        let hotstuff = crate::HotStuffGenesisConfig::from_genesis(&spec.genesis).expect("a hotstuff block");
        // AM46 item 3: base_eff = base; max_eff = max(max, 5 * base).
        assert_eq!((hotstuff.base_timeout, hotstuff.max_timeout), (6_000, 30_000), "the timers are AM46's");
        let p1 = hotstuff.profile1().expect("a profile-1 genesis");
        assert_eq!((p1.block_interval_ms, p1.base_timeout_ms, p1.max_timeout_ms), (8_000, 6_000, 30_000), "genesis values");
        // AM45 item 5: one info record, the standard's message and fields.
        let records = capture_events(|| hotstuff.log_profile1_timers());
        assert_eq!(
            records,
            vec![(
                tracing::Level::INFO,
                "n42.h2".to_string(),
                vec![
                    ("message".to_string(), "HotStuff Profile-1 view timer".to_string()),
                    ("genesisBaseTimeoutMs".to_string(), "6000".to_string()),
                    ("genesisMaxTimeoutMs".to_string(), "30000".to_string()),
                    ("blockIntervalMs".to_string(), "8000".to_string()),
                    ("baseTimeoutMs".to_string(), "6000".to_string()),
                    ("maxTimeoutMs".to_string(), "30000".to_string()),
                    ("viewTimerAnchor".to_string(), "slot-margin".to_string()),
                ],
            )]
        );

        let mxa1 = parse(&am39_dir().join("genesis-mxa1-am39.json")).expect("mxa1-am39");
        let hotstuff = crate::HotStuffGenesisConfig::from_genesis(&mxa1.genesis).expect("a hotstuff block");
        assert_eq!((hotstuff.base_timeout, hotstuff.max_timeout), (24_000, 120_000));
        check_genesis_config_digest(&mxa1.genesis).expect("the raw digest");
        assert_eq!(mxa1.genesis_hash().to_string(), MXA1_AM39_GENESIS_HASH);
    }

    /// gov5's AM39 refused geneses, each refused for the same cause through
    /// the parser (a non-empty extraData) or the strict check (`n42 init`,
    /// `n42 node`) for the empty one. gov5's text is mapped by cause.
    #[test]
    fn gov5_am39_refused_cases_are_refused() {
        const CASES: &[(&str, &str)] = &[
            ("empty_extra_data.json", "must be the 32-byte configDigest"),
            ("other_config_digest.json", "is not the configDigest"),
            ("extra_data_31_bytes.json", "got 31 bytes"),
            ("extra_data_33_bytes.json", "got 33 bytes"),
            ("epoch_length_changed.json", "is not the configDigest"),
            ("missing_blob_schedule.json", "refused: missing blobSchedule"),
            ("blob_schedule_extra_key.json", "key \"bpo1\" refused"),
            // P4 runs first: the closed key list names the missing fork.
            ("missing_osaka_time.json", "mandatory field config.osakaTime is missing"),
            // The AM39 integer and key rules (gov5 83fe2597).
            ("int_double_zero.json", "config.hotstuff.devBlockReward"),
            ("int_upper_hex_prefix.json", "config.hotstuff.devBlockReward"),
            ("number_literal_2_53.json", "JSON number 9007199254740992 exceeds 2^53-1"),
            ("duplicate_key.json", "config.hotstuff: duplicate key \"epochLength\" refused"),
            ("duplicate_alloc_key.json", "alloc: duplicate key"),
            ("alloc_address_case_variant.json", "name the same address"),
            ("alloc_address_without_0x.json", "name the same address"),
            ("storage_slot_short_long.json", "name the same slot"),
            ("case_variant_key.json", "config.hotstuff: key \"EpochLength\" differs only in case from \"epochLength\""),
            ("case_variant_key_alongside.json", "config: key \"ChainId\" differs only in case from \"chainId\""),
        ];
        let dir = am39_dir().join("refused");
        let expected: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&std::fs::read_to_string(dir.join("expected_errors.json")).expect("errors"))
                .expect("a name -> error map");
        assert_eq!(expected.len(), CASES.len());
        for (name, cause) in CASES {
            assert!(expected.contains_key(*name), "{name}");
            let path = dir.join(name);
            let message = match parse(&path) {
                Err(err) => format!("{err:#}"),
                Ok(spec) => {
                    assert_eq!(*name, "empty_extra_data.json", "only the empty extraData parses");
                    check_genesis_config_digest(&spec.genesis).expect_err(name).to_string()
                }
            };
            assert!(message.contains(cause), "{name}: {message} (gov5: {})", expected[*name]);
        }
    }

    /// Integers: a JSON number, a decimal string and a 0x hex string encode
    /// the same; leading zeros, negatives, fractions, exponents and overflow
    /// are refused; a missing or null field is refused by name.
    #[test]
    fn integer_forms_and_missing_fields() {
        let base = raw_config(&am39_dir().join("genesis-mxa1.json"));
        let (want, _) = config_digest(&base).expect("a digest");
        let with = |key: &str, value: Value| {
            let mut config = base.clone();
            config["hotstuff"].as_object_mut().expect("hotstuff").insert(key.to_owned(), value);
            config_digest(&config)
        };
        let epoch = base["hotstuff"]["epochLength"].as_u64().expect("a number");
        assert_eq!(with("epochLength", Value::String(epoch.to_string())).expect("decimal").0, want);
        assert_eq!(with("epochLength", Value::String(format!("{epoch:#x}"))).expect("hex").0, want);
        // AM39 integer rules: the accepted forms.
        for good in [
            serde_json::json!(0),
            Value::String("0".into()),
            Value::String("0x0".into()),
            Value::String("0xABcd".into()),
            serde_json::json!(9_007_199_254_740_991_u64),
            Value::String("18446744073709551615".into()),
        ] {
            with("epochLength", good.clone()).unwrap_or_else(|e| panic!("{good}: {e}"));
        }
        assert_eq!(
            with("epochLength", Value::String("0xABcd".into())).expect("hex").0,
            with("epochLength", serde_json::json!(0xabcd)).expect("number").0
        );
        // The refused forms (rule 1: canonical text; rule 2: number literals
        // up to 2^53-1, then the field's width).
        for bad in [
            Value::String("00".into()),
            Value::String("007".into()),
            Value::String(format!("0{epoch}")),
            Value::String("0x00".into()),
            Value::String("0x01".into()),
            Value::String("0x".into()),
            Value::String("0X1f".into()),
            Value::String(format!("0X{epoch:X}")),
            Value::String("+1".into()),
            Value::String("-1".into()),
            Value::String(" 1".into()),
            Value::String("1 ".into()),
            Value::String("1.5".into()),
            Value::String("1e3".into()),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(1e3),
            serde_json::json!(9_007_199_254_740_992_u64),
            serde_json::json!(u64::MAX),
            Value::String("18446744073709551616".into()),
            Value::String("0x10000000000000000".into()),
            Value::Bool(true),
        ] {
            let err = with("epochLength", bad.clone()).expect_err(&bad.to_string());
            assert!(err.to_string().contains("config.hotstuff.epochLength"), "{bad}: {err}");
        }
        // A u256 field: no u64 cap on strings, the 2^53-1 cap on literals.
        with("devBlockReward", Value::String(format!("0x{}", "f".repeat(64)))).expect("2^256-1");
        with("devBlockReward", Value::String("18446744073709551616".into())).expect("above u64");
        with("devBlockReward", serde_json::json!(9_007_199_254_740_991_u64)).expect("2^53-1 literal");
        with("devBlockReward", serde_json::json!(9_007_199_254_740_992_u64)).expect_err("2^53 literal");
        with("devBlockReward", Value::String(format!("0x1{}", "0".repeat(64)))).expect_err("2^256");
        let err = with("epochLength", Value::Null).expect_err("null");
        assert_eq!(err.to_string(), "profile-1 genesis: refused: missing hotstuff.epochLength (AM39: every config field is explicit)");
        let mut config = base.clone();
        config.remove("osakaTime");
        config.remove("chainId");
        let err = config_digest(&config).expect_err("missing");
        assert!(err.to_string().contains("refused: missing chainId, osakaTime"), "{err}");
        // The profile byte is a u8.
        let mut config = base.clone();
        config.insert("n42Profile".into(), serde_json::json!(256));
        assert!(config_digest(&config).is_err());
    }

    /// The parser checks the raw file too: a form the digest refuses is
    /// refused at load, by the typed parse or by the raw digest, whichever
    /// meets it first; the forms both accept load.
    #[test]
    fn the_parser_checks_the_raw_config() {
        let raw = std::fs::read_to_string(am39_dir().join("genesis-mxa1-am39.json")).expect("read");
        let base: Value = serde_json::from_str(&raw).expect("json");
        let with = |key: &str, value: Value| {
            let mut json = base.clone();
            json["config"][key] = value;
            crate::N42ChainSpecParser::parse(&json.to_string())
        };
        with("homesteadBlock", Value::String("0x0".into())).expect("hex");
        with("homesteadBlock", Value::String("0".into())).expect("decimal");
        for (key, bad) in [
            ("homesteadBlock", Value::String("00".into())),
            ("homesteadBlock", Value::String("0x00".into())),
            ("homesteadBlock", serde_json::json!(0.0)),
            ("homesteadBlock", Value::String("-0".into())),
            ("homesteadBlock", Value::String("0.0".into())),
            ("chainId", Value::String("01144".into())),
            ("chainId", serde_json::json!(1144.0)),
        ] {
            assert!(with(key, bad.clone()).is_err(), "{key} = {bad} loads");
        }
        // AM39 key rule: a case variant of a named key, next to it or
        // instead of it, anywhere in the file.
        let case_variant = |edit: &dyn Fn(&mut Value)| {
            let mut json = base.clone();
            edit(&mut json);
            let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err("a case variant");
            assert!(format!("{err:#}").contains("differs only in case"), "{err:#}");
        };
        case_variant(&|json| {
            json["config"]["ChainId"] = serde_json::json!(1144);
        });
        case_variant(&|json| {
            let config = json["config"].as_object_mut().expect("config");
            let id = config.remove("chainId").expect("chainId");
            config.insert("ChainId".into(), id);
        });
        case_variant(&|json| {
            json["config"]["hotstuff"]["EpochLength"] = serde_json::json!(10_800);
        });
        case_variant(&|json| {
            json["ExtraData"] = Value::String("0x".into());
        });
        case_variant(&|json| {
            json["StateRoot"] = Value::String(format!("0x{}", "0".repeat(64)));
        });
        // A case variant of n42Profile cannot step around the profile.
        case_variant(&|json| {
            let config = json["config"].as_object_mut().expect("config");
            let profile = config.remove("n42Profile").expect("n42Profile");
            config.insert("N42Profile".into(), profile);
        });
        // AM39 key rule: a key twice in one object, anywhere in the file.
        let pretty = serde_json::to_string_pretty(&base).expect("json");
        for (needle, duplicate) in [
            ("\"config\": {", "\"config\": {\n    \"chainId\": 1144,"),
            ("\"hotstuff\": {", "\"hotstuff\": {\n      \"epochLength\": 10800,"),
            ("\"alloc\": {", "\"alloc\": {\n  \"0x00000961Ef480Eb55e80D19ad83579A64c007002\": {\"balance\": \"0x1\"},"),
        ] {
            assert!(pretty.contains(needle), "{needle}");
            let text = pretty.replacen(needle, duplicate, 1);
            let err = crate::N42ChainSpecParser::parse(&text).expect_err(needle);
            assert!(format!("{err:#}").contains("duplicate key"), "{needle}: {err:#}");
        }
        // The whole file: a number literal above 2^53-1 in the alloc.
        let mut json = base.clone();
        json["alloc"]["0x00000000000000000000000000000000000000aa"] = serde_json::json!({"nonce": 9_007_199_254_740_992_u64});
        let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err("2^53 nonce");
        assert!(format!("{err:#}").contains("exceeds 2^53-1"), "{err:#}");
        // A case variant of an alloc account field.
        let mut json = base.clone();
        json["alloc"]["0x00000000000000000000000000000000000000aa"] = serde_json::json!({"Balance": "0x1"});
        let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err("Balance");
        assert!(format!("{err:#}").contains("differs only in case from \"balance\""), "{err:#}");
        // Rule 3a: an address case variant, a with/without-0x pair, a
        // short/long slot spelling.
        let address = "00000000000000000000000000000000000000aA";
        for (first, second) in [
            (format!("0x{address}"), format!("0x{}", address.to_lowercase())),
            (format!("0x{address}"), address.to_owned()),
        ] {
            let mut json = base.clone();
            json["alloc"][first.as_str()] = serde_json::json!({"balance": "0x1"});
            json["alloc"][second.as_str()] = serde_json::json!({"balance": "0x2"});
            let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err(&second);
            assert!(format!("{err:#}").contains("name the same address"), "{err:#}");
        }
        let mut json = base.clone();
        json["alloc"][format!("0x{address}").as_str()] = serde_json::json!({
            "balance": "0x1",
            "storage": { "0x1": format!("0x{}", "0".repeat(63) + "2"), format!("0x{}1", "0".repeat(63)): format!("0x{}", "0".repeat(63) + "3") }
        });
        let err = crate::N42ChainSpecParser::parse(&json.to_string()).expect_err("slot spellings");
        assert!(format!("{err:#}").contains("name the same slot"), "{err:#}");
        crate::N42ChainSpecParser::parse(&pretty).expect("the file itself loads");
        // Read from a file path as `--chain <path>` does.
        let dir = std::env::temp_dir().join(format!("n42-am39-raw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut json = base.clone();
        json["config"]["hotstuff"]["epochLength"] = serde_json::json!(21);
        let path = dir.join("genesis.json");
        std::fs::write(&path, json.to_string()).expect("write");
        let result = parse(&path);
        let _ = std::fs::remove_dir_all(&dir);
        let err = result.expect_err("another epochLength under the same extraData");
        assert!(format!("{err:#}").contains("is not the configDigest"), "{err:#}");
    }

    #[test]
    fn extra_data_check() {
        let digest = B256::repeat_byte(7);
        assert!(check_extra_data(digest.as_slice(), digest).is_ok());
        assert!(check_extra_data(&[], digest).expect_err("empty").to_string().contains("got 0 bytes"));
        assert!(check_extra_data(&[7; 31], digest).expect_err("31").to_string().contains("got 31 bytes"));
        assert!(check_extra_data(&[8; 32], digest).expect_err("other").to_string().contains("is not the configDigest"));
    }
}
