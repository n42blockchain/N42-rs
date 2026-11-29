// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The chain spec parser for this node, and the scheme helpers it builds on.
//!
//! The scheme detection and the QMDB genesis header live in `reth-chainspec`
//! (`reth_chainspec::qmdb`), where every path that builds a genesis header —
//! `--chain <file>`, the `N42_DEVNET` constant, tests — goes through them. They
//! are re-exported here for callers that already depend on this crate.

use std::sync::Arc;

use n42_qmdb_state::StateError;
use reth_chainspec::ChainSpec;
use reth_cli::chainspec::ChainSpecParser;
use reth_ethereum_cli::chainspec::{chain_value_parser, SUPPORTED_CHAINS};

pub use reth_chainspec::qmdb::{
    genesis_header, qmdb_genesis_root, state_scheme, StateScheme, STATE_SCHEME_KEY,
    STATE_SCHEME_QMDB,
};

/// Rebuilds a chain spec's genesis header for the scheme it declares.
///
/// Kept for callers that assembled a `ChainSpec` some other way; a spec built
/// from a `Genesis` already has the right header.
pub fn with_declared_state_scheme(spec: ChainSpec) -> Result<ChainSpec, StateError> {
    if state_scheme(&spec.genesis) != StateScheme::Qmdb {
        return Ok(spec);
    }
    let root = qmdb_genesis_root(&spec.genesis)?;
    let mut spec = spec;
    let mut header = spec.genesis_header.clone_header();
    header.state_root = root;
    // Resealed by the chain's rule: alloy's hash would drop a profile-1
    // genesis's elements 22 and 24 (gov5 vector V1).
    spec.genesis_header = reth_chainspec::qmdb::seal_genesis_header(&spec.genesis, header);
    Ok(spec)
}

/// The chain spec parser for this node: everything reth's accepts, with the
/// genesis header built for the scheme the genesis declares.
///
/// It is also where a genesis this node must not run is refused, for every
/// chain and scheme, before anything is initialised or started:
/// - an alloc entry with storage but nonce 0, zero balance and no code
///   ([`n42_qmdb_state::validate_alloc`], sync standard Q-S1, as gov5's
///   `validateGenesisAlloc`);
/// - a `hotstuff` block that switches on a rule this node does not implement
///   ([`crate::refuse_unimplemented_rules`]);
/// - a genesis that declares `n42Profile` and is not a valid profile-1
///   genesis ([`crate::profile1::profile1`]).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct N42ChainSpecParser;

impl ChainSpecParser for N42ChainSpecParser {
    type ChainSpec = ChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<ChainSpec>> {
        // AM39's key rules run on the file as written, before a parse could
        // keep the last of two keys or ignore a case variant. A text that is
        // not JSON is left to reth's parser to refuse.
        let profile1_raw = raw_genesis_text(s).filter(|raw| {
            serde_json::from_str::<serde_json::Value>(raw)
                .is_ok_and(|value| crate::profile1_digest::raw_declares_profile(&value))
        });
        if let Some(raw) = &profile1_raw {
            crate::profile1_digest::check_raw_keys(raw)?;
        }
        // `From<Genesis>` already applies the scheme; this is a belt over those
        // braces for a spec assembled by any other route.
        let spec = chain_value_parser(s)?;
        check_genesis(&spec.genesis)?;
        if let Some(raw) = &profile1_raw {
            check_raw_config_digest(raw, &spec.genesis)?;
        }
        if state_scheme(&spec.genesis) != StateScheme::Qmdb {
            return Ok(spec);
        }
        let spec = Arc::try_unwrap(spec).unwrap_or_else(|shared| (*shared).clone());
        Ok(Arc::new(with_declared_state_scheme(spec)?))
    }
}

/// The genesis text behind a `--chain` argument, read as
/// `reth_cli::chainspec::parse_genesis` reads it: a file, else JSON text.
/// `None` for a named chain or an argument that is neither.
fn raw_genesis_text(s: &str) -> Option<String> {
    if SUPPORTED_CHAINS.contains(&s) {
        return None;
    }
    match std::fs::read_to_string(s) {
        Ok(raw) => Some(raw),
        Err(_) if s.contains('{') => Some(s.to_owned()),
        Err(_) => None,
    }
}

/// AM39 on the file as written: a profile-1 genesis with a non-empty
/// `extraData` must carry the `configDigest` of its raw `config` object
/// ([`crate::profile1_digest::raw_genesis_config_digest`]), so an integer
/// in a form the digest refuses (a leading zero, a number literal above
/// 2^53-1) is refused even where the typed parse normalised it. A named
/// chain has no raw text and was checked on its parsed config in
/// [`check_genesis`].
fn check_raw_config_digest(raw: &str, genesis: &alloy_genesis::Genesis) -> eyre::Result<()> {
    if !crate::profile1::is_profile1(genesis) || genesis.extra_data.is_empty() {
        return Ok(());
    }
    let (digest, _) = crate::profile1_digest::raw_genesis_config_digest(raw)?;
    crate::profile1_digest::check_extra_data(&genesis.extra_data, digest)?;
    Ok(())
}

/// The refusals [`N42ChainSpecParser`] applies to every genesis it loads.
pub fn check_genesis(genesis: &alloy_genesis::Genesis) -> eyre::Result<()> {
    n42_qmdb_state::validate_alloc(&genesis.alloc)?;
    crate::refuse_unimplemented_rules(genesis)?;
    crate::profile1::profile1(genesis)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_genesis::Genesis;

    fn genesis(scheme: Option<&str>) -> Genesis {
        let scheme_field = scheme
            .map(|s| format!(r#", "stateScheme": "{s}""#))
            .unwrap_or_default();
        let json = format!(
            r#"{{
                "config": {{ "chainId": 1143, "shanghaiTime": 0, "cancunTime": 0{scheme_field} }},
                "alloc": {{
                    "0x0000000000000000000000000000000000000001": {{ "balance": "0x64" }}
                }},
                "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0",
                "extraData": "0x", "nonce": "0x0",
                "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "coinbase": "0x0000000000000000000000000000000000000000",
                "number": "0x0", "gasUsed": "0x0",
                "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000"
            }}"#
        );
        serde_json::from_str(&json).expect("a genesis")
    }

    #[test]
    fn the_scheme_is_read_from_where_gov5_puts_it() {
        assert_eq!(state_scheme(&genesis(None)), StateScheme::Mpt);
        assert_eq!(state_scheme(&genesis(Some("qmdb"))), StateScheme::Qmdb);
        assert_eq!(state_scheme(&genesis(Some("mpt"))), StateScheme::Mpt);
    }

    /// The reason the genesis header is rewritten at all: the two schemes give
    /// the same alloc different roots, and therefore different genesis hashes.
    #[test]
    fn a_qmdb_chain_has_a_different_genesis_than_the_same_alloc_on_mpt() {
        let mpt: ChainSpec = genesis(None).into();
        let qmdb: ChainSpec = genesis(Some("qmdb")).into();

        assert_ne!(mpt.genesis_header.state_root, qmdb.genesis_header.state_root);
        assert_ne!(mpt.genesis_hash(), qmdb.genesis_hash());
        assert_eq!(
            qmdb.genesis_header.state_root,
            qmdb_genesis_root(&qmdb.genesis).unwrap(),
            "From<Genesis> already carries the forest root of the alloc",
        );
        // And the explicit rewrite is a no-op on it.
        assert_eq!(
            with_declared_state_scheme(qmdb.clone()).unwrap().genesis_hash(),
            qmdb.genesis_hash()
        );
    }

    #[test]
    fn an_mpt_chain_is_left_exactly_as_reth_built_it() {
        let before: ChainSpec = genesis(None).into();
        let after = with_declared_state_scheme(before.clone()).unwrap();
        assert_eq!(before.genesis_hash(), after.genesis_hash());
    }

    fn parse_path(path: &std::path::Path) -> eyre::Result<Arc<ChainSpec>> {
        N42ChainSpecParser::parse(path.to_str().expect("utf-8 path"))
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)
    }

    /// Every genesis this repository ships still loads through the parser the
    /// node and `n42 init` use (none holds a storage-only alloc entry or an
    /// unimplemented `hotstuff` rule).
    #[test]
    fn every_shipped_genesis_passes_the_start_up_checks() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../chainspec/res/genesis");
        let mut files = Vec::new();
        for dir in [root.clone(), root.join("gov5")] {
            for entry in std::fs::read_dir(&dir).expect("the genesis directory") {
                let path = entry.expect("an entry").path();
                let is_genesis = path.extension().is_some_and(|e| e == "json")
                    && !path.file_name().is_some_and(|n| n == "n42_devnet_validators.json");
                if is_genesis {
                    files.push(path);
                }
            }
        }
        assert!(files.len() >= 20, "found only {files:?}");
        for path in files {
            parse_path(&path).unwrap_or_else(|e| panic!("{}: {e:#}", path.display()));
        }
    }

    #[test]
    fn a_storage_only_alloc_entry_refuses_the_genesis_and_names_the_address() {
        let err = parse_path(&fixture("genesis_alloc_storage_only.json")).expect_err("refused");
        let message = format!("{err:#}");
        let address: alloy_primitives::Address = "0x00000000000000000000000000000000000000aa".parse().unwrap();
        assert!(message.contains(&address.to_string()), "{message}");
        assert!(message.contains("nonce 0, zero balance and empty code"), "{message}");
        // The same entry with a nonce is an ordinary account.
        parse_path(&fixture("genesis_alloc_storage_with_nonce.json")).expect("a nonce keeps the account");
    }

    /// A genesis with `rotateOnTimeoutView` loads, and the parsed `hotstuff`
    /// config carries the value: 0 (the rule from the first view) and null
    /// (off).
    #[test]
    fn a_genesis_with_rotate_on_timeout_loads_and_carries_the_value() {
        for (name, want) in [("genesis_rotate_on_timeout.json", Some(0)), ("genesis_rotate_on_timeout_null.json", None)] {
            let spec = parse_path(&fixture(name)).unwrap_or_else(|e| panic!("{name}: {e:#}"));
            let config = crate::HotStuffGenesisConfig::from_genesis(&spec.genesis).expect("a hotstuff block");
            assert_eq!(config.rotate_on_timeout_view, want, "{name}");
        }
    }
}
