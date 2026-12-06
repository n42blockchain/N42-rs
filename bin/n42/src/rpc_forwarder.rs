// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The start-up refusal of `--rpc.forwarder` on an N42 HotStuff chain.
//!
//! With a forwarder set, reth's `eth_sendRawTransaction` returns the
//! forwarder's hash and discards the local pool's verdict, so the node can
//! answer a hash for a transaction that sits in no pool. On a HotStuff chain
//! the node needs no forwarder: a transaction this pool admits reaches the
//! other members through the validator's own `transaction_v2` gossip. A
//! forwarder cannot give the one answer that would be correct here ("a hash
//! only if admitted locally or the forward was acknowledged"), so the flag is
//! refused rather than repaired. No script, round or operator manual uses it.

use alloy_genesis::Genesis;

/// Why a forwarder is refused; part of the start-up error.
pub const REFUSAL_REASON: &str = "with a forwarder eth_sendRawTransaction returns the forwarder's hash and \
     drops the local pool's verdict, so it can answer a hash for a transaction in no pool; \
     transactions this node admits already reach the fleet through the validator's transaction_v2 gossip";

/// Whether the genesis makes this an N42 `HotStuff` chain: it names a
/// HotStuff-2 validator set, or declares `"n42Profile": 1`.
pub fn is_hotstuff_chain(genesis: &Genesis) -> bool {
    reth_chainspec::qmdb::is_profile1(genesis)
        || n42_qmdb_reth::HotStuffGenesisConfig::from_genesis(genesis).is_ok()
}

/// Refuses `--rpc.forwarder` (alias `--rpc-forwarder`) on an N42 `HotStuff`
/// chain; any other chain keeps reth's behaviour.
pub fn check(forwarder: Option<&str>, genesis: &Genesis) -> Result<(), String> {
    match forwarder {
        Some(url) if is_hotstuff_chain(genesis) => Err(format!(
            "--rpc.forwarder {url} is refused on an N42 HotStuff chain: {REFUSAL_REASON}; drop the flag"
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn genesis(name: &str) -> Genesis {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/chainspec/res/genesis")
            .join(name);
        let raw = std::fs::read_to_string(&path).expect("genesis file");
        serde_json::from_str(&raw).expect("genesis json")
    }

    #[test]
    fn a_forwarder_is_refused_on_a_hotstuff_validator_set_chain() {
        let devnet = genesis("n42_devnet.json");
        assert!(is_hotstuff_chain(&devnet));
        let err = check(Some("http://127.0.0.1:8545/"), &devnet).unwrap_err();
        assert!(err.contains("--rpc.forwarder"), "{err}");
        assert!(err.contains("transaction_v2"), "{err}");
    }

    #[test]
    fn a_forwarder_is_refused_on_a_profile1_chain() {
        // Only the profile key, no validator set: the profile alone decides.
        let mut g = genesis("mainnet.json");
        g.config.extra_fields.insert("n42Profile".into(), serde_json::json!(1));
        assert!(check(Some("http://127.0.0.1:8545/"), &g).is_err());
        assert!(check(Some("http://127.0.0.1:8545/"), &genesis("n42_profile1_draft.json")).is_err());
    }

    #[test]
    fn no_forwarder_starts_on_a_hotstuff_chain() {
        assert!(check(None, &genesis("n42_devnet.json")).is_ok());
        assert!(check(None, &genesis("n42_fleet7.json")).is_ok());
    }

    #[test]
    fn a_forwarder_is_left_alone_on_a_chain_without_hotstuff() {
        let mainnet = genesis("mainnet.json");
        assert!(!is_hotstuff_chain(&mainnet));
        assert!(check(Some("http://127.0.0.1:8545/"), &mainnet).is_ok());
    }
}
