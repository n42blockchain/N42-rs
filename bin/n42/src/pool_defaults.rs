// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Profile 1's transaction pool limits.
//!
//! Transactions the validator hears on the fleet's gossip are external to
//! the pool (`n42_engine_types::gossip_admission`), so its limits apply to
//! them. reth's defaults fit a node that hears a public network: 16
//! transactions of one sender, 10,000 transactions or 20 MiB per sub-pool. A
//! Profile-1 member hears its own fleet, and one sender's transactions of a
//! single 8-second block can be more than 16. On a Profile-1 genesis each
//! limit the operator does not give takes the value here; a flag on the
//! command line wins, whatever its value. Other chains keep reth's.

use n42_qmdb_reth::profile1_memory::flag_given;
use reth_node_core::args::TxPoolArgs;

/// Transactions one sender may have in the pool.
pub const MAX_ACCOUNT_SLOTS: usize = 1_024;
/// Transactions in each of the pending, base-fee and queued sub-pools.
pub const SUBPOOL_MAX_COUNT: usize = 16_384;
/// The size of each of those sub-pools, in MiB, as the pool counts it: the
/// decoded transactions (structure, input, access list), not its maps.
pub const SUBPOOL_MAX_SIZE_MB: usize = 64;

/// Whether the operator gave `flag`, in either spelling reth accepts
/// (`--txpool.max-account-slots`, `--txpool.max_account_slots`).
fn given(args: &[String], flag: &str) -> bool {
    flag_given(args, flag) || flag_given(args, &format!("--{}", flag.trim_start_matches("--").replace('-', "_")))
}

/// After the command line is parsed: on Profile 1, the pool limits the
/// operator left unset take the profile's values. Returns what it set.
pub fn apply_to_node_command(profile1: bool, args: &[String], txpool: &mut TxPoolArgs) -> Vec<String> {
    if !profile1 {
        return Vec::new();
    }
    let mut set = Vec::new();
    for (flag, field, value) in [
        ("--txpool.max-account-slots", &mut txpool.max_account_slots, MAX_ACCOUNT_SLOTS),
        ("--txpool.pending-max-count", &mut txpool.pending_max_count, SUBPOOL_MAX_COUNT),
        ("--txpool.pending-max-size", &mut txpool.pending_max_size, SUBPOOL_MAX_SIZE_MB),
        ("--txpool.basefee-max-count", &mut txpool.basefee_max_count, SUBPOOL_MAX_COUNT),
        ("--txpool.basefee-max-size", &mut txpool.basefee_max_size, SUBPOOL_MAX_SIZE_MB),
        ("--txpool.queued-max-count", &mut txpool.queued_max_count, SUBPOOL_MAX_COUNT),
        ("--txpool.queued-max-size", &mut txpool.queued_max_size, SUBPOOL_MAX_SIZE_MB),
    ] {
        if !given(args, flag) {
            *field = value;
            set.push(format!("{flag} {value}"));
        }
    }
    set
}

/// A line for the start-up output when the operator holds one sender below
/// [`MAX_ACCOUNT_SLOTS`] on Profile 1: the value stands, and it counts for
/// gossiped transactions too.
pub fn sender_limit_notice(profile1: bool, txpool: &TxPoolArgs) -> Option<String> {
    (profile1 && txpool.max_account_slots < MAX_ACCOUNT_SLOTS).then(|| {
        format!(
            "--txpool.max-account-slots {} also limits the gossiped transactions of one sender (default on profile 1: {MAX_ACCOUNT_SLOTS})",
            txpool.max_account_slots
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use reth_node_core::cli::config::RethTransactionPoolConfig as _;

    /// reth's own parser, so a flag renamed there fails here.
    #[derive(Debug, Parser)]
    struct Command {
        #[command(flatten)]
        txpool: TxPoolArgs,
    }

    fn started(profile1: bool, flags: &[&str]) -> (TxPoolArgs, Vec<String>) {
        let args: Vec<String> = flags.iter().map(|flag| (*flag).to_owned()).collect();
        let mut txpool = Command::parse_from(std::iter::once("n42").chain(flags.iter().copied())).txpool;
        let set = apply_to_node_command(profile1, &args, &mut txpool);
        (txpool, set)
    }

    #[test]
    fn profile1_without_flags_takes_every_limit() {
        let (txpool, set) = started(true, &[]);
        assert_eq!(set.len(), 7);
        let pool = txpool.pool_config();
        assert_eq!(pool.max_account_slots, 1_024);
        for limit in [&pool.pending_limit, &pool.basefee_limit, &pool.queued_limit] {
            assert_eq!((limit.max_txs, limit.max_size), (16_384, 64 << 20));
        }
        // Nothing else moves, the blob pool included.
        let mut expected = Command::parse_from(["n42"]).txpool;
        expected.max_account_slots = 1_024;
        (expected.pending_max_count, expected.pending_max_size) = (16_384, 64);
        (expected.basefee_max_count, expected.basefee_max_size) = (16_384, 64);
        (expected.queued_max_count, expected.queued_max_size) = (16_384, 64);
        assert_eq!(txpool, expected);
    }

    #[test]
    fn an_operators_value_wins_flag_by_flag() {
        // reth's own defaults given by hand, both spellings, both forms.
        let (txpool, set) =
            started(true, &["--txpool.max-account-slots", "16", "--txpool.pending_max_count=10000", "--txpool.queued-max-size=20"]);
        assert_eq!((txpool.max_account_slots, txpool.pending_max_count, txpool.queued_max_size), (16, 10_000, 20));
        assert_eq!((txpool.pending_max_size, txpool.queued_max_count), (64, 16_384), "the ones not given");
        assert_eq!(set.len(), 4);
        for (flag, value) in [
            ("--txpool.max_account_slots", "1"),
            ("--txpool.pending_max_count", "2"),
            ("--txpool.pending_max_size", "3"),
            ("--txpool.basefee_max_count", "4"),
            ("--txpool.basefee_max_size", "5"),
            ("--txpool.queued_max_count", "6"),
            ("--txpool.queued_max_size", "7"),
        ] {
            let parsed = Command::parse_from(["n42", flag, value]).txpool;
            let (_, set) = started(true, &[flag, value]);
            assert_eq!(set.len(), 6, "{flag}");
            assert_ne!(parsed, Command::parse_from(["n42"]).txpool, "{flag}: a flag reth reads");
        }
    }

    #[test]
    fn a_lower_sender_limit_is_said() {
        let notice = |profile1, flags: &[&str]| sender_limit_notice(profile1, &started(profile1, flags).0);
        assert!(notice(true, &["--txpool.max-account-slots", "64"]).is_some_and(|line| line.contains("64")));
        assert_eq!(notice(true, &["--txpool.max-account-slots", "5000"]), None);
        assert_eq!(notice(true, &[]), None);
        assert_eq!(notice(false, &[]), None);
    }

    #[test]
    fn off_profile1_nothing_changes() {
        let (txpool, set) = started(false, &[]);
        assert!(set.is_empty());
        assert_eq!(txpool, Command::parse_from(["n42"]).txpool);
    }
}
