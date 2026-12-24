// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `h2_validator`'s command-line rules for profile 1 (standard P3, J4, AM10).
//!
//! The flags both binaries share (`--chain-id`, `--block-interval-ms`, ...)
//! are refused by `n42_qmdb_reth::profile1::refuse_flags`. This module holds
//! the validator's own:
//!
//! - [`refuse_validator_args`]: on a profile-1 chain, no secret on the
//!   command line (`--bls-key`, a literal `--node-key`) and none of this
//!   client's bench channels (`--el-ingest`, `--direct-block-push`,
//!   `--body-port-offset`) or test switches (`--test-equivocate`);
//! - [`require_chain`]: every start names its genesis with `--chain`. The
//!   older `--chain-id` / `--genesis` / `--validators` start carries no
//!   genesis file, so the validator cannot tell whether its chain is
//!   profile 1, and every profile-1 rule (the environment and flag checks,
//!   the header rules, the datadir requirement, the vote rules) is keyed on
//!   that genesis. Such a start is refused on every chain rather than run
//!   unchecked on a profile-1 one;
//! - [`check_consensus_key`] and [`view_report_role`]: what an `--observer`
//!   may hold (no member's key) and what it does with view reports (nothing).
//!
//! Refusals name the flag and never its value.

use std::path::Path;

use n42_h2_consensus::ValidatorInfo;
use n42_h2_primitives::BlsPublicKey;

/// Flags refused on profile 1 whatever their value, and why.
pub const REFUSED_FLAGS: &[(&str, &str)] = &[
    ("--bls-key", "the secret would be on the command line, readable through /proc/<pid>/cmdline; use --bls-key-file <file, mode 0600>"),
    ("--el-ingest", "it feeds the execution layer's unauthenticated ingest server, a bench channel"),
    ("--direct-block-push", "the direct body channel is a bench channel; profile 1 bodies go on the gossip topic"),
    ("--body-port-offset", "it configures the direct body channel, a bench channel"),
    ("--test-equivocate", "a test switch that makes this validator sign conflicting messages"),
];

/// `--node-key`: on profile 1 only a path to an existing file that only its
/// owner (this process's user) can access.
pub const NODE_KEY_FLAG: &str = "--node-key";

/// The value of `flag` at `args[position]`: `Some("")` for a trailing flag
/// without one.
fn value_at<'a>(flag: &str, args: &'a [String], position: usize) -> Option<&'a str> {
    let arg = args[position].as_str();
    if arg == flag {
        return Some(args.get(position + 1).map_or("", String::as_str));
    }
    arg.strip_prefix(flag).and_then(|rest| rest.strip_prefix('='))
}

/// Refuses, when `is_p1`, the validator flags profile 1 does not allow
/// ([`REFUSED_FLAGS`], a `--node-key` that is not a private file). `args`
/// excludes the program name. The message names the flag, never its value.
pub fn refuse_validator_args(is_p1: bool, args: &[String]) -> Result<(), String> {
    if !is_p1 {
        return Ok(());
    }
    for position in 0..args.len() {
        for (flag, reason) in REFUSED_FLAGS {
            if value_at(flag, args, position).is_some() {
                return Err(format!("profile 1: {flag} is refused: {reason}"));
            }
        }
        if let Some(value) = value_at(NODE_KEY_FLAG, args, position)
            && let Err(why) = private_file(Path::new(value))
        {
            return Err(format!(
                "profile 1: {NODE_KEY_FLAG} accepts only the path of an existing key file that only its owner can \
                 read ({why}); a literal key is readable through /proc/<pid>/cmdline (the value is not shown)"
            ));
        }
    }
    Ok(())
}

/// Whether `path` is an existing regular file with no group or other
/// permission bit, owned by this process's effective user. The reason names
/// no part of the path (it may be a literal key).
pub fn private_file(path: &Path) -> Result<(), &'static str> {
    let meta = std::fs::metadata(path).map_err(|_| "not an existing file")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.mode() & 0o077 != 0 {
            return Err("group or other users may access it; chmod 600");
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err("owned by another user than this process");
        }
    }
    Ok(())
}

/// Refuses a start without `--chain` (see the module docs), unless it only
/// asks for the usage (`--help`, `-h`). `args` excludes the program name.
pub fn require_chain(args: &[String]) -> Result<(), String> {
    let help = args.iter().any(|arg| arg == "--help" || arg == "-h");
    let chain = args.iter().any(|arg| arg == "--chain" || arg.starts_with("--chain="));
    if help || chain {
        return Ok(());
    }
    Err("h2_validator needs --chain <genesis.json>: a start with --chain-id / --genesis / --validators names no \
         genesis file, so this validator cannot tell a profile-1 chain from another and would skip every \
         profile-1 rule; it is refused on every chain"
        .to_owned())
}

/// Refuses a consensus key that does not fit the role: a validator's is the
/// one of `--index` in the set, an observer's is nowhere in it. An observer
/// holding any member's key would run a second instance of that member.
pub fn check_consensus_key(
    observer: bool,
    index: u32,
    key: &BlsPublicKey,
    validators: &[ValidatorInfo],
) -> Result<(), String> {
    let held_by = |i: usize| validators.get(i).is_some_and(|info| info.bls_public_key == *key);
    if observer {
        return match (0..validators.len()).find(|&i| held_by(i)) {
            Some(member) => Err(format!(
                "--observer needs a BLS key (--bls-key-file) that is NOT in the validator set; this one is validator {member}'s"
            )),
            None => Ok(()),
        };
    }
    if held_by(index as usize) {
        return Ok(());
    }
    Err(format!(
        "the BLS key does not match validator {index} in the set; this node would run as a \
         silent observer: connected, counted against quorum, never voting"
    ))
}

/// What this node does with V14-1 view reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewReportRole {
    /// Answers requests: a member on profile 1.
    pub serve: bool,
    /// Asks the members for its vote floor: one that abstains and was started
    /// with `--consensus.floor-from-reports`.
    pub collect: bool,
}

/// The [`ViewReportRole`] of a start. An observer has no part in it: its key
/// is not a member's, so every requester refuses its report, and it needs no
/// floor because it signs nothing. `allowed`: the operator lets this start take
/// a floor from reports.
pub const fn view_report_role(profile1: bool, observer: bool, abstaining: bool, allowed: bool) -> ViewReportRole {
    let member = profile1 && !observer;
    ViewReportRole { serve: member, collect: member && abstaining && allowed }
}

/// What `--p2p.allowlist` refuses when an operator turns it on (flood fix
/// phase 1), for the usage text and the runbook step that records it.
pub const ALLOWLIST_REFUSES: &str = "\
  with --p2p.allowlist on, every peer outside --peer / --allow-peer is refused at the
  connection, among them: a gov5 follower; observers and relays not listed; sync or
  snapshot-bundle sources that dial in; any peer without a fixed identity (a node key
  that changes on restart). List each with --allow-peer <id> before turning it on;
  turning it on is a recorded runbook step. Every other consensus member needs a
  --peer <addr>/p2p/<id> entry (a shortfall and a --peer entry without /p2p/<id> are
  ERROR lines). Outside the gate: the plain TCP body channel (--direct-block-push,
  --body-port-offset) and --mobileverify.http, both off on n7.
  Non-members (followers, relays, observers) go under --allow-peer only: the missing-
  member count is the set size - 1 - the distinct --peer ids, so a non-member listed
  under --peer hides a missing member from it. On profile 1 a validator does not start
  without the flag, nor with it and no /p2p/<id> at all, unless --p2p.open says that this
  is a test network; on any other chain it is an opt-in.";

/// What the command line says about who may connect.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowlistArgs<'a> {
    /// The chain is profile 1.
    pub profile1: bool,
    /// `--observer`.
    pub observer: bool,
    /// `--p2p.allowlist`.
    pub enabled: bool,
    /// `--p2p.open`: a test network, any peer may connect.
    pub open: bool,
    /// `--allow-peer`, each.
    pub allow_peers: &'a [String],
    /// `--peer`, each.
    pub peers: &'a [String],
    /// The size of the consensus validator set, so every other member missing
    /// from `--peer` is reported.
    pub validators: usize,
}

/// The connection allowlist `h2_validator` runs with (`--p2p.allowlist`): the
/// `--peer` members' ids plus the `--allow-peer` ones.
///
/// A profile-1 validator does not start without one, nor with one that names
/// nobody (it would not be enforced): every stranger's message costs it
/// signature checks. `--p2p.open` lifts that for a test network. Elsewhere
/// the flag is an opt-in. Refused on an observer (a follower is where
/// outsiders attach); `--allow-peer` without the flag is refused rather than
/// silently ignored.
///
/// With the list enforced every connection place belongs to a configured
/// peer: a stranger is refused before it holds one.
pub fn connection_allowlist(args: AllowlistArgs<'_>) -> Result<Option<n42_h2_net::AllowlistConfig>, String> {
    let AllowlistArgs { profile1, observer, enabled, open, allow_peers, peers, validators } = args;
    if enabled && open {
        return Err("--p2p.allowlist and --p2p.open exclude each other".to_owned());
    }
    if !enabled {
        if !allow_peers.is_empty() {
            return Err("--allow-peer needs --p2p.allowlist".to_owned());
        }
        if profile1 && !observer && !open {
            return Err("a profile-1 validator needs --p2p.allowlist, /p2p/<id> in every --peer and its own relays \
                        and followers under --allow-peer; on a test network that anyone may join: --p2p.open\n\
                        example: --p2p.allowlist --peer /ip4/<address>/tcp/<port>/p2p/<peer id of a member> (one for \
                        each other member) --allow-peer <peer id of an own relay or follower> (one for each)"
                .to_owned());
        }
        return Ok(None);
    }
    if observer {
        return Err("--p2p.allowlist is for a validator; an observer is where outsiders attach".to_owned());
    }
    let extra = allow_peers
        .iter()
        .map(|id| id.parse::<n42_h2_net::PeerId>().map_err(|e| format!("--allow-peer {id}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    if profile1 && extra.is_empty() && !peers.iter().any(|peer| names_an_id(peer)) {
        return Err("--p2p.allowlist names nobody and would not be enforced: no --peer has a /p2p/<id>".to_owned());
    }
    let mut config = n42_h2_net::AllowlistConfig::new(extra);
    config.other_members = Some(validators.saturating_sub(1));
    Ok(Some(config))
}

/// Whether the `--peer` address ends in a peer id.
fn names_an_id(peer: &str) -> bool {
    peer.rsplit_once("/p2p/").is_some_and(|(_, id)| id.parse::<n42_h2_net::PeerId>().is_ok())
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use n42_h2_primitives::BlsSecretKey;

    /// An observer's key is compared with the whole set, not only with the
    /// member that `--index` names.
    #[test]
    fn an_observer_holds_no_member_s_key() {
        let keys: Vec<BlsPublicKey> =
            (1..=5u8).map(|i| BlsSecretKey::key_gen(&[i; 32]).expect("key").public_key()).collect();
        let set: Vec<ValidatorInfo> = keys[..4]
            .iter()
            .enumerate()
            .map(|(i, key)| ValidatorInfo {
                address: alloy_primitives::Address::with_last_byte(i as u8),
                bls_public_key: key.clone(),
                p2p_peer_id: None,
            })
            .collect();
        for member in 0..4u32 {
            for index in 0..4u32 {
                let key = &keys[member as usize];
                let refusal = check_consensus_key(true, index, key, &set).expect_err("a member's key");
                assert!(refusal.contains(&format!("validator {member}'s")), "{refusal}");
                assert_eq!(check_consensus_key(false, index, key, &set).is_ok(), index == member);
            }
        }
        assert!(check_consensus_key(true, 0, &keys[4], &set).is_ok());
        assert!(check_consensus_key(false, 0, &keys[4], &set).is_err());
        assert!(check_consensus_key(false, 4, &keys[4], &set).is_err(), "an index past the set");
    }

    #[test]
    fn only_a_profile_1_member_serves_and_only_an_abstaining_one_collects() {
        let role = |serve, collect| ViewReportRole { serve, collect };
        assert_eq!(view_report_role(true, false, false, true), role(true, false));
        assert_eq!(view_report_role(true, false, true, true), role(true, true));
        assert_eq!(view_report_role(true, false, true, false), role(true, false), "not allowed");
        for abstaining in [false, true] {
            assert_eq!(view_report_role(true, true, abstaining, true), role(false, false), "an observer");
            assert_eq!(view_report_role(false, false, abstaining, true), role(false, false), "off profile 1");
        }
    }
}

#[cfg(test)]
mod allowlist_tests {
    use super::{connection_allowlist, AllowlistArgs};

    #[test]
    fn off_profile_1_the_allowlist_is_off_unless_the_operator_turns_it_on() {
        let base = AllowlistArgs { validators: 7, ..Default::default() };
        assert!(connection_allowlist(base).expect("ok").is_none());
        let x = ["x".to_owned()];
        assert!(connection_allowlist(AllowlistArgs { allow_peers: &x, ..base }).is_err(), "--allow-peer alone is refused");
        let relay = [n42_h2_net::PeerId::random().to_string()];
        let on = AllowlistArgs { enabled: true, ..base };
        let list = connection_allowlist(AllowlistArgs { allow_peers: &relay, ..on }).expect("ok").expect("on");
        assert_eq!(list.extra.len(), 1);
        assert_eq!(list.other_members, Some(6), "every other member of the set is checked");
        assert!(connection_allowlist(on).expect("as before: an ERROR line, no refusal").is_some());
        assert!(connection_allowlist(AllowlistArgs { allow_peers: &x, ..on }).is_err());
        assert!(connection_allowlist(AllowlistArgs { observer: true, ..on }).is_err(), "not on an observer");
    }

    #[test]
    fn a_profile_1_validator_does_not_start_open_to_everyone() {
        let base = AllowlistArgs { profile1: true, validators: 7, ..Default::default() };
        let err = connection_allowlist(base).expect_err("refused");
        assert!(err.contains("--p2p.allowlist") && err.contains("--p2p.open"), "{err}");
        let example = err.lines().nth(1).expect("an example line");
        assert!(example.contains("--p2p.allowlist --peer /ip4/<address>/tcp/<port>/p2p/<peer id"), "{example}");
        assert!(example.contains("--allow-peer <peer id") && !example.contains("  "), "{example}");
        assert!(connection_allowlist(AllowlistArgs { observer: true, ..base }).expect("a follower").is_none());
        assert!(connection_allowlist(AllowlistArgs { open: true, ..base }).expect("a test network").is_none());

        let on = AllowlistArgs { enabled: true, ..base };
        assert!(connection_allowlist(AllowlistArgs { open: true, ..on }).is_err(), "one or the other");
        let bare = ["/ip4/10.0.0.1/tcp/30740".to_owned()];
        assert!(connection_allowlist(AllowlistArgs { peers: &bare, ..on }).is_err(), "a list that names nobody");
        let id = n42_h2_net::PeerId::random().to_string();
        let named = [bare[0].clone(), format!("/ip4/10.0.0.2/tcp/30740/p2p/{id}")];
        assert!(connection_allowlist(AllowlistArgs { peers: &named, ..on }).expect("ok").is_some());
        assert!(connection_allowlist(AllowlistArgs { allow_peers: &[id], ..on }).expect("ok").is_some());
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const SECRET: &str = "43a928e4e11e75581a1d58d91f5f8e12fb899c15c27d241ce6724caf308367ad";

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    fn key_file(dir: &Path, name: &str, mode: u32) -> String {
        let path = dir.join(name);
        std::fs::write(&path, SECRET).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        path.to_str().expect("utf-8").to_owned()
    }

    #[test]
    fn every_refused_validator_flag_is_refused_on_profile_1_only() {
        for list in [
            &["--chain", "g.json", "--bls-key", SECRET][..],
            &["--bls-key=0x43a928e4e11e75581a1d58d91f5f8e12fb899c15c27d241ce6724caf308367ad"],
            &["--el-ingest", "127.0.0.1:9000"],
            &["--direct-block-push"],
            &["--body-port-offset", "0"],
            &["--test-equivocate"],
            &["--node-key", SECRET],
            &["--node-key"],
            &["--node-key", "/nonexistent/network-key"],
        ] {
            let list = args(list);
            let err = refuse_validator_args(true, &list).expect_err(&list.join(" "));
            let flag = list.iter().find(|arg| arg.starts_with("--") && *arg != "--chain").expect("a flag");
            assert!(err.contains(flag.split('=').next().expect("a name")), "{list:?}: {err}");
            assert!(!err.contains(SECRET), "{list:?} shows its value: {err}");
            refuse_validator_args(false, &list).expect("off profile 1");
        }
    }

    #[test]
    fn node_key_must_be_a_private_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let private = key_file(dir.path(), "private", 0o600);
        let read_only = key_file(dir.path(), "read-only", 0o400);
        let group = key_file(dir.path(), "group", 0o640);
        let world = key_file(dir.path(), "world", 0o604);
        for ok in [&private, &read_only] {
            refuse_validator_args(true, &args(&["--chain", "g.json", "--node-key", ok, "--bls-key-file", ok]))
                .unwrap_or_else(|err| panic!("{ok}: {err}"));
        }
        for bad in [&group, &world, &dir.path().to_str().expect("utf-8").to_owned()] {
            let err = refuse_validator_args(true, &args(&["--node-key", bad])).expect_err(bad);
            assert!(!err.contains(bad.as_str()), "{err}");
            refuse_validator_args(false, &args(&["--node-key", bad])).expect("off profile 1");
        }
    }

    #[test]
    fn a_member_start_without_chain_is_refused() {
        for list in [
            &["--chain-id", "1144", "--genesis", "0x00", "--validators", "v.json", "--index", "0", "--bls-key-file", "k"][..],
            &["--index", "0"],
            &[],
            &["--chains", "g.json"],
        ] {
            let err = require_chain(&args(list)).expect_err(&list.join(" "));
            assert!(err.contains("--chain"), "{err}");
        }
        require_chain(&args(&["--chain", "g.json", "--index", "0"])).expect("--chain");
        require_chain(&args(&["--chain=g.json"])).expect("--chain=");
        require_chain(&args(&["--help"])).expect("usage");
    }
}
