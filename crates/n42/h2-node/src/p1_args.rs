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
//!   unchecked on a profile-1 one.
//!
//! Refusals name the flag and never its value.

use std::path::Path;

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
  under --peer hides a missing member from it. The flag works on any chain when set
  (an opt-in, not tied to profile 1).";

/// The connection allowlist `h2_validator` runs with (flood fix phase 1,
/// cross-client ruling 2026-12-16), an explicit operator opt-in:
/// `--p2p.allowlist` (`enabled`) turns it on, and the allowed ids are then
/// the `--peer` members' plus `--allow-peer` ones. Without the flag nothing
/// changes, on profile 1 too: no refusal, no ERROR line. Refused on an
/// observer (a follower is where outsiders attach), and `--allow-peer`
/// without the flag is refused rather than silently ignored.
///
/// `validators`: the size of the consensus validator set, so every other
/// member missing from `--peer` is reported.
pub fn connection_allowlist(
    observer: bool,
    enabled: bool,
    allow_peers: &[String],
    validators: usize,
) -> Result<Option<n42_h2_net::AllowlistConfig>, String> {
    if !enabled {
        if allow_peers.is_empty() {
            return Ok(None);
        }
        return Err("--allow-peer needs --p2p.allowlist".to_owned());
    }
    if observer {
        return Err("--p2p.allowlist is for a validator; an observer is where outsiders attach".to_owned());
    }
    let extra = allow_peers
        .iter()
        .map(|id| id.parse::<n42_h2_net::PeerId>().map_err(|e| format!("--allow-peer {id}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let mut config = n42_h2_net::AllowlistConfig::new(extra);
    config.other_members = Some(validators.saturating_sub(1));
    Ok(Some(config))
}

/// One `--peer` value: `<multiaddr>` (the plain form, unchanged) or
/// `<index>=<multiaddr>`, which also records that the member at that address
/// runs validator `<index>` (PROTOTYPE gossip flood guard: the own-signed
/// lane's peer -> index map). A multiaddr starts with `/`, so a value that
/// does is always the plain form.
pub fn split_peer_arg(arg: &str) -> Result<(Option<u32>, &str), String> {
    if arg.starts_with('/') {
        return Ok((None, arg));
    }
    match arg.split_once('=') {
        Some((index, addr)) => {
            let index = index.trim().parse::<u32>().map_err(|e| format!("--peer {arg}: the index before '=': {e}"))?;
            Ok((Some(index), addr))
        }
        None => Ok((None, arg)),
    }
}

/// The peer -> validator index map of the `<index>=<multiaddr>` entries of
/// `--peer`, recorded like the allowlist. It steers the gossip budget's
/// own-signed lane only, never validity. Refused: an index outside the set,
/// this node's own index, an indexed entry without `/p2p/<id>`, one index on
/// two peer ids, and one peer id under two indices.
pub fn member_index(
    peers: &[String],
    validators: usize,
    own_index: Option<u32>,
) -> Result<std::collections::HashMap<n42_h2_net::PeerId, u32>, String> {
    let mut by_peer = std::collections::HashMap::new();
    let mut by_index = std::collections::HashMap::new();
    for arg in peers {
        let (Some(index), addr) = split_peer_arg(arg)? else {
            continue;
        };
        if index as usize >= validators {
            return Err(format!("--peer {arg}: index {index} is outside the validator set (size {validators})"));
        }
        if own_index == Some(index) {
            return Err(format!("--peer {arg}: index {index} is this node's own"));
        }
        // The id is the last component, `/p2p/<id>`, as `fleet_of` reads it.
        let Some(peer) = addr
            .rsplit_once("/p2p/")
            .filter(|(_, id)| !id.contains('/'))
            .and_then(|(_, id)| id.parse::<n42_h2_net::PeerId>().ok())
        else {
            return Err(format!("--peer {arg}: an indexed entry needs /p2p/<peer id> as its last component"));
        };
        if by_index.insert(index, peer).is_some_and(|other| other != peer) {
            return Err(format!("--peer {arg}: index {index} is given to two peer ids"));
        }
        if by_peer.insert(peer, index).is_some_and(|other| other != index) {
            return Err(format!("--peer {arg}: peer {peer} is given two indices"));
        }
    }
    Ok(by_peer)
}

/// The gossip flood guard's knobs from `--p2p.gossip-backpressure`,
/// `--p2p.gossip-msg-budget` and `--p2p.gossip-own-budget` (each
/// `<per second>:<burst>`; PROTOTYPE, all off by default). A malformed value
/// or an own lane without the message budget is refused at start.
pub fn gossip_budget(
    backpressure: Option<&str>,
    messages: Option<&str>,
    own: Option<&str>,
) -> Result<n42_h2_net::GossipBudgetConfig, String> {
    let parse = |flag: &str, raw: Option<&str>| {
        raw.map(|raw| raw.parse::<n42_h2_net::GossipRate>().map_err(|e| format!("{flag}: {e}"))).transpose()
    };
    let config = n42_h2_net::GossipBudgetConfig {
        backpressure: parse("--p2p.gossip-backpressure", backpressure)?,
        messages: parse("--p2p.gossip-msg-budget", messages)?,
        own: parse("--p2p.gossip-own-budget", own)?,
    };
    config.validate()?;
    Ok(config)
}

/// gossipsub peer scoring from `--p2p.gossip-score-consensus-invalid-weight`
/// and `--p2p.gossip-score-behaviour-penalty-weight`: on when either is
/// given; one left out keeps the router's own default (invalid delivery
/// -1, behaviour penalty -10), which the operator then sees named in any
/// refusal. Neither: `None`, no scoring (rs's behaviour so far).
pub fn gossip_scoring(
    invalid: Option<&str>,
    behaviour: Option<&str>,
    slow_peer: Option<&str>,
    ip_colocation: Option<&str>,
) -> Result<Option<n42_h2_net::GossipScoring>, String> {
    let parse = |flag: &str, raw: Option<&str>, default: f64| -> Result<f64, String> {
        let Some(raw) = raw else { return Ok(default) };
        let weight: f64 = raw.trim().parse().map_err(|e| format!("{flag}: {e}"))?;
        if !weight.is_finite() || weight > 0.0 {
            return Err(format!("{flag}: {raw}: a weight is 0 or negative"));
        }
        Ok(weight)
    };
    if [invalid, behaviour, slow_peer, ip_colocation].iter().all(Option::is_none) {
        return Ok(None);
    }
    use n42_h2_net::vbf::{FLAG_SCORE_BEHAVIOUR, FLAG_SCORE_INVALID, FLAG_SCORE_IP_COLOCATION, FLAG_SCORE_SLOW_PEER};
    // An unset weight is the router's default, never zeroed for the operator.
    Ok(Some(n42_h2_net::GossipScoring {
        consensus_invalid_delivery_weight: parse(FLAG_SCORE_INVALID, invalid, -1.0)?,
        behaviour_penalty_weight: parse(FLAG_SCORE_BEHAVIOUR, behaviour, -10.0)?,
        slow_peer_weight: parse(FLAG_SCORE_SLOW_PEER, slow_peer, -0.2)?,
        ip_colocation_weight: parse(FLAG_SCORE_IP_COLOCATION, ip_colocation, -5.0)?,
    }))
}

/// `--p2p.gossip-vbf-workers <n>`: at least 1.
pub fn gossip_vbf_workers(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw else { return Ok(n42_h2_net::vbf::DEFAULT_WORKERS) };
    match raw.trim().parse::<usize>() {
        Ok(n) if (1..=64).contains(&n) => Ok(n),
        _ => Err(format!("--p2p.gossip-vbf-workers: {raw}: expected 1..=64")),
    }
}

#[cfg(test)]
mod gossip_vbf_args_tests {
    use super::{gossip_scoring, gossip_vbf_workers};

    #[test]
    fn scoring_is_off_unless_a_weight_is_given_and_a_missing_one_keeps_the_router_default() {
        assert_eq!(gossip_scoring(None, None, None, None), Ok(None));
        let zero = gossip_scoring(Some("0"), Some("0"), Some("0"), Some("0")).unwrap().unwrap();
        assert_eq!(
            (zero.consensus_invalid_delivery_weight, zero.behaviour_penalty_weight, zero.slow_peer_weight, zero.ip_colocation_weight),
            (0.0, 0.0, 0.0, 0.0)
        );
        let half = gossip_scoring(Some("0"), None, None, None).unwrap().unwrap();
        assert_eq!(half.behaviour_penalty_weight, -10.0, "never zeroed for the operator");
        assert_eq!((half.slow_peer_weight, half.ip_colocation_weight), (-0.2, -5.0), "the router's defaults");
        assert!(gossip_scoring(Some("1"), None, None, None).is_err(), "positive weights are refused");
        assert!(gossip_scoring(None, None, Some("x"), None).is_err());
        // Review M2: two weights at 0, the slow-peer and colocation ones unset.
        let two = gossip_scoring(Some("0"), Some("0"), None, None).unwrap().unwrap();
        let err = n42_h2_net::vbf::check_guard_scoring(true, Some(&two)).unwrap_err();
        assert!(err.contains(n42_h2_net::vbf::FLAG_SCORE_SLOW_PEER) && err.contains(n42_h2_net::vbf::FLAG_SCORE_IP_COLOCATION), "{err}");
        // The guard then refuses the router default (amendments 2 C, 3).
        assert!(n42_h2_net::vbf::check_guard_scoring(true, Some(&half)).is_err());
        assert!(n42_h2_net::vbf::check_guard_scoring(true, Some(&zero)).is_ok());
    }

    #[test]
    fn workers_are_bounded() {
        assert_eq!(gossip_vbf_workers(None), Ok(n42_h2_net::vbf::DEFAULT_WORKERS));
        assert_eq!(gossip_vbf_workers(Some("8")), Ok(8));
        assert!(gossip_vbf_workers(Some("0")).is_err());
        assert!(gossip_vbf_workers(Some("many")).is_err());
    }
}

#[cfg(test)]
mod member_index_tests {
    use super::{gossip_budget, member_index, split_peer_arg};

    fn addr(peer: &n42_h2_net::PeerId) -> String {
        format!("/ip4/10.0.0.1/tcp/30303/p2p/{peer}")
    }

    #[test]
    fn the_plain_peer_form_stays_valid_and_the_indexed_form_is_split() {
        let peer = n42_h2_net::PeerId::random();
        let plain = addr(&peer);
        assert_eq!(split_peer_arg(&plain), Ok((None, plain.as_str())));
        let indexed = format!("3={plain}");
        assert_eq!(split_peer_arg(&indexed), Ok((Some(3), plain.as_str())));
        assert!(split_peer_arg(&format!("x={plain}")).is_err());
        assert!(split_peer_arg(&format!("-1={plain}")).is_err());
    }

    #[test]
    fn the_map_holds_only_the_indexed_entries() {
        let (a, b, c) = (n42_h2_net::PeerId::random(), n42_h2_net::PeerId::random(), n42_h2_net::PeerId::random());
        let peers = vec![format!("1={}", addr(&a)), format!("2={}", addr(&b)), addr(&c)];
        let map = member_index(&peers, 7, Some(0)).expect("valid");
        assert_eq!(map.len(), 2);
        assert_eq!(map[&a], 1);
        assert_eq!(map[&b], 2);
        assert!(!map.contains_key(&c), "a plain entry maps nothing");
        // Without any indexed entry: an empty map (the relay lane for all).
        assert!(member_index(&[addr(&a), addr(&b)], 7, Some(0)).expect("valid").is_empty());
        // The same entry twice is harmless.
        assert_eq!(member_index(&[peers[0].clone(), peers[0].clone()], 7, None).expect("valid").len(), 1);
    }

    #[test]
    fn a_bad_map_is_refused_at_start() {
        let (a, b) = (n42_h2_net::PeerId::random(), n42_h2_net::PeerId::random());
        assert!(member_index(&[format!("7={}", addr(&a))], 7, None).is_err(), "outside the set");
        assert!(member_index(&[format!("0={}", addr(&a))], 7, Some(0)).is_err(), "this node's own index");
        assert!(member_index(&["1=/ip4/10.0.0.1/tcp/30303".to_owned()], 7, None).is_err(), "no peer id");
        assert!(
            member_index(&[format!("1={}", addr(&a)), format!("1={}", addr(&b))], 7, None).is_err(),
            "one index, two peers"
        );
        assert!(
            member_index(&[format!("1={}", addr(&a)), format!("2={}", addr(&a))], 7, None).is_err(),
            "one peer, two indices"
        );
    }

    #[test]
    fn the_budget_flags_are_off_by_default_and_checked() {
        assert!(gossip_budget(None, None, None).expect("ok").is_off());
        let on = gossip_budget(Some("67108864:134217728"), Some("512:256"), Some("50:50")).expect("ok");
        assert_eq!(on.messages.map(|r| (r.per_sec, r.burst)), Some((512.0, 256.0)));
        assert!(gossip_budget(None, None, Some("50:50")).is_err(), "the own lane needs the message budget");
        assert!(gossip_budget(None, Some("512"), None).is_err(), "malformed");
        assert!(gossip_budget(Some("0:1"), None, None).is_err(), "zero rate");
    }
}

#[cfg(test)]
mod allowlist_tests {
    use super::connection_allowlist;

    #[test]
    fn the_allowlist_is_off_unless_the_operator_turns_it_on() {
        // A frozen launcher: --peer entries, no flag. Nothing changes.
        assert!(connection_allowlist(false, false, &[], 7).expect("ok").is_none());
        assert!(connection_allowlist(false, false, &["x".to_owned()], 7).is_err(), "--allow-peer alone is refused");
        let relay = n42_h2_net::PeerId::random().to_string();
        let on = connection_allowlist(false, true, std::slice::from_ref(&relay), 7).expect("ok").expect("on");
        assert_eq!(on.extra.len(), 1);
        assert_eq!(on.other_members, Some(6), "every other member of the set is checked");
        assert!(connection_allowlist(false, true, &["not-a-peer-id".to_owned()], 7).is_err());
        assert!(connection_allowlist(true, true, &[], 7).is_err(), "not on an observer");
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
