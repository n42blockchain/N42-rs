// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Flood fix phase 1 (cross-client ruling 2026-12-16): a validator holds
//! connections only with configured peer ids (`h2_validator
//! --p2p.allowlist`). A profile-1 validator does not start without it (on a
//! test network: `--p2p.open`); on any other chain it is an operator opt-in.
//!
//! The list is the peer ids of the configured fleet (`--peer
//! .../p2p/<id>`) plus the operator's own relay and follower nodes
//! ([`AllowlistConfig::extra`], `h2_validator --allow-peer <id>`). It is
//! enforced at the connection by libp2p's `allow_block_list` behaviour, the
//! first behaviour of the swarm: an inbound connection from any other peer is
//! closed right after the Noise handshake authenticates its id, a dial to one
//! is refused before it starts, and no other behaviour (gossipsub, the
//! request-response protocols, identify) ever sees the connection. So a
//! refused peer sends no gossip, no IDONTWANT, leaves nothing in the
//! duplicate cache and gets no sync or direct stream. It is neither a
//! gossipsub blacklist (rust-libp2p sends IDONTWANT before that check) nor a
//! validation verdict.
//!
//! An empty list does not lock the node out: it starts unenforced (which
//! `h2_validator` refuses on profile 1), logs an ERROR line every [`AllowlistConfig::empty_log_every`]
//! and sets [`METRIC_ALLOWLIST_EMPTY`]. A configured fleet member not connected
//! for longer than [`AllowlistConfig::stale_after`] logs an ERROR line, since a
//! stale peer id is the expected operator mistake.
//!
//! `--peer` is for consensus members only; followers, relays and observers
//! go under `--allow-peer`. Consensus members missing from the list are
//! counted, not named (the validator set holds BLS keys, not peer ids): the
//! count is the set size - 1 - the distinct `--peer` ids
//! ([`AllowlistConfig::other_members`]), so a non-member listed under
//! `--peer` hides a missing member from it.

use libp2p::PeerId;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Gauge: 1 while this Profile-1 validator runs with an empty connection
/// allowlist (unenforced), 0 when the list is enforced.
pub const METRIC_ALLOWLIST_EMPTY: &str = "n42_p2p_allowlist_empty";
/// Gauge: peer ids on the connection allowlist.
pub const METRIC_ALLOWLIST_PEERS: &str = "n42_p2p_allowlist_peers";
/// Gauge: configured fleet members not connected for longer than the stale
/// threshold.
pub const METRIC_ALLOWLIST_MEMBERS_UNCONNECTED: &str = "n42_p2p_allowlist_members_unconnected";
/// Gauge: consensus members the allowlist cannot account for: the other
/// members of the validator set minus the distinct `--peer` ids.
pub const METRIC_ALLOWLIST_MEMBERS_MISSING: &str = "n42_p2p_allowlist_members_missing";
/// Counter: connections refused by the allowlist, by `direction`
/// (`inbound` / `outbound`).
pub const METRIC_ALLOWLIST_REFUSED_TOTAL: &str = "n42_p2p_allowlist_refused_total";

/// The connection allowlist of a Profile-1 validator.
#[derive(Debug, Clone)]
pub struct AllowlistConfig {
    /// Peer ids allowed beside the configured fleet: the operator's relays
    /// and followers, and members that dial this node and have no address here.
    pub extra: Vec<PeerId>,
    /// How long a configured member may stay unconnected before an ERROR.
    pub stale_after: Duration,
    /// How often an empty list is reported.
    pub empty_log_every: Duration,
    /// The other consensus members of the validator set (its size minus
    /// this node). Each one needs a `--peer .../p2p/<id>` entry or an id in
    /// `extra`: the set holds BLS keys, not peer ids, so a member missing
    /// from both is refused and can only be counted, not named. `None`: not
    /// checked.
    pub other_members: Option<usize>,
}

impl AllowlistConfig {
    /// The ruling's defaults: 60 s for both.
    pub fn new(extra: Vec<PeerId>) -> Self {
        Self {
            extra,
            stale_after: Duration::from_secs(60),
            empty_log_every: Duration::from_secs(60),
            other_members: None,
        }
    }
}

/// What the allowlist did, readable from outside the swarm task.
#[derive(Debug, Default)]
pub struct AllowlistStats {
    /// Peer ids on the list (0: empty, unenforced).
    pub allowed: AtomicU64,
    /// Inbound connections refused.
    pub refused_inbound: AtomicU64,
    /// Outbound dials refused.
    pub refused_outbound: AtomicU64,
    /// ERROR lines logged for an empty list.
    pub empty_errors: AtomicU64,
    /// ERROR lines logged for a configured member left unconnected.
    pub stale_errors: AtomicU64,
    /// ERROR lines logged for consensus members without a `--peer` id.
    pub missing_member_errors: AtomicU64,
    /// `--peer` entries without `/p2p/<id>`, reported at start: they are
    /// dialled but not on the list, so their connection is refused.
    pub bare_peers: AtomicU64,
}

impl AllowlistStats {
    /// Whether the list is enforced (not empty).
    pub fn enforced(&self) -> bool {
        self.allowed.load(Ordering::Relaxed) > 0
    }
}

/// The allowed peer ids: the fleet's plus the extra ones.
pub(crate) fn allowed_set(fleet: &[PeerId], extra: &[PeerId]) -> HashSet<PeerId> {
    fleet.iter().chain(extra).copied().collect()
}

/// The `allow_block_list` behaviour for `allowed`, or none when the list is
/// empty (an empty list is reported, not enforced).
pub(crate) fn behaviour(
    allowed: &HashSet<PeerId>,
) -> Option<libp2p::allow_block_list::Behaviour<libp2p::allow_block_list::AllowedPeers>> {
    if allowed.is_empty() {
        return None;
    }
    let mut behaviour = libp2p::allow_block_list::Behaviour::<libp2p::allow_block_list::AllowedPeers>::default();
    for peer in allowed {
        behaviour.allow_peer(*peer);
    }
    Some(behaviour)
}

/// The periodic checks: empty list, stale members, the refusal summary.
#[derive(Debug)]
pub(crate) struct AllowlistWatch {
    config: AllowlistConfig,
    members: Vec<PeerId>,
    stats: Arc<AllowlistStats>,
    /// When each member was last seen connected (start counts as seen).
    last_connected: HashMap<PeerId, Instant>,
    /// When each member's last stale ERROR was logged.
    last_stale_error: HashMap<PeerId, Instant>,
    last_empty_error: Option<Instant>,
    last_missing_error: Option<Instant>,
    /// Refusals at the last summary line, and when it was logged.
    summarised: (u64, u64),
    last_summary: Instant,
}

impl AllowlistWatch {
    /// `members`: the distinct peer ids of the `--peer` entries; `bare`:
    /// the `--peer` entries that name no peer id.
    pub(crate) fn new(config: AllowlistConfig, members: Vec<PeerId>, bare: &[String], allowed: usize) -> Self {
        let now = Instant::now();
        let stats = Arc::new(AllowlistStats::default());
        stats.allowed.store(allowed as u64, Ordering::Relaxed);
        for addr in bare {
            stats.bare_peers.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                target: "n42.h2.net",
                %addr,
                "--peer entry without /p2p/<id>: it is not on the connection allowlist and its connection is refused"
            );
        }
        if allowed > 0 {
            tracing::info!(
                target: "n42.h2.net",
                allowed,
                members = members.len(),
                "profile 1: connections only with configured peer ids (connection allowlist)"
            );
        }
        let last_connected = members.iter().map(|peer| (*peer, now)).collect();
        let mut watch = Self {
            config,
            members,
            stats,
            last_connected,
            last_stale_error: HashMap::new(),
            last_empty_error: None,
            last_missing_error: None,
            summarised: (0, 0),
            last_summary: now,
        };
        watch.check_empty(now);
        watch.check_missing(now);
        watch.set_gauges();
        watch
    }

    /// The list's gauges. Set on every tick, not once at start: the node
    /// builds its transport before it installs the metrics recorder.
    fn set_gauges(&self) {
        let allowed = self.stats.allowed.load(Ordering::Relaxed);
        metrics::gauge!(METRIC_ALLOWLIST_PEERS).set(allowed as f64);
        metrics::gauge!(METRIC_ALLOWLIST_EMPTY).set(if allowed == 0 { 1.0 } else { 0.0 });
        metrics::gauge!(METRIC_ALLOWLIST_MEMBERS_MISSING).set(self.missing_members() as f64);
    }

    /// Consensus members with no `--peer` id (counted; see
    /// [`AllowlistConfig::other_members`]).
    fn missing_members(&self) -> usize {
        self.config.other_members.map_or(0, |other| other.saturating_sub(self.members.len()))
    }

    fn check_missing(&mut self, now: Instant) {
        let missing = self.missing_members();
        if missing == 0 || !self.stats.enforced() {
            return;
        }
        if self.last_missing_error.is_some_and(|at| now.duration_since(at) < self.config.empty_log_every) {
            return;
        }
        self.last_missing_error = Some(now);
        // An `--allow-peer` id may be a member's that dials this node and has no
        // address here. The set does not say whose it is.
        let extra = self.config.extra.len();
        if missing <= extra {
            tracing::warn!(
                target: "n42.h2.net",
                members = missing,
                allow_peers = extra,
                "consensus members without a --peer entry: they connect if their ids are among those of --allow-peer"
            );
            return;
        }
        let missing = missing - extra;
        for _ in 0..missing {
            self.stats.missing_member_errors.fetch_add(1, Ordering::Relaxed);
        }
        // One line per missing member: the set names BLS keys, not peer ids,
        // so the member is named by its position in the shortfall only.
        for nth in 1..=missing {
            tracing::error!(
                target: "n42.h2.net",
                nth,
                missing,
                other_members = self.config.other_members.unwrap_or(0),
                listed = self.members.len(),
                "consensus member without a --peer <addr>/p2p/<id> entry or an --allow-peer id: it is not on the connection allowlist and is refused"
            );
        }
    }

    pub(crate) fn stats(&self) -> Arc<AllowlistStats> {
        self.stats.clone()
    }

    /// How often [`Self::tick`] should run.
    pub(crate) fn tick_every(&self) -> Duration {
        (self.config.stale_after.min(self.config.empty_log_every) / 4)
            .clamp(Duration::from_millis(50), Duration::from_secs(5))
    }

    pub(crate) fn refused(&self, inbound: bool) {
        let (counter, direction) = if inbound {
            (&self.stats.refused_inbound, "inbound")
        } else {
            (&self.stats.refused_outbound, "outbound")
        };
        counter.fetch_add(1, Ordering::Relaxed);
        metrics::counter!(METRIC_ALLOWLIST_REFUSED_TOTAL, "direction" => direction).increment(1);
    }

    fn check_empty(&mut self, now: Instant) {
        if self.stats.enforced() {
            return;
        }
        if self.last_empty_error.is_some_and(|at| now.duration_since(at) < self.config.empty_log_every) {
            return;
        }
        self.last_empty_error = Some(now);
        self.stats.empty_errors.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            target: "n42.h2.net",
            "profile-1 validator without a connection allowlist: any peer can connect; \
             configure the members with --peer <addr>/p2p/<id> and own relays with --allow-peer <id>"
        );
    }

    /// One round of checks; `connected` says whether a peer is connected now.
    pub(crate) fn tick(&mut self, connected: impl Fn(&PeerId) -> bool) {
        let now = Instant::now();
        self.check_empty(now);
        self.check_missing(now);
        self.set_gauges();
        let mut unconnected = 0u64;
        for peer in &self.members {
            if connected(peer) {
                self.last_connected.insert(*peer, now);
                self.last_stale_error.remove(peer);
                continue;
            }
            let since = self.last_connected.get(peer).copied().unwrap_or(now);
            let for_ = now.duration_since(since);
            if for_ <= self.config.stale_after {
                continue;
            }
            unconnected += 1;
            if self.last_stale_error.get(peer).is_some_and(|at| now.duration_since(*at) < self.config.stale_after) {
                continue;
            }
            self.last_stale_error.insert(*peer, now);
            self.stats.stale_errors.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                target: "n42.h2.net",
                %peer,
                secs = for_.as_secs(),
                "configured member not connected; check its peer id in --peer (a stale id is refused by its node)"
            );
        }
        metrics::gauge!(METRIC_ALLOWLIST_MEMBERS_UNCONNECTED).set(unconnected as f64);
        // One summary line a minute while refusals happen, never one per refusal.
        if now.duration_since(self.last_summary) >= Duration::from_secs(60) {
            let inbound = self.stats.refused_inbound.load(Ordering::Relaxed);
            let outbound = self.stats.refused_outbound.load(Ordering::Relaxed);
            if (inbound, outbound) != self.summarised {
                tracing::warn!(
                    target: "n42.h2.net",
                    inbound = inbound - self.summarised.0,
                    outbound = outbound - self.summarised.1,
                    "connections refused by the allowlist in the last minute (peers not configured)"
                );
                self.summarised = (inbound, outbound);
            }
            self.last_summary = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_list_is_unenforced_and_reported_once_per_interval() {
        assert!(behaviour(&HashSet::new()).is_none());
        let mut config = AllowlistConfig::new(Vec::new());
        config.empty_log_every = Duration::from_millis(40);
        let mut watch = AllowlistWatch::new(config, Vec::new(), &[], 0);
        let stats = watch.stats();
        assert!(!stats.enforced());
        assert_eq!(stats.empty_errors.load(Ordering::Relaxed), 1, "one ERROR at start");
        watch.tick(|_| false);
        assert_eq!(stats.empty_errors.load(Ordering::Relaxed), 1, "not again within the interval");
        std::thread::sleep(Duration::from_millis(60));
        watch.tick(|_| false);
        assert_eq!(stats.empty_errors.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_member_unconnected_past_the_threshold_is_an_error_once_per_interval() {
        let member = PeerId::random();
        let present = PeerId::random();
        let mut config = AllowlistConfig::new(Vec::new());
        config.stale_after = Duration::from_millis(40);
        let mut watch = AllowlistWatch::new(config, vec![member, present], &[], 2);
        let stats = watch.stats();
        assert!(stats.enforced());
        assert_eq!(stats.empty_errors.load(Ordering::Relaxed), 0);
        watch.tick(|p| *p == present);
        assert_eq!(stats.stale_errors.load(Ordering::Relaxed), 0, "inside the threshold");
        std::thread::sleep(Duration::from_millis(60));
        watch.tick(|p| *p == present);
        assert_eq!(stats.stale_errors.load(Ordering::Relaxed), 1, "the absent member only");
        watch.tick(|p| *p == present);
        assert_eq!(stats.stale_errors.load(Ordering::Relaxed), 1, "once per interval");
        watch.tick(|_| true);
        std::thread::sleep(Duration::from_millis(20));
        watch.tick(|p| *p == present);
        assert_eq!(stats.stale_errors.load(Ordering::Relaxed), 1, "reconnected: the clock restarts");
    }

    #[test]
    fn members_without_a_peer_id_and_bare_entries_are_errors() {
        let mut config = AllowlistConfig::new(Vec::new());
        config.other_members = Some(6);
        config.empty_log_every = Duration::from_millis(40);
        let listed = vec![PeerId::random(), PeerId::random(), PeerId::random(), PeerId::random()];
        let mut watch = AllowlistWatch::new(config, listed, &["/ip4/10.0.0.9/tcp/30303".to_owned()], 4);
        let stats = watch.stats();
        assert_eq!(stats.bare_peers.load(Ordering::Relaxed), 1, "the bare entry is reported at start");
        assert_eq!(stats.missing_member_errors.load(Ordering::Relaxed), 2, "one ERROR per missing member");
        watch.tick(|_| true);
        assert_eq!(stats.missing_member_errors.load(Ordering::Relaxed), 2, "not again within the interval");
        std::thread::sleep(Duration::from_millis(60));
        watch.tick(|_| true);
        assert_eq!(stats.missing_member_errors.load(Ordering::Relaxed), 4);
        // Members given by --allow-peer: no ERROR for as many as there are ids.
        for (ids, errors) in [(1, 1), (2, 0), (3, 0)] {
            let mut config = AllowlistConfig::new((0..ids).map(|_| PeerId::random()).collect());
            config.other_members = Some(3);
            let watch = AllowlistWatch::new(config, vec![PeerId::random()], &[], 1 + ids);
            assert_eq!(watch.stats().missing_member_errors.load(Ordering::Relaxed), errors, "{ids} ids");
        }
        // Every member listed: nothing.
        let mut config = AllowlistConfig::new(Vec::new());
        config.other_members = Some(2);
        let watch = AllowlistWatch::new(config, vec![PeerId::random(), PeerId::random()], &[], 2);
        assert_eq!(watch.stats().missing_member_errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_gauges_reach_a_recorder_installed_after_the_transport() {
        // As in h2_validator: the watch is built first, the recorder later.
        let mut watch = AllowlistWatch::new(AllowlistConfig::new(Vec::new()), Vec::new(), &[], 0);
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || watch.tick(|_| false));
        let text = handle.render();
        assert!(text.contains("n42_p2p_allowlist_empty 1"), "{text}");
        assert!(text.contains("n42_p2p_allowlist_peers 0"), "{text}");
    }

    #[test]
    fn the_list_is_the_fleet_and_the_extra_ids() {
        let (a, b, relay) = (PeerId::random(), PeerId::random(), PeerId::random());
        let set = allowed_set(&[a, b], &[relay]);
        assert_eq!(set.len(), 3);
        let behaviour = behaviour(&set).expect("non-empty");
        assert_eq!(behaviour.allowed_peers(), &set);
    }
}
