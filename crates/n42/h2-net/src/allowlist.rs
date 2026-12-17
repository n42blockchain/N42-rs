// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Flood fix phase 1 (cross-client ruling 2026-12-16): a Profile-1
//! validator holds connections only with configured peer ids.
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
//! An empty list does not lock the node out: it starts unenforced (the frozen
//! launchers pass no list), logs an ERROR line every [`AllowlistConfig::empty_log_every`]
//! and sets [`METRIC_ALLOWLIST_EMPTY`]. A configured fleet member not connected
//! for longer than [`AllowlistConfig::stale_after`] logs an ERROR line, since a
//! stale peer id is the expected operator mistake.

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
/// Counter: connections refused by the allowlist, by `direction`
/// (`inbound` / `outbound`).
pub const METRIC_ALLOWLIST_REFUSED_TOTAL: &str = "n42_p2p_allowlist_refused_total";

/// The connection allowlist of a Profile-1 validator.
#[derive(Debug, Clone)]
pub struct AllowlistConfig {
    /// Peer ids allowed beside the configured fleet: the operator's relays
    /// and followers.
    pub extra: Vec<PeerId>,
    /// How long a configured member may stay unconnected before an ERROR.
    pub stale_after: Duration,
    /// How often an empty list is reported.
    pub empty_log_every: Duration,
}

impl AllowlistConfig {
    /// The ruling's defaults: 60 s for both.
    pub fn new(extra: Vec<PeerId>) -> Self {
        Self { extra, stale_after: Duration::from_secs(60), empty_log_every: Duration::from_secs(60) }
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
    /// Refusals at the last summary line, and when it was logged.
    summarised: (u64, u64),
    last_summary: Instant,
}

impl AllowlistWatch {
    pub(crate) fn new(config: AllowlistConfig, members: Vec<PeerId>, allowed: usize) -> Self {
        let now = Instant::now();
        let stats = Arc::new(AllowlistStats::default());
        stats.allowed.store(allowed as u64, Ordering::Relaxed);
        metrics::gauge!(METRIC_ALLOWLIST_PEERS).set(allowed as f64);
        metrics::gauge!(METRIC_ALLOWLIST_EMPTY).set(if allowed == 0 { 1.0 } else { 0.0 });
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
            summarised: (0, 0),
            last_summary: now,
        };
        watch.check_empty(now);
        watch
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
        let mut watch = AllowlistWatch::new(config, Vec::new(), 0);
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
        let mut watch = AllowlistWatch::new(config, vec![member, present], 2);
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
    fn the_list_is_the_fleet_and_the_extra_ids() {
        let (a, b, relay) = (PeerId::random(), PeerId::random(), PeerId::random());
        let set = allowed_set(&[a, b], &[relay]);
        assert_eq!(set.len(), 3);
        let behaviour = behaviour(&set).expect("non-empty");
        assert_eq!(behaviour.allowed_peers(), &set);
    }
}
