// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! GossipSub parameters matching gov5's router.
//!
//! Every constant here is lifted from `internal/p2p/pubsub.go`. They are not
//! arbitrary tuning: a mesh built with different overlay degrees or heartbeat
//! timing still interoperates, but grafts and prunes land at different rates
//! and a mixed fleet behaves inconsistently under load. Matching gov5 keeps a
//! Rust member of the fleet indistinguishable from a Go one at the router
//! level.

use std::time::Duration;

use alloy_primitives::B256;
use libp2p::gossipsub;

use crate::message_id::gov5_message_id_fn;

/// gov5 `gossipSubD` — target mesh degree.
pub const GOSSIP_SUB_D: usize = 8;
/// gov5 `gossipSubDlo` — low watermark.
pub const GOSSIP_SUB_D_LO: usize = 6;
/// go-libp2p-pubsub `GossipSubDhi` default; gov5 does not override it.
pub const GOSSIP_SUB_D_HI: usize = 12;
/// gov5 `gossipSubMcacheLen` — message cache history length.
pub const GOSSIP_SUB_MCACHE_LEN: usize = 6;
/// gov5 `gossipSubMcacheGossip` — history windows gossiped about.
pub const GOSSIP_SUB_MCACHE_GOSSIP: usize = 3;
/// gov5 `gossipSubHeartbeatInterval`.
pub const GOSSIP_SUB_HEARTBEAT: Duration = Duration::from_millis(700);
/// go-libp2p-pubsub `GossipSubHeartbeatInitialDelay` default, which gov5
/// keeps (profile-1 vector V9 `gossipSubParams.HeartbeatInitialDelay`);
/// rust-libp2p's default is 5 s.
pub const GOSSIP_SUB_HEARTBEAT_INITIAL_DELAY: Duration = Duration::from_millis(100);
/// go-libp2p-pubsub `GossipSubIDontWantMessageThreshold` default, which gov5
/// keeps (V9 `gossipSubParams.IDontWantMessageThreshold`): a message of at
/// least this many bytes is announced with IDONTWANT. rust-libp2p's default
/// is 1000.
pub const GOSSIP_SUB_IDONTWANT_THRESHOLD: usize = 1024;
/// gov5 `seenMessagesTTL` — deliberately 30s, not libp2p's 2min default, to
/// keep the seen-cache from growing to hundreds of MB at fleet throughput.
pub const SEEN_MESSAGES_TTL: Duration = Duration::from_secs(30);

/// gov5 `encoder.MaxGossipSize` default, in bytes, before `N42_MAX_GOSSIP_MB`.
pub const DEFAULT_MAX_GOSSIP_SIZE: usize = 1 << 20;

/// The largest block payload this node will publish or accept.
///
/// One mebibyte is gov5's default and it is a *block size* cap that presents as
/// a gas cap: at roughly 107 bytes a transfer it holds a block to about 8,500
/// transactions no matter what the gas limit says, and the give-away is an
/// occupancy that is constant across windows while everything else varies
/// (their `docs/QS_TPS_BENCHMARK.md`, "the block-size cap masquerading as a gas
/// cap"). A full 480M-gas block needs about 2.44 MB.
///
/// So it has to be settable, and it has to be settable *the same way*: gov5
/// reads `N42_MAX_GOSSIP_MB`, and two clients on one chain that disagree about
/// this do not merely differ in throughput — the one with the smaller cap
/// refuses to decode the other's blocks and drops out of the fleet.
///
/// Read once. A cap that changed under a running node would let it publish a
/// block it would then refuse to accept back.
///
/// On a chain that sets its own block size ([`set_max_block_bytes`], the
/// mixed production standard's `maxBlockBytes`, B15) that bound is the cap
/// and the environment is not read.
pub fn max_gossip_size() -> usize {
    block_bytes_or(MAX_BLOCK_BYTES.get().copied(), || {
        *GOSSIP_SIZE.get_or_init(|| gossip_size_from(std::env::var("N42_MAX_GOSSIP_MB").ok().as_deref()))
    })
}

/// The chain's own block size bound, when one was set.
static MAX_BLOCK_BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// Sets the chain's block size bound (profile 1's `maxBlockBytes`, B15) --
/// the one setter for every carrier's bound: the largest decoded block RLP
/// this node publishes or accepts on gossip ([`max_gossip_size`]) and in a
/// `block_by_hash`, `block_push` or range chunk ([`max_block_chunk`]). A
/// profile-1 node sets it from its genesis before the transport is built
/// (`N42_MAX_GOSSIP_MB` is refused there). Unset, every carrier keeps its own
/// default (the gossip cap from `N42_MAX_GOSSIP_MB`, the chunk constant
/// [`crate::rpc::MAX_BLOCK_CHUNK`]).
///
/// A cap that changed under a running node would let it publish a block it
/// would then refuse: setting the same value again is fine; another value,
/// or any value after the gossip cap was already read from the environment
/// and differs, is refused with the size in force.
pub fn set_max_block_bytes(bytes: u64) -> Result<(), u64> {
    let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
    if let Some(read) = GOSSIP_SIZE.get()
        && *read != bytes
        && MAX_BLOCK_BYTES.get().is_none()
    {
        return Err(*read as u64);
    }
    match MAX_BLOCK_BYTES.get_or_init(|| bytes) {
        existing if *existing == bytes => Ok(()),
        existing => Err(*existing as u64),
    }
}

/// The bound on one block chunk of `block_by_hash`, `block_push` and the
/// range protocols: the chain's block size when set, gov5's
/// `MaxBlockChunkSize` otherwise.
pub fn max_block_chunk() -> u64 {
    block_bytes_or(MAX_BLOCK_BYTES.get().copied(), || crate::rpc::MAX_BLOCK_CHUNK as usize) as u64
}

/// What a byte of a block's transactions costs at the least: a zero byte of
/// calldata since EIP-7623. Before it one cost 4; at the gas limits of the
/// chains that ran that way such a block is shorter than the least figure that
/// is derived from [`largest_body`].
const GAS_PER_BYTE: u64 = 10;
/// What a body has beside its transactions, at the most: the header, 1,024
/// rewards of 56 bytes, the lists' own headers.
const BESIDE_TRANSACTIONS: u64 = 128 << 10;

/// The longest body a block of `gas_limit` can have, or `max_bytes`, past which
/// none is read.
pub(crate) const fn largest_body(gas_limit: u64, max_bytes: u64) -> usize {
    let paid = (gas_limit / GAS_PER_BYTE).saturating_add(BESIDE_TRANSACTIONS);
    (if paid < max_bytes { paid } else { max_bytes }) as usize
}

/// `chain` when the chain sets a bound, the carrier's `default` otherwise.
fn block_bytes_or(chain: Option<usize>, default: impl FnOnce() -> usize) -> usize {
    chain.unwrap_or_else(default)
}

/// The gossip cap read from the environment, on a chain without its own
/// bound.
static GOSSIP_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// The cap `N42_MAX_GOSSIP_MB` names, in bytes. Anything unset, unparseable or
/// zero leaves the default: a misread variable must not silently shrink the cap
/// to nothing and take the node off the chain.
fn gossip_size_from(megabytes: Option<&str>) -> usize {
    megabytes
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|mb| *mb > 0)
        .map_or(DEFAULT_MAX_GOSSIP_SIZE, |mb| mb << 20)
}

/// gov5 `GossipMaxSize()` = `snappy.MaxEncodedLen(MaxGossipSize)`.
///
/// Go's `snappy.MaxEncodedLen(n) == 32 + n + n/6`. The router cap has to be the
/// *encoded* bound, not the raw one: gov5 learned this when a cap pinned at
/// 1 MiB silently held the network at the default while producers sized blocks
/// to a raised budget, and libp2p then refused to publish them.
pub fn max_gossip_wire_size() -> usize {
    let size = max_gossip_size();
    32 + size + size / 6
}

/// Builds a gossipsub config equivalent to gov5's router for the given chain.
///
/// `ValidationMode::Anonymous` is the counterpart of gov5's
/// `WithMessageSignaturePolicy(StrictNoSign)` + `WithNoAuthor()`: gov5 publishes
/// messages with no author, no sequence number, and no signature, and rejects
/// any that carry them. Pairing it with [`gossipsub::MessageAuthenticity::Anonymous`]
/// is required — see [`crate::observer`].
pub fn gov5_gossipsub_config(
    genesis_hash: B256,
) -> Result<gossipsub::Config, &'static str> {
    let bounds = QueueBounds::from_env();
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| {
        tracing::info!(target: "n42.h2.net",
            handler_queue = bounds.handler_queue, max_ihave = bounds.max_ihave,
            "gossipsub local queue bounds (N42_GOSSIP_HANDLER_QUEUE, N42_GOSSIP_MAX_IHAVE)");
    });
    gov5_gossipsub_config_with(genesis_hash, bounds)
}

/// Default of libp2p-gossipsub's `connection_handler_queue_len`.
pub const DEFAULT_GOSSIP_HANDLER_QUEUE: usize = 5000;
/// Default of libp2p-gossipsub's `max_control_messages_sent`, the cap on the ids
/// of one IHAVE / IWANT (this libp2p version has no separate `max_ihave_length`).
pub const DEFAULT_GOSSIP_MAX_IHAVE: usize = 5000;

/// Local, wire-neutral bounds on gossipsub's memory: the per-peer send queue
/// (in messages) and the ids per IHAVE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueBounds {
    /// Messages a peer's send queue may hold.
    pub handler_queue: usize,
    /// Message ids one IHAVE may carry.
    pub max_ihave: usize,
}

impl Default for QueueBounds {
    fn default() -> Self {
        Self {
            handler_queue: DEFAULT_GOSSIP_HANDLER_QUEUE,
            max_ihave: DEFAULT_GOSSIP_MAX_IHAVE,
        }
    }
}

impl QueueBounds {
    /// Reads `N42_GOSSIP_HANDLER_QUEUE` and `N42_GOSSIP_MAX_IHAVE`.
    pub fn from_env() -> Self {
        Self::parse(
            std::env::var("N42_GOSSIP_HANDLER_QUEUE").ok().as_deref(),
            std::env::var("N42_GOSSIP_MAX_IHAVE").ok().as_deref(),
        )
    }

    /// Unset, unparseable or zero values keep the default.
    fn parse(queue: Option<&str>, ihave: Option<&str>) -> Self {
        let get = |raw: Option<&str>, default: usize| {
            raw.and_then(|v| v.trim().parse::<usize>().ok()).filter(|n| *n > 0).unwrap_or(default)
        };
        Self {
            handler_queue: get(queue, DEFAULT_GOSSIP_HANDLER_QUEUE),
            max_ihave: get(ihave, DEFAULT_GOSSIP_MAX_IHAVE),
        }
    }
}

fn gov5_gossipsub_config_with(
    genesis_hash: B256,
    bounds: QueueBounds,
) -> Result<gossipsub::Config, &'static str> {
    gossipsub::ConfigBuilder::default()
        .connection_handler_queue_len(bounds.handler_queue)
        .max_control_messages_sent(bounds.max_ihave)
        .heartbeat_interval(GOSSIP_SUB_HEARTBEAT)
        .heartbeat_initial_delay(GOSSIP_SUB_HEARTBEAT_INITIAL_DELAY)
        .idontwant_message_size_threshold(GOSSIP_SUB_IDONTWANT_THRESHOLD)
        .mesh_n(GOSSIP_SUB_D)
        .mesh_n_low(GOSSIP_SUB_D_LO)
        .mesh_n_high(GOSSIP_SUB_D_HI)
        .history_length(GOSSIP_SUB_MCACHE_LEN)
        .history_gossip(GOSSIP_SUB_MCACHE_GOSSIP)
        .duplicate_cache_time(SEEN_MESSAGES_TTL)
        .max_transmit_size(max_gossip_wire_size())
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(gov5_message_id_fn(genesis_hash))
        // A message is forwarded once this node has decoded it, not on
        // receipt (audit 2026-10 round 3, R3-N4): the transport reports
        // every one (`TransportCore::next_event`).
        .validate_messages()
        .build()
        .map_err(|_| "invalid gossipsub configuration")
}

/// Yamux 0.14 uses adaptive receive windows. libp2p-yamux 0.48 no longer
/// exposes the fixed-window and buffer-cap setters from the legacy backend.
/// An explicit legacy window setting is reported once rather than silently
/// implying that the old performance tuning is still in effect.
pub fn yamux_config() -> libp2p::yamux::Config {
    static NOTICE: std::sync::Once = std::sync::Once::new();
    NOTICE.call_once(|| {
        if let Some(window) = std::env::var_os("N42_YAMUX_WINDOW_MB") {
            tracing::warn!(target: "n42.h2.net", ?window,
                "N42_YAMUX_WINDOW_MB is unsupported by libp2p 0.57; using adaptive Yamux flow control");
        }
    });
    libp2p::yamux::Config::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_size_matches_go_snappy_max_encoded_len() {
        // Go: snappy.MaxEncodedLen(1<<20) == 32 + 1048576 + 174762
        assert_eq!(max_gossip_wire_size(), 32 + 1_048_576 + 174_762);
        assert_eq!(max_gossip_wire_size(), 1_223_370);
        // B15: a chain's bound replaces both defaults; none leaves them.
        assert_eq!(block_bytes_or(None, || 7), 7);
        assert_eq!(block_bytes_or(Some(64 << 20), || 7), 64 << 20);
    }

    #[test]
    fn the_gossip_cap_follows_gov5s_variable_and_falls_back_safely() {
        assert_eq!(gossip_size_from(Some("8")), 8 << 20, "gov5's benchmark setting");
        assert_eq!(gossip_size_from(Some(" 4 ")), 4 << 20, "surrounding space is not an error");
        // A cap of zero, or a typo, would refuse every block on the chain. The
        // default is the only safe reading of a variable that did not parse.
        for bad in [Some("0"), Some("eight"), Some(""), None] {
            assert_eq!(gossip_size_from(bad), DEFAULT_MAX_GOSSIP_SIZE, "{bad:?}");
        }
    }

    #[test]
    fn unset_env_leaves_the_default_config_field_for_field() {
        let ours = gov5_gossipsub_config_with(B256::ZERO, QueueBounds::parse(None, None)).unwrap();
        let lib = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(GOSSIP_SUB_HEARTBEAT)
            .heartbeat_initial_delay(GOSSIP_SUB_HEARTBEAT_INITIAL_DELAY)
            .idontwant_message_size_threshold(GOSSIP_SUB_IDONTWANT_THRESHOLD)
            .mesh_n(GOSSIP_SUB_D)
            .mesh_n_low(GOSSIP_SUB_D_LO)
            .mesh_n_high(GOSSIP_SUB_D_HI)
            .history_length(GOSSIP_SUB_MCACHE_LEN)
            .history_gossip(GOSSIP_SUB_MCACHE_GOSSIP)
            .duplicate_cache_time(SEEN_MESSAGES_TTL)
            .max_transmit_size(max_gossip_wire_size())
            .validation_mode(gossipsub::ValidationMode::Anonymous)
            .message_id_fn(gov5_message_id_fn(B256::ZERO))
            .validate_messages()
            .build()
            .unwrap();
        // Debug prints every field (the id function is a closure and is skipped).
        assert_eq!(format!("{ours:?}"), format!("{lib:?}"));
        assert_eq!(ours.connection_handler_queue_len(), 5000);
        assert_eq!(ours.max_control_messages_sent(), 5000);
    }

    #[test]
    fn env_values_are_applied_and_bad_ones_ignored() {
        let b = QueueBounds::parse(Some(" 64 "), Some("500"));
        assert_eq!(b, QueueBounds { handler_queue: 64, max_ihave: 500 });
        let cfg = gov5_gossipsub_config_with(B256::ZERO, b).unwrap();
        assert_eq!(cfg.connection_handler_queue_len(), 64);
        assert_eq!(cfg.max_control_messages_sent(), 500);
        assert_eq!(QueueBounds::parse(Some("0"), Some("x")), QueueBounds::default());
    }

    #[test]
    fn config_builds_with_gov5_parameters() {
        let cfg = gov5_gossipsub_config(B256::ZERO).unwrap();
        assert_eq!(cfg.mesh_n(), GOSSIP_SUB_D);
        assert_eq!(cfg.mesh_n_low(), GOSSIP_SUB_D_LO);
        assert_eq!(cfg.mesh_n_high(), GOSSIP_SUB_D_HI);
        assert_eq!(cfg.history_length(), GOSSIP_SUB_MCACHE_LEN);
        assert_eq!(cfg.history_gossip(), GOSSIP_SUB_MCACHE_GOSSIP);
        assert_eq!(cfg.heartbeat_interval(), GOSSIP_SUB_HEARTBEAT);
        // Profile-1 vector V9: HeartbeatInitialDelay 100 ms,
        // IDontWantMessageThreshold 1024 (go-libp2p-pubsub defaults gov5 keeps).
        assert_eq!(cfg.heartbeat_initial_delay(), Duration::from_millis(100));
        assert_eq!(cfg.idontwant_message_size_threshold(), 1024);
        assert_eq!(cfg.duplicate_cache_time(), SEEN_MESSAGES_TTL);
        assert_eq!(cfg.max_transmit_size(), max_gossip_wire_size());
        assert!(matches!(
            cfg.validation_mode(),
            gossipsub::ValidationMode::Anonymous
        ));
    }
}
