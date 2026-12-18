// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The GossipSub transport a Rust node uses to speak HotStuff-2 v4 with a gov5
//! fleet, in both directions.
//!
//! This carries the mesh, the `/rpc/status/1/ssz_snappy` handshake, and the
//! envelope codec, and it hands decoded envelopes up rather than judging them:
//! whether an envelope is a valid `Decide`, a vote worth counting, or a message
//! from a validator at all is a consensus question, answered above this layer by
//! [`n42_h2_consensus`]. What this layer does guarantee is chain binding — the
//! decoder rejects any envelope carrying a different chain id or genesis hash,
//! so cross-chain replay never reaches the caller.
//!
//! Publishing is anonymous by protocol, not by omission: gov5 runs
//! `StrictNoSign` + `NoAuthor`, so a libp2p-signed message from this node would
//! be rejected outright by every fleet member. Authentication of consensus
//! messages is BLS over the envelope preimage, carried inside the message.
//!
//! Transport matches gov5's host (`internal/p2p/options.go`): TCP with Noise and
//! Yamux. gov5 also listens on QUIC-v1; dialing it from here is possible but not
//! enabled by default, because a QUIC dial to a node that only advertises TCP
//! fails in a way that is easy to misread as a consensus problem.

// rustc 1.100 reports `unreachable_code` inside libp2p's `NetworkBehaviour`
// derive and on the `with_behaviour` error arm: both handle an error type that
// has no values. The code is libp2p's shape, not something to rewrite here.
#![allow(unreachable_code)]

use std::collections::{HashMap, HashSet};

use alloy_primitives::B256;
use std::time::Duration;

use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity};
use libp2p::request_response;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identity::Keypair, Multiaddr, PeerId, Swarm, SwarmBuilder};
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_wire::h2_v4::{decode_gossip, encode_gossip, H2V4Envelope, H2V4Error};

use crate::config::gov5_gossipsub_config;
use crate::rpc::{
    block_by_hash_behaviour, block_push_behaviour, bodies_by_range_behaviour, status_behaviour,
    BlockByHashBehaviour, BlockPushBehaviour,
    BlockChunk, BlockReply, BlockTxnsBehaviour, BlockTxnsReply, BlockTxnsRequest,
    BodiesByRangeBehaviour, RangeReply, RangeRequest, StatusBehaviour,
};
use crate::status::Status;
use crate::block_gossip::gov5_block_topic;
use crate::topic::{fork_scoped_topic, h2_v4_topic};
use n42_h2_wire::h2_wire::{decode_gov5_gossip_message, encode_gov5_gossip_message};
use n42_h2_wire::H2Message;

/// Errors that stop a transport from starting.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The gossipsub parameters were rejected by libp2p.
    #[error("gossipsub configuration rejected: {0}")]
    Config(&'static str),
    /// The verify-before-forward guard cannot start as configured
    /// (amendments 2 C and 3, or no profile 1).
    #[error("gossip guard: {0}")]
    Guard(String),
    /// The gossipsub behaviour could not be constructed.
    #[error("gossipsub behaviour: {0}")]
    Behaviour(String),
    /// Building the libp2p transport failed.
    #[error("transport: {0}")]
    Transport(String),
    /// A listen address could not be bound.
    #[error("listen on {addr}: {source}")]
    Listen {
        /// The address that failed to bind.
        addr: Multiaddr,
        /// The underlying libp2p error.
        source: libp2p::TransportError<std::io::Error>,
    },
    /// Subscribing to the v4 topic failed.
    #[error("subscribe to {topic}: {source}")]
    Subscribe {
        /// The topic that could not be subscribed.
        topic: String,
        /// The underlying gossipsub error.
        source: gossipsub::SubscriptionError,
    },
}

/// Why an outbound message did not reach the mesh.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// The envelope names a different chain than this transport follows.
    /// Publishing it would put a message on the wire that every fleet member —
    /// and this node itself — rejects, so it is refused here instead.
    #[error("envelope chain identity does not match the transport's")]
    IdentityMismatch,
    /// The envelope could not be encoded.
    #[error("encode envelope: {0}")]
    Encode(#[from] H2V4Error),
    /// gossipsub refused the message. The common case on a healthy node is
    /// [`gossipsub::PublishError::NoPeersSubscribedToTopic`], which means the
    /// mesh has not formed yet — a retry once peers connect is the right
    /// response, not an error to the operator.
    #[error("publish to mesh: {0}")]
    Gossipsub(#[from] gossipsub::PublishError),
}

impl PublishError {
    /// Whether the message is already on the wire.
    ///
    /// gossipsub dedupes by message id, and gov5's id is a hash of the payload,
    /// so re-sending an identical message is refused as a duplicate. That is
    /// success from the sender's point of view — the fleet has the message —
    /// and consensus engines re-broadcast on purpose, so treating it as a
    /// failure buries the real ones in noise.
    pub const fn is_already_published(&self) -> bool {
        matches!(self, Self::Gossipsub(gossipsub::PublishError::Duplicate))
    }

    /// Whether retrying once the mesh has peers is likely to succeed.
    ///
    /// A node that comes up before the fleet does hits this on every send until
    /// its first mesh peer appears, so callers need to distinguish it from a
    /// message that will never be publishable.
    pub const fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Gossipsub(
                gossipsub::PublishError::NoPeersSubscribedToTopic
                    | gossipsub::PublishError::AllQueuesFull(_)
            )
        )
    }
}

/// gov5's `GossipMobilePacketMessage` (`internal/p2p/topics.go`).
pub const MOBILEVERIFY_PACKET_KIND: &str = "mobileverify_packet";
/// gov5's `GossipMobileRegistrationMessage`.
pub const MOBILEVERIFY_REGISTRATION_KIND: &str = "mobileverify_registration";

/// One of the two mobile-verification topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobileTopic {
    /// `mobileverify_packet`: `StreamPacket` V2 bytes.
    Packet,
    /// `mobileverify_registration`: `pubkey48 ‖ pop96`.
    Registration,
}

/// How a transport is wired to a fleet.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// The chain this transport accepts and emits envelopes for. Envelopes
    /// carrying any other chain id or genesis hash are rejected by the decoder,
    /// so this is the primary defence against cross-chain replay.
    pub identity: H2V4ChainIdentity,
    /// Addresses to listen on. A node can follow a fleet by dialing out only,
    /// but a validator should listen: fleet members dial back, and a validator
    /// that cannot be reached will miss votes addressed to it.
    pub listen_addrs: Vec<Multiaddr>,
    /// Fleet members to dial on startup, as full multiaddrs including `/p2p/<peer id>`.
    pub bootstrap_peers: Vec<Multiaddr>,
    /// Idle connection timeout. gov5 keeps fleet connections long-lived.
    pub idle_connection_timeout: Duration,
    /// How often a `bootstrap_peers` member that is not connected is dialled
    /// again. A fleet is a static mesh: without this a member that was not up
    /// at start, or whose connection closed, stays gone until a restart.
    /// The default is gov5's: `ensurePeerConnections` runs every 10 s over
    /// its static peers (`internal/p2p/watch_peers.go`).
    pub redial_interval: Duration,
    /// Joins gov5's two mobile-verification topics,
    /// `/n42/<fork digest>/mobileverify_{packet,registration}/ssz_snappy`
    /// (raw payloads despite the suffix). Off by default: a node that serves
    /// no phones neither subscribes nor relays them.
    pub mobileverify: bool,
    /// Whether this node asks peers over the sync v1.1 protocols
    /// (`bodies_by_range/2`, `commit_qc/1`) when they list them; `None`
    /// reads `N42_SYNC_V11` (on unless `off`).
    pub sync_v11_client: Option<bool>,
    /// Whether this node serves the sync v1.1 protocols (and lists them in
    /// identify). On by default; off makes a v1-only peer, as gov5's main
    /// line and n42-26 are.
    pub sync_v11_serve: bool,
    /// Profile 1: validate every gossip message before it is forwarded
    /// (AM36, [`crate::validate`]). `None` keeps the earlier rule: a
    /// consensus message is forwarded once it decodes, a body, a transaction
    /// batch or a mobile message unread.
    pub profile1: Option<crate::validate::Profile1Gossip>,
    /// Flood fix phase 1: hold connections only with the fleet's peer ids
    /// and [`crate::allowlist::AllowlistConfig::extra`] ones (a Profile-1
    /// validator). `None`: any peer may connect, as before.
    pub connection_allowlist: Option<crate::allowlist::AllowlistConfig>,
    /// PROTOTYPE gossip flood guard (G1 Option A, [`crate::gossip_budget`]):
    /// every layer off by default, and with all of them off the transport,
    /// the router and the wire are unchanged.
    pub gossip_budget: crate::gossip_budget::GossipBudgetConfig,
    /// The validator index each configured member runs (`--peer
    /// <index>=<multiaddr>`). Steers the gossip budget's own-signed lane
    /// only, never validity; empty: every message uses the relay lane.
    pub member_index: HashMap<PeerId, u32>,
    /// Flood fix phase 2, release 1: verify a consensus message before it
    /// is forwarded ([`crate::vbf`]). Needs [`Self::profile1`]. `None` (the
    /// default): forwarded once AM36 accepts it, as before.
    pub gossip_vbf: Option<crate::vbf::VbfConfig>,
    /// gossipsub peer scoring, set by the operator. `None` (the default):
    /// no scoring, as rs has always run.
    pub gossip_scoring: Option<crate::vbf::GossipScoring>,
}

impl TransportConfig {
    /// A config for `identity` with no listeners and no peers yet.
    pub fn new(identity: H2V4ChainIdentity) -> Self {
        Self {
            identity,
            listen_addrs: Vec::new(),
            bootstrap_peers: Vec::new(),
            idle_connection_timeout: Duration::from_secs(300),
            redial_interval: Duration::from_secs(10),
            mobileverify: false,
            sync_v11_client: None,
            sync_v11_serve: true,
            profile1: None,
            connection_allowlist: None,
            gossip_budget: crate::gossip_budget::GossipBudgetConfig::default(),
            member_index: HashMap::new(),
            gossip_vbf: None,
            gossip_scoring: None,
        }
    }

    /// Turns the verify-before-forward guard on (see [`Self::gossip_vbf`]).
    pub fn with_gossip_vbf(mut self, vbf: crate::vbf::VbfConfig) -> Self {
        self.gossip_vbf = Some(vbf);
        self
    }

    /// Turns gossipsub peer scoring on (see [`Self::gossip_scoring`]).
    pub const fn with_gossip_scoring(mut self, scoring: crate::vbf::GossipScoring) -> Self {
        self.gossip_scoring = Some(scoring);
        self
    }

    /// Turns on the gossip flood guard's layers that `budget` sets (see
    /// [`Self::gossip_budget`]).
    pub const fn with_gossip_budget(mut self, budget: crate::gossip_budget::GossipBudgetConfig) -> Self {
        self.gossip_budget = budget;
        self
    }

    /// Records that `peer` runs validator `index` (see [`Self::member_index`]).
    pub fn with_member_index(mut self, peer: PeerId, index: u32) -> Self {
        self.member_index.insert(peer, index);
        self
    }

    /// Holds connections only with the fleet's peer ids plus `allowlist.extra`
    /// (see [`Self::connection_allowlist`]).
    pub fn with_connection_allowlist(mut self, allowlist: crate::allowlist::AllowlistConfig) -> Self {
        self.connection_allowlist = Some(allowlist);
        self
    }

    /// Validates gossip before forwarding it, under profile 1's rules
    /// (see [`Self::profile1`]).
    pub fn with_profile1(mut self, profile1: crate::validate::Profile1Gossip) -> Self {
        self.profile1 = Some(profile1);
        self
    }

    /// Sets whether this node asks peers over sync v1.1 (see
    /// [`Self::sync_v11_client`]).
    pub const fn with_sync_v11_client(mut self, on: bool) -> Self {
        self.sync_v11_client = Some(on);
        self
    }

    /// Sets whether this node serves sync v1.1 (see [`Self::sync_v11_serve`]).
    pub const fn with_sync_v11_serve(mut self, on: bool) -> Self {
        self.sync_v11_serve = on;
        self
    }

    /// Joins the mobile-verification topics (see [`Self::mobileverify`]).
    pub const fn with_mobileverify(mut self, on: bool) -> Self {
        self.mobileverify = on;
        self
    }

    /// Adds a peer to dial on startup.
    pub fn with_peer(mut self, addr: Multiaddr) -> Self {
        self.bootstrap_peers.push(addr);
        self
    }

    /// Sets how often an unconnected fleet member is dialled again.
    pub const fn with_redial_interval(mut self, interval: Duration) -> Self {
        self.redial_interval = interval;
        self
    }

    /// Adds a listen address.
    pub fn with_listen_addr(mut self, addr: Multiaddr) -> Self {
        self.listen_addrs.push(addr);
        self
    }
}

/// Where the answer to a [`TransportEvent::BlockRequest`] goes.
#[derive(Debug)]
pub struct BlockRequestChannel(request_response::ResponseChannel<BlockReply>, request_response::InboundRequestId);

/// Where the answer to a [`TransportEvent::RangeRequest`] goes.
#[derive(Debug)]
pub struct RangeRequestChannel(
    request_response::ResponseChannel<RangeReply>,
    request_response::InboundRequestId,
);

/// Whatever a server holds for a reply (a serve slot, a byte budget),
/// kept by the transport until libp2p has sent the reply or given up on
/// it, then dropped. See [`H2V4Transport::respond_range_holding`].
pub struct ServeGuard(#[allow(dead_code)] Box<dyn std::any::Any + Send>);

impl ServeGuard {
    /// Wraps what is to be held.
    pub fn new<T: Send + 'static>(held: T) -> Self {
        Self(Box::new(held))
    }
}

impl std::fmt::Debug for ServeGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServeGuard")
    }
}

/// Where an answer to a named-transactions request goes.
#[derive(Debug)]
pub struct BlockTxnsChannel(request_response::ResponseChannel<BlockTxnsReply>, request_response::InboundRequestId);

/// A debug line for a vote or commit vote that arrived over gossip, before
/// it is handed on: message id, topic, the peer that delivered it
/// (gossipsub's propagation source), view, voter and the validation verdict.
/// With the engine's drop lines (`n42::cl::voting`) it tells a vote that
/// never reached the transport from one the engine dropped. Nothing is
/// formatted unless the target is enabled at debug.
fn log_gossip_vote(
    message_id: &gossipsub::MessageId,
    topic: &gossipsub::TopicHash,
    propagation_source: &PeerId,
    event: Option<&TransportEvent>,
    verdict: gossipsub::MessageAcceptance,
) {
    let message = match event {
        Some(TransportEvent::Native { message, .. }) => &**message,
        Some(TransportEvent::Envelope { envelope, .. }) => &envelope.message,
        _ => return,
    };
    let (kind, vote) = match message {
        H2Message::Vote(vote) => ("vote", vote),
        H2Message::CommitVote(vote) => ("commit_vote", vote),
        _ => return,
    };
    let verdict = match verdict {
        gossipsub::MessageAcceptance::Accept => "accept",
        gossipsub::MessageAcceptance::Reject => "reject",
        gossipsub::MessageAcceptance::Ignore => "ignore",
    };
    tracing::debug!(target: "n42.h2.net.vote", %message_id, %topic, %propagation_source,
        kind, view = vote.view, voter = vote.voter, block_hash = %vote.block_hash, verdict,
        "gossip vote received");
}

/// What the transport saw.
#[derive(Debug)]
pub enum TransportEvent {
    /// A chain-bound envelope that decoded cleanly. Not verified: the BLS
    /// signatures inside are checked by the consensus layer, which is also the
    /// only layer that knows the current validator set.
    Envelope {
        /// The peer that delivered it. gov5 publishes with `NoAuthor`, so this
        /// is `None` for fleet traffic; it is populated only if some peer
        /// publishes with authorship, which a v4 fleet does not.
        from: Option<PeerId>,
        /// The decoded envelope.
        envelope: Box<H2V4Envelope>,
        /// The verify-before-forward guard verified its signature in the
        /// engine's signing domain (for a certificate-only message, its
        /// bound certificate); false for a progress vote, an undecided or
        /// over-budget copy, and with the guard off. The engine records a
        /// flagged vote as verified section-7 evidence, outside the budget.
        signature_verified: bool,
    },
    /// A payload that did not decode as an envelope for this chain. Worth
    /// surfacing rather than dropping: on a healthy fleet this should never
    /// fire, so it is a signal.
    Rejected {
        /// The peer that delivered it.
        from: Option<PeerId>,
        /// Why it was rejected.
        reason: String,
    },
    /// A transaction message from the chain's transaction topic, compressed as
    /// received; see [`crate::tx_gossip`].
    Transactions {
        /// The peer that delivered it.
        from: Option<PeerId>,
        /// The raw-snappy payload.
        data: Vec<u8>,
    },
    /// A consensus message from the chain's native topic —
    /// `/n42/<fork digest>/hotstuff_consensus/ssz_snappy`, where a gov5 fleet
    /// runs its consensus. Native encoding, no chain-bound envelope: the
    /// topic is already chain-scoped by its fork digest. Signatures are
    /// verified by the consensus layer, as for [`Self::Envelope`].
    Native {
        /// The peer that delivered it, when authored.
        from: Option<PeerId>,
        /// The decoded message.
        message: Box<H2Message>,
        /// As for [`Self::Envelope`].
        signature_verified: bool,
    },
    /// A peer asked for a block by hash (gov5's fetch-on-miss). Answer with
    /// [`H2V4Transport::respond_block`]; every request must be answered, a
    /// dropped channel leaves the peer waiting out its timeout.
    BlockRequest {
        /// Who asked.
        peer: PeerId,
        /// The block they want.
        hash: B256,
        /// Where the answer goes.
        channel: BlockRequestChannel,
    },
    /// A block this node asked for came back — or the peer said no.
    BlockFetched {
        /// Who answered.
        peer: PeerId,
        /// The block asked for.
        hash: B256,
        /// The block, or the peer's error.
        reply: BlockReply,
    },
    /// A block request never got an answer.
    BlockFetchFailed {
        /// Who was asked.
        peer: PeerId,
        /// The block asked for.
        hash: B256,
        /// Why.
        reason: String,
    },
    /// A peer asked for a range of blocks over `bodies_by_range/2` (sync
    /// standard §5.1). Answer with [`H2V4Transport::respond_range_v2`]. A
    /// request that does not decode, or from a peer without a status
    /// exchange, was answered by the transport already.
    RangeV2Request {
        /// Who asked.
        peer: PeerId,
        /// What they want.
        request: crate::sync_v11::bodies::RangeV2Request,
        /// Where the answer goes.
        channel: crate::sync_v11::peers::RangeV2Channel,
    },
    /// A peer asked for the commit QC anchoring a block over `commit_qc/1`
    /// (sync standard §5.2). Answer with [`H2V4Transport::respond_commit_qc`].
    CommitQcRequest {
        /// Who asked.
        peer: PeerId,
        /// What they want.
        request: crate::sync_v11::commit_qc::CommitQcRequest,
        /// Where the answer goes.
        channel: crate::sync_v11::peers::CommitQcChannel,
    },
    /// A commit QC this node asked for ([`H2V4Transport::request_commit_qc`])
    /// came back: the SUCCESS payload, unchecked (see
    /// [`crate::sync_v11::commit_qc::check_commit_qc`]), or why not -- a
    /// refusal, a failure, or a peer that does not speak the protocol.
    CommitQcFetched {
        /// Who was asked.
        peer: PeerId,
        /// What was asked.
        request: crate::sync_v11::commit_qc::CommitQcRequest,
        /// The payload, or the reason there is none.
        reply: Result<Vec<u8>, String>,
    },
    /// A peer asked for a range of blocks by number (gov5's range sync,
    /// how a member that starts behind catches up). Answer with
    /// [`H2V4Transport::respond_range`].
    RangeRequest {
        /// Who asked.
        peer: PeerId,
        /// What they want.
        request: RangeRequest,
        /// Where the answer goes.
        channel: RangeRequestChannel,
    },
    /// A range this node asked for came back — or the peer said no.
    RangeFetched {
        /// Who answered.
        peer: PeerId,
        /// What was asked.
        request: RangeRequest,
        /// The blocks, in order, or the peer's error.
        reply: RangeReply,
    },
    /// A peer wants named transactions of a block it could not assemble
    /// from its own queue (`BLOCK_TXNS_PROTOCOL`).
    BlockTxnsRequested {
        /// Who asked.
        peer: PeerId,
        /// Which block and which positions.
        request: BlockTxnsRequest,
        /// Where the answer goes.
        channel: BlockTxnsChannel,
    },
    /// Named transactions this node asked for came back -- or the peer said
    /// no, which includes a peer that does not speak the protocol at all.
    BlockTxnsFetched {
        /// Who answered.
        peer: PeerId,
        /// What was asked.
        request: BlockTxnsRequest,
        /// The transactions in the order they were asked for, or the error.
        reply: BlockTxnsReply,
    },
    /// A leader handed this node a block body directly, without being asked.
    ///
    /// The payload is what `block_by_hash` would have answered with, so a
    /// consumer can treat it exactly as it treats a fetched body — which is the
    /// point: no second path to keep correct.
    BlockPushed {
        /// The leader that sent it.
        peer: PeerId,
        /// The body, as a chunk.
        chunk: BlockChunk,
    },
    /// A `StreamPacket` from gov5's `mobileverify_packet` topic, raw as
    /// received (gov5 gossips it uncompressed). Validated above the
    /// transport, which needs the head.
    MobilePacket {
        /// The peer that delivered it, when authored.
        from: Option<PeerId>,
        /// The encoded packet.
        data: Vec<u8>,
    },
    /// A registration from gov5's `mobileverify_registration` topic:
    /// `pubkey48 ‖ pop96`, raw.
    MobileRegistration {
        /// The peer that delivered it, when authored.
        from: Option<PeerId>,
        /// The payload.
        data: Vec<u8>,
    },
    /// A block body arrived on the chain's block topic, still compressed.
    /// Which header shapes to accept is the consumer's decision — see
    /// [`crate::block_gossip::HeaderProfile`] — so it is not decoded here.
    Block {
        /// The peer that delivered it, when authored.
        from: Option<PeerId>,
        /// The raw-snappy payload.
        data: Vec<u8>,
    },
    /// The transport joined the v4 topic.
    Subscribed,
    /// A fleet member connected.
    PeerConnected(PeerId),
    /// A fleet member went away.
    PeerDisconnected(PeerId),
    /// A listen address became active.
    Listening(Multiaddr),
    /// A peer completed the gov5 status handshake with us. Until this happens
    /// the connection is on borrowed time.
    StatusExchanged {
        /// The peer.
        peer: PeerId,
        /// Their reported genesis hash.
        genesis_hash: alloy_primitives::B256,
        /// Their reported head height.
        height: u64,
        /// Whether their fork digest matches the chain this node follows.
        /// A mismatch means gov5 will send goodbye — the chain is simply not
        /// the one configured here.
        fork_matches: bool,
    },
    /// A peer announced which validator it is over
    /// [`crate::rpc::VOTE_PROTOCOL`]. Not verified here: the signature is
    /// checked against the validator set by the consensus side, and only a
    /// hello that verifies may route votes to `peer`.
    VoteHello {
        /// The peer (authenticated by the Noise handshake).
        peer: PeerId,
        /// The validator index it claims.
        index: u32,
        /// Its BLS signature over [`crate::rpc::vote_hello_message`].
        signature: [u8; 96],
    },
    /// A vote that came straight from `peer` over
    /// [`crate::rpc::VOTE_PROTOCOL`]: `inner` is the [`Self::Native`] or
    /// [`Self::Envelope`] event its bytes decode to (or [`Self::Rejected`]),
    /// exactly as if it had arrived by gossip.
    DirectVote {
        /// The peer that sent it.
        peer: PeerId,
        /// The decoded vote.
        inner: Box<TransportEvent>,
    },
    /// A peer asked for this node's signed view report (v1.4 V14-1). Answer
    /// with [`H2V4Transport::respond_view_report`], or drop the channel for
    /// no reply (a non-member, a peer over its rate, the E < S silence).
    ViewReportRequest {
        /// Who asked.
        peer: PeerId,
        /// The round's nonce.
        nonce: B256,
        /// Where the answer goes.
        channel: crate::view_report::ViewReportChannel,
    },
    /// A view report this node asked for: the body, unchecked, or why there
    /// is none (a no-reply: not negotiated, reset, timed out, non-zero code).
    ViewReportFetched {
        /// Who was asked.
        peer: PeerId,
        /// The nonce asked with.
        nonce: B256,
        /// The body or the reason.
        reply: Result<Vec<u8>, String>,
    },
    /// A peer asked for a certificate that takes it out of `view` (the
    /// TC-gap rule). Answer with [`H2V4Transport::respond_view_cert`], or
    /// drop the channel for no reply (a non-member, a peer over its rate).
    ViewCertRequest {
        /// Who asked.
        peer: PeerId,
        /// The view the asker is in.
        view: u64,
        /// Where the answer goes.
        channel: crate::view_cert::ViewCertChannel,
    },
    /// A view certificate this node asked for: the answer, unchecked, or why
    /// there is none (not negotiated, reset, timed out, another code).
    ViewCertFetched {
        /// Who was asked.
        peer: PeerId,
        /// The view asked for.
        view: u64,
        /// The answer or the reason.
        reply: Result<crate::view_cert::ViewCertResponse, String>,
    },
    /// A peer sent one consensus message over
    /// [`crate::consensus_msg::CONSENSUS_MSG_PROTOCOL`] (AM42 transport): the
    /// uncompressed v4 envelope, undecoded, within the v4 bound. Answer with
    /// [`H2V4Transport::respond_consensus_msg`]; a dropped channel is a
    /// no-reply.
    ConsensusMsgRequest {
        /// The transport peer that sent it (the rate limit's key).
        peer: PeerId,
        /// The envelope bytes.
        bytes: Vec<u8>,
        /// Where the result byte goes.
        channel: crate::consensus_msg::ConsensusMsgChannel,
    },
    /// What became of a message this node sent over the consensus-message
    /// protocol: the peer's result byte, or why there is none.
    /// `unsupported` is set when the peer does not speak the protocol.
    ConsensusMsgSent {
        /// The peer it went to.
        peer: PeerId,
        /// The result byte or the failure.
        result: Result<u8, String>,
        /// The peer answered `UnsupportedProtocols`.
        unsupported: bool,
    },
    /// An outbound dial failed. Surfaced rather than swallowed: when a node
    /// sits there reporting nothing, the operator needs to know whether it is
    /// connected and idle or never connected at all.
    DialFailed {
        /// The peer that could not be reached, when the address named one.
        peer: Option<PeerId>,
        /// Why the dial failed.
        reason: String,
    },
}

/// The fork digest of a chain: its genesis hash's first four bytes.
fn fork_digest_of(genesis_hash: B256) -> [u8; 4] {
    let mut digest = [0u8; 4];
    digest.copy_from_slice(&genesis_hash[..4]);
    digest
}

/// What this node says it is, in the identify exchange. gov5 does not check
/// the string; it checks the protocol list that comes with it.
pub const IDENTIFY_PROTOCOL_VERSION: &str = "/n42/h2/1.0.0";

#[derive(NetworkBehaviour)]
pub(crate) struct H2Behaviour {
    /// Flood fix phase 1: the connection allowlist of a Profile-1 validator
    /// ([`crate::allowlist`]). First, so a refused connection stops here and
    /// no behaviour below makes a handler or sees a stream for it.
    allow: libp2p::swarm::behaviour::toggle::Toggle<
        libp2p::allow_block_list::Behaviour<libp2p::allow_block_list::AllowedPeers>,
    >,
    /// gossipsub behind the flood guard's sender tag
    /// ([`crate::gossip_budget::PeerTagged`]); with the guard off it only
    /// delegates.
    gossipsub: crate::gossip_budget::PeerTagged,
    /// gov5 drops peers that cannot answer a status request, so this is not
    /// optional decoration — without it the connection dies within seconds.
    status: StatusBehaviour,
    /// gov5's fetch-on-miss: how a member that missed a body, or holds a
    /// competing sibling, catches up. Served from the bodies the consensus
    /// layer keeps; a fleet member that does not answer leaves a Go peer
    /// behind for good.
    blocks: BlockByHashBehaviour,
    /// A leader handing its body straight to each member rather than only
    /// publishing it to the mesh. See [`crate::rpc::BLOCK_PUSH_PROTOCOL`]; a
    /// peer that does not speak it — every gov5 member — simply falls back to
    /// the topic.
    pushes: BlockPushBehaviour,
    /// gov5's range sync, served from the execution layer's chain.
    ranges: BodiesByRangeBehaviour,
    /// Sync v1.1 `bodies_by_range/2` (committed blocks, byte budget, END).
    ranges_v2: crate::sync_v11::bodies::RangeV2Behaviour,
    /// Sync v1.1 `commit_qc/1`: the anchor of a pulled tail.
    commit_qcs: crate::sync_v11::commit_qc::CommitQcBehaviour,
    /// N42's own: the transactions of a block a peer could not assemble from
    /// its queue. See [`crate::rpc::BLOCK_TXNS_PROTOCOL`].
    block_txns: BlockTxnsBehaviour,
    /// Not decoration either. go-libp2p-pubsub learns which peers speak
    /// gossipsub from the identify exchange (`EvtPeerIdentificationCompleted`,
    /// `peer_notify.go`): a peer that connects after startup and never
    /// identifies is never given a gossipsub stream, never sent the Go
    /// node's subscriptions, and never counted as a topic peer — connected,
    /// status-exchanged, and invisible to consensus. Observed live: three Rust
    /// members connected to a gov5 node for a minute without a single
    /// gossipsub RPC in either direction.
    identify: libp2p::identify::Behaviour,
    /// N42's own: votes straight to the leader, see
    /// [`crate::rpc::VOTE_PROTOCOL`]. Used only when a node sends on it
    /// (`N42_VOTE_TRANSPORT`); a peer without it fails the request.
    votes: crate::rpc::VoteBehaviour,
    /// v1.4 V14-1: signed view reports for a journal-less member's floor.
    view_reports: crate::view_report::ViewReportBehaviour,
    /// The TC-gap rule: a member's highest QC or TC on request.
    view_certs: crate::view_cert::ViewCertBehaviour,
    /// AM42 transport: one consensus message straight to a peer. Profile 1
    /// only: on any other chain it is off, so the protocol is neither
    /// advertised nor served and nothing is sent on it (gov5 registers it
    /// only on a profile-1 chain).
    consensus_msgs: libp2p::swarm::behaviour::toggle::Toggle<crate::consensus_msg::ConsensusMsgBehaviour>,
    /// A cap on inbound connections ([`max_inbound_connections`]): peers are
    /// free to make, and each one may hold serve slots and gossip bodies
    /// (audit 2026-10 B-3). Outbound ones are capped as well
    /// ([`max_outbound_connections`]), so the peers connected at once stay
    /// within [`H2V4Transport::max_connected_peers`].
    limits: libp2p::connection_limits::Behaviour,
}

/// Connections one peer may hold at once, both directions together: two
/// for a simultaneous dial, and room for a redial while an old connection
/// winds down. Without it one identity dialling again and again held every
/// inbound slot (audit 2026-10 round 3, R3-N1).
pub const MAX_CONNECTIONS_PER_PEER: u32 = 4;

/// How long one dial may take: gov5's `maxDialTimeout` (`internal/p2p/service.go`).
/// It is libp2p's default as well; set explicitly so the two cannot drift apart.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Inbound connections this node accepts at most: `N42_H2_MAX_INBOUND`,
/// default 128 (a seven-member fleet holds six, gov5 caps its peers near 50).
pub fn max_inbound_connections() -> u32 {
    max_inbound_from(std::env::var("N42_H2_MAX_INBOUND").ok().as_deref())
}

fn max_inbound_from(value: Option<&str>) -> u32 {
    value.and_then(|v| v.trim().parse().ok()).filter(|n| *n > 0).unwrap_or(128)
}

/// Outbound connections this node holds at most, for a configured fleet of
/// `fleet` members: `N42_H2_MAX_OUTBOUND`, default 128, and never below two
/// per fleet member (a simultaneous dial), so the fleet is always dialled.
///
/// With it, the peers this node can be connected to at once are bounded by
/// the inbound plus the outbound cap
/// ([`H2V4Transport::max_connected_peers`]), the bound the AM42 receiver's
/// rate-limit backstop is sized from. Without it, outbound dials (a request
/// to a peer whose address libp2p learned) were not counted against it.
pub fn max_outbound_connections(fleet: usize) -> u32 {
    max_outbound_from(std::env::var("N42_H2_MAX_OUTBOUND").ok().as_deref(), fleet)
}

fn max_outbound_from(value: Option<&str>, fleet: usize) -> u32 {
    let configured = value.and_then(|v| v.trim().parse().ok()).filter(|n| *n > 0).unwrap_or(128u32);
    configured.max(u32::try_from(fleet.saturating_mul(2)).unwrap_or(u32::MAX))
}

/// The fleet members of `bootstrap_peers`: the addresses that name a peer.
fn fleet_of(bootstrap_peers: &[Multiaddr]) -> Vec<(PeerId, Multiaddr)> {
    bootstrap_peers
        .iter()
        .filter_map(|addr| match addr.iter().last() {
            Some(libp2p::multiaddr::Protocol::P2p(peer)) => Some((peer, addr.clone())),
            _ => None,
        })
        .collect()
}

/// The `bootstrap_peers` entries that name no peer id.
fn bare_peers_of(bootstrap_peers: &[Multiaddr]) -> Vec<String> {
    bootstrap_peers
        .iter()
        .filter(|addr| !matches!(addr.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(_))))
        .map(ToString::to_string)
        .collect()
}

/// `N42_H2_IDENTIFY_PRIVATE=1`: identify neither announces this node's listen
/// addresses nor remembers the ones peers announce. Off by default.
///
/// For fault-injection rounds behind a TCP proxy (`scripts/netfault`): with the
/// default, every peer learns this node's real listen port from identify, and
/// libp2p offers the learned address to any dial by peer id (a request-response
/// send to a disconnected peer extends its addresses through the behaviours), so a
/// reconnect can bypass the proxy. With the knob set on every rs member, the
/// static `--peer` addresses are the only ones any member knows for it.
pub fn identify_addrs_private() -> bool {
    identify_private_from(std::env::var("N42_H2_IDENTIFY_PRIVATE").ok().as_deref())
}

fn identify_private_from(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1" | "true" | "on" | "yes"))
}

fn identify_config(config: libp2p::identify::Config, private: bool) -> libp2p::identify::Config {
    if private {
        config.with_hide_listen_addrs(true).with_cache_size(0)
    } else {
        config
    }
}

/// The gossip flood guard's message budget for `config`: the consensus
/// topics only (gov5's `hotstuff_consensus` and the v4 topic; blocks,
/// transactions and mobile topics are never budgeted), the own-signed lane
/// reading the signer from the body header. The identity transform when the
/// budget is off.
fn budget_transform(config: &TransportConfig) -> crate::gossip_budget::BudgetTransform {
    use crate::gossip_budget::{BudgetTransform, OwnKey, OwnLane};
    let budget = config.gossip_budget;
    let Some(messages) = budget.messages else {
        if budget.own.is_some() {
            tracing::warn!(target: "n42.h2.net", "gossip own-signed lane set without the message budget: inert");
        }
        return BudgetTransform::off();
    };
    let native = fork_scoped_topic(config.identity.genesis_hash, "hotstuff_consensus").hash();
    let v4 = h2_v4_topic().hash();
    let own = budget.own.map(|rate| {
        if config.member_index.is_empty() {
            tracing::warn!(target: "n42.h2.net",
                "gossip own-signed lane on without a --peer <index>=<addr> map: every message uses the relay lane");
        }
        let (native_hash, v4_hash) = (native.clone(), v4.clone());
        OwnLane {
            signer_of: std::sync::Arc::new(move |topic: &gossipsub::TopicHash, data: &[u8]| {
                // The kind is namespaced per topic (the v4 one with the high
                // bit), so one message on both topics is charged once on each.
                let (kind, view, signer) = if *topic == native_hash {
                    let (kind, view, signer) = n42_h2_wire::h2_wire::peek_gov5_gossip_signer(data)?;
                    (kind as u8, view, signer)
                } else if *topic == v4_hash {
                    let (kind, view, signer) = n42_h2_wire::h2_v4::peek_gossip_signer(data)?;
                    (kind as u8 | 0x80, view, signer)
                } else {
                    return None;
                };
                Some(OwnKey { kind, view, signer })
            }),
            index_of: config.member_index.clone(),
            rate,
        }
    });
    tracing::warn!(target: "n42.h2.net", ?messages, own = ?budget.own, members = config.member_index.len(),
        "PROTOTYPE gossip message budget on (consensus topics only)");
    BudgetTransform::new(Some(messages), [native, v4], own)
}

/// The swarm and its bookkeeping: what [`H2V4Transport`] polls on the
/// caller's loop, or hands to its own task (`with_keypair_off_loop`).
pub(crate) struct TransportCore {
    swarm: Swarm<H2Behaviour>,
    topic: IdentTopic,
    /// Where block bodies travel; bound to the chain by its fork digest.
    block_topic: IdentTopic,
    /// gov5's transaction topic, `/n42/<fork digest>/transaction_v2/ssz_snappy`.
    tx_topic: IdentTopic,
    /// gov5's own consensus topic, likewise fork-scoped.
    native_topic: IdentTopic,
    /// gov5's `mobileverify_packet` and `mobileverify_registration` topics,
    /// when the node joined them.
    mobile_topics: Option<(IdentTopic, IdentTopic)>,
    identity: H2V4ChainIdentity,
    mesh_peers: HashSet<PeerId>,
    /// The configured fleet members, dialled again while not connected.
    fleet: Vec<(PeerId, Multiaddr)>,
    redial_interval: Duration,
    /// Made on the first poll: a transport may be built outside a runtime.
    redial: Option<tokio::time::Interval>,
    /// Events produced before the loop starts (dials that failed immediately).
    pending_events: Vec<TransportEvent>,
    /// Block requests this node sent, by request id, so the answer can be
    /// matched to the hash it was for.
    block_requests: HashMap<request_response::OutboundRequestId, B256>,
    /// Range requests this node sent, by request id.
    range_requests: HashMap<request_response::OutboundRequestId, RangeRequest>,
    /// Named-transaction requests this node sent, by request id.
    txns_requests: HashMap<request_response::OutboundRequestId, BlockTxnsRequest>,
    /// The head height this node advertises in its own status messages.
    advertised_height: u64,
    /// Peers that completed the status handshake for this chain; only they
    /// are served ranges (audit 2026-10 B-3).
    statused: HashSet<PeerId>,
    /// What each range reply handed to libp2p holds until it is sent
    /// (audit 2026-10 B-4).
    range_guards: HashMap<request_response::InboundRequestId, ServeGuard>,
    /// The same for block-by-hash replies (audit 2026-10 R2-I6).
    block_guards: HashMap<request_response::InboundRequestId, ServeGuard>,
    /// The same for named-transactions replies (audit 2026-10 R2-I6).
    txns_guards: HashMap<request_response::InboundRequestId, ServeGuard>,
    /// Sync v1.1: who speaks it, requests in flight, reply guards.
    v11: crate::sync_v11::peers::V11State,
    /// Profile 1's validate-then-forward rules, when the chain is profile 1.
    profile1: Option<crate::validate::Profile1Gossip>,
    /// v1.4 V14-1: the view-report nonces in flight.
    view_reports: crate::view_report::ViewReportState,
    /// The TC-gap rule: the views asked in flight.
    view_certs: crate::view_cert::ViewCertState,
    /// The connection allowlist's checks, when it is configured.
    allowlist: Option<crate::allowlist::AllowlistWatch>,
    /// Made on the first poll, like `redial`.
    allowlist_tick: Option<tokio::time::Interval>,
    /// The verify-before-forward guard, when it is on.
    guard: Option<crate::vbf::GuardRuntime>,
}

/// The guard's next finished check, or never without a guard.
async fn guard_done(guard: &mut Option<crate::vbf::GuardRuntime>) -> crate::vbf::GuardDone {
    match guard {
        Some(guard) => guard.next_done().await,
        None => std::future::pending().await,
    }
}

/// Waits for the next tick of `interval`, or forever without one.
async fn tick_or_never(interval: &mut Option<tokio::time::Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

impl TransportCore {
    /// Builds a transport with a caller-supplied libp2p identity. Use this when
    /// the fleet gates inbound connections on a known peer id, which a
    /// validator's fleet generally does.
    pub fn with_keypair(
        config: TransportConfig,
        keypair: Keypair,
    ) -> Result<Self, TransportError> {
        let gossipsub_config =
            gov5_gossipsub_config(config.identity.genesis_hash).map_err(TransportError::Config)?;
        // Amendments 2 C and 3: a guard that could cause a penalty does not
        // start; nothing is zeroed for the operator.
        crate::vbf::check_guard_scoring(config.gossip_vbf.is_some(), config.gossip_scoring.as_ref())
            .map_err(TransportError::Guard)?;
        if config.gossip_vbf.is_some() && config.profile1.is_none() {
            return Err(TransportError::Guard("verify-before-forward needs a profile-1 chain".to_owned()));
        }
        let layer1 = config.gossip_budget.backpressure.map(crate::gossip_budget::Buckets::new);
        crate::vbf::check_guard_layers(
            config.gossip_vbf.is_some(),
            layer1.is_some(),
            config.gossip_budget.messages.is_some(),
        )
        .map_err(TransportError::Guard)?;

        // Anonymous authorship is required, not preferred: gov5 runs
        // StrictNoSign + NoAuthor, so a signed message from this node would be
        // rejected outright by every fleet member.
        let fleet_ids: Vec<PeerId> = fleet_of(&config.bootstrap_peers).iter().map(|(peer, _)| *peer).collect();
        let (allow, allowlist) = match &config.connection_allowlist {
            Some(allowlist) => {
                let allowed = crate::allowlist::allowed_set(&fleet_ids, &allowlist.extra);
                (
                    crate::allowlist::behaviour(&allowed),
                    Some(crate::allowlist::AllowlistWatch::new(
                        allowlist.clone(),
                        fleet_ids.iter().copied().collect::<HashSet<_>>().into_iter().collect(),
                        &bare_peers_of(&config.bootstrap_peers),
                        allowed.len(),
                    )),
                )
            }
            None => (None, None),
        };
        let mut gossipsub = crate::gossip_budget::PeerTagged::new(
            MessageAuthenticity::Anonymous,
            gossipsub_config,
            budget_transform(&config),
        )
        .map_err(|e| TransportError::Behaviour(e.to_string()))?;
        // Under the guard a router copy of an id delivered over budget is
        // judged on its own, never parked behind that copy (review B1).
        gossipsub.set_guard(config.gossip_vbf.is_some());
        if let Some(scoring) = &config.gossip_scoring {
            let consensus =
                [fork_scoped_topic(config.identity.genesis_hash, "hotstuff_consensus").hash(), h2_v4_topic().hash()];
            let (params, thresholds) = crate::vbf::score_params(scoring, consensus);
            gossipsub.with_peer_score(params, thresholds).map_err(TransportError::Behaviour)?;
            tracing::warn!(target: "n42.h2.net", ?scoring, "gossipsub peer scoring on (operator setting)");
        }
        let guard = config.gossip_vbf.as_ref().map(|vbf| {
            tracing::warn!(target: "n42.h2.net", workers = vbf.workers, profile = ?vbf.profile,
                members = config.member_index.len(), "gossip verify-before-forward on (release 1: Ignore only)");
            crate::vbf::GuardRuntime::new(vbf, config.member_index.clone(), layer1.clone())
        });
        let behaviour = H2Behaviour {
            allow: allow.into(),
            gossipsub,
            status: status_behaviour(),
            blocks: block_by_hash_behaviour(),
            pushes: block_push_behaviour(),
            ranges: bodies_by_range_behaviour(),
            ranges_v2: crate::sync_v11::bodies::range_v2_behaviour(
                fork_digest_of(config.identity.genesis_hash),
                config.sync_v11_serve,
            ),
            commit_qcs: crate::sync_v11::commit_qc::commit_qc_behaviour(config.sync_v11_serve),
            block_txns: crate::rpc::block_txns_behaviour(),
            identify: libp2p::identify::Behaviour::new(identify_config(
                libp2p::identify::Config::new(IDENTIFY_PROTOCOL_VERSION.into(), keypair.public())
                    .with_agent_version(format!("n42-rs/h2-net/{}", env!("CARGO_PKG_VERSION"))),
                identify_addrs_private(),
            )),
            votes: crate::rpc::vote_behaviour(),
            view_reports: crate::view_report::view_report_behaviour(),
            view_certs: crate::view_cert::view_cert_behaviour(),
            consensus_msgs: config.profile1.is_some().then(crate::consensus_msg::consensus_msg_behaviour).into(),
            limits: libp2p::connection_limits::Behaviour::new(
                libp2p::connection_limits::ConnectionLimits::default()
                    .with_max_established_incoming(Some(max_inbound_connections()))
                    // AM42 nit (a): the outbound cap sizes the consensus_msg
                    // limiter's backstop, so it applies on Profile 1 only;
                    // other chains keep their pre-AM42 connection limits.
                    .with_max_established_outgoing(
                        config
                            .profile1
                            .is_some()
                            .then(|| max_outbound_connections(fleet_of(&config.bootstrap_peers).len())),
                    )
                    .with_max_established_per_peer(Some(MAX_CONNECTIONS_PER_PEER)),
            ),
        };

        let mut swarm = if let Some(buckets) = layer1 {
            // PROTOTYPE layer 1: the same TCP + Noise + yamux stack, with
            // each connection's inbound gossipsub substream read through a
            // per-peer byte bucket. Unset: the builder below, unchanged.
            tracing::warn!(target: "n42.h2.net", backpressure = ?config.gossip_budget.backpressure,
                "PROTOTYPE gossip inbound backpressure on");
            SwarmBuilder::with_existing_identity(keypair)
                .with_tokio()
                .with_other_transport(|key| {
                    crate::gossip_budget::throttled_tcp(key, buckets, crate::config::yamux_config())
                })
                .map_err(|e| TransportError::Transport(e.to_string()))?
                .with_behaviour(|_| behaviour)
                .map_err(|e| TransportError::Behaviour(e.to_string()))?
                .with_swarm_config(|c| c.with_idle_connection_timeout(config.idle_connection_timeout))
                .with_connection_timeout(DIAL_TIMEOUT)
                .build()
        } else {
            SwarmBuilder::with_existing_identity(keypair)
                .with_tokio()
                .with_tcp(
                    Default::default(),
                    libp2p::noise::Config::new,
                    crate::config::yamux_config,
                )
                .map_err(|e| TransportError::Transport(e.to_string()))?
                .with_behaviour(|_| behaviour)
                .map_err(|e| TransportError::Behaviour(e.to_string()))?
                .with_swarm_config(|c| c.with_idle_connection_timeout(config.idle_connection_timeout))
                .with_connection_timeout(DIAL_TIMEOUT)
                .build()
        };

        let topic = h2_v4_topic();
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&topic)
            .map_err(|source| TransportError::Subscribe {
                topic: topic.to_string(),
                source,
            })?;
        // Bodies travel separately from proposals; a validator that joins only
        // the consensus topic hears every proposal and can vote on none.
        let block_topic = gov5_block_topic(config.identity.genesis_hash);
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&block_topic)
            .map_err(|source| TransportError::Subscribe {
                topic: block_topic.to_string(),
                source,
            })?;
        // gov5's consensus runs on its fork-scoped native topic; the v4
        // topic carries only Decide proofs for observers. A fleet member
        // has to be on both to hear a Go leader's proposals.
        let native_topic = fork_scoped_topic(config.identity.genesis_hash, "hotstuff_consensus");
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&native_topic)
            .map_err(|source| TransportError::Subscribe {
                topic: native_topic.to_string(),
                source,
            })?;
        // The fleet's transactions travel on their own topic; a member off
        // it seals none of them and shows none of its own to the others.
        let tx_topic = fork_scoped_topic(config.identity.genesis_hash, "transaction_v2");
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&tx_topic)
            .map_err(|source| TransportError::Subscribe {
                topic: tx_topic.to_string(),
                source,
            })?;
        // The mobile-verification topics, only for a node that serves phones;
        // the existing topics and the GossipSub parameters are untouched.
        let mobile_topics = if config.mobileverify {
            let packet = fork_scoped_topic(config.identity.genesis_hash, MOBILEVERIFY_PACKET_KIND);
            let registration = fork_scoped_topic(config.identity.genesis_hash, MOBILEVERIFY_REGISTRATION_KIND);
            for topic in [&packet, &registration] {
                swarm
                    .behaviour_mut()
                    .gossipsub
                    .subscribe(topic)
                    .map_err(|source| TransportError::Subscribe { topic: topic.to_string(), source })?;
            }
            Some((packet, registration))
        } else {
            None
        };

        for addr in &config.listen_addrs {
            swarm
                .listen_on(addr.clone())
                .map_err(|source| TransportError::Listen {
                    addr: addr.clone(),
                    source,
                })?;
        }
        let mut dial_errors = Vec::new();
        for addr in &config.bootstrap_peers {
            // A failed dial is not fatal — fleet members come and go, and
            // gossipsub uses whichever peers do connect — but it is reported,
            // because a silent dial failure looks exactly like an idle fleet.
            if let Err(error) = swarm.dial(addr.clone()) {
                dial_errors.push(TransportEvent::DialFailed {
                    peer: None,
                    reason: format!("{addr}: {error}"),
                });
            }
        }

        Ok(Self {
            swarm,
            topic,
            block_topic,
            tx_topic,
            native_topic,
            mobile_topics,
            identity: config.identity,
            mesh_peers: HashSet::new(),
            fleet: fleet_of(&config.bootstrap_peers),
            redial_interval: config.redial_interval,
            redial: None,
            pending_events: dial_errors,
            block_requests: HashMap::new(),
            range_requests: HashMap::new(),
            txns_requests: HashMap::new(),
            advertised_height: 0,
            statused: HashSet::new(),
            range_guards: HashMap::new(),
            block_guards: HashMap::new(),
            txns_guards: HashMap::new(),
            v11: crate::sync_v11::peers::V11State::new(
                config.sync_v11_client.unwrap_or_else(crate::sync_v11::peers::client_enabled),
            ),
            profile1: config.profile1,
            view_reports: crate::view_report::ViewReportState::default(),
            view_certs: crate::view_cert::ViewCertState::default(),
            allowlist,
            allowlist_tick: None,
            guard,
        })
    }

    /// The connection allowlist's counters, when it is configured.
    pub(crate) fn allowlist_stats(&self) -> Option<std::sync::Arc<crate::allowlist::AllowlistStats>> {
        self.allowlist.as_ref().map(crate::allowlist::AllowlistWatch::stats)
    }

    /// The gossip flood guard's counters (all zero while it is off).
    pub(crate) fn gossip_budget_stats(&self) -> std::sync::Arc<crate::gossip_budget::BudgetStats> {
        self.swarm.behaviour().gossipsub.stats()
    }

    /// Whether a refused connection was the allowlist's doing, and counts it.
    fn note_denied(&self, inbound: bool, cause: &libp2p::swarm::ConnectionDenied) {
        if let Some(watch) = &self.allowlist
            && cause.downcast_ref::<libp2p::allow_block_list::NotAllowed>().is_some()
        {
            watch.refused(inbound);
        }
    }

    /// Dials every configured fleet member this node is neither connected to
    /// nor already dialling, as gov5's `ensurePeerConnections` does for its
    /// static peers. The condition is explicit because a bare multiaddr dial
    /// has none: a second connection to a connected member would let gossip
    /// arrive out of order across the two.
    ///
    /// A dial that fails later arrives as [`TransportEvent::DialFailed`] like
    /// any other, so a member that stays unreachable is reported every tick
    /// (gov5 logs "Failed to reconnect to peer" the same way).
    fn redial_fleet(&mut self) {
        use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
        use libp2p::swarm::DialError;
        for (peer, addr) in &self.fleet {
            let dial = DialOpts::peer_id(*peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(vec![addr.clone()])
                .build();
            match self.swarm.dial(dial) {
                // Connected, or a dial is in flight: nothing to do.
                Ok(()) | Err(DialError::DialPeerConditionFalse(_)) => {}
                Err(error) => {
                    tracing::warn!(target: "n42.h2.net", %peer, %addr, %error, "could not redial a fleet member");
                }
            }
        }
    }

    /// This node's peer id — hand it to the fleet if it gates inbound peers.
    pub fn local_peer_id(&self) -> &PeerId {
        self.swarm.local_peer_id()
    }

    /// Peers currently connected.
    pub fn connected_peers(&self) -> usize {
        self.mesh_peers.len()
    }

    /// Peers that have this node in their gossip mesh for the v4 topic.
    ///
    /// This, not [`Self::connected_peers`], is what determines whether a publish
    /// can succeed: a connected peer that has not meshed will not relay.
    pub fn mesh_size(&self) -> usize {
        self.swarm
            .behaviour()
            .gossipsub
            .mesh_peers(&self.topic.hash())
            .count()
    }

    /// The chain this transport is bound to.
    pub const fn identity(&self) -> H2V4ChainIdentity {
        self.identity
    }

    /// Dials an additional fleet member.
    pub fn dial(&mut self, addr: Multiaddr) -> Result<(), libp2p::swarm::DialError> {
        let result = self.swarm.dial(addr);
        if let Err(libp2p::swarm::DialError::Denied { cause }) = &result {
            self.note_denied(false, cause);
        }
        result
    }

    /// Sets the head height advertised to peers.
    pub fn set_advertised_height(&mut self, height: u64) {
        self.advertised_height = height;
    }

    /// Publishes a consensus envelope to the fleet.
    ///
    /// The envelope must name the chain this transport is bound to; a mismatch
    /// is refused rather than sent, because such a message would be dropped by
    /// every recipient and by this node's own decoder, making the resulting
    /// silence very hard to diagnose.
    pub fn publish(
        &mut self,
        envelope: &H2V4Envelope,
    ) -> Result<gossipsub::MessageId, PublishError> {
        if envelope.identity != self.identity {
            return Err(PublishError::IdentityMismatch);
        }
        let payload = encode_gossip(envelope)?;
        Ok(self
            .swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.topic.clone(), payload)?)
    }

    /// Publishes a consensus message on the chain's native topic, in gov5's
    /// own encoding — what a Go fleet member listens for.
    pub fn publish_native(&mut self, message: &H2Message) -> Result<gossipsub::MessageId, PublishError> {
        let payload = encode_gov5_gossip_message(message)
            .map_err(|e| PublishError::Encode(n42_h2_wire::H2V4Error::Wire(e)))?;
        Ok(self
            .swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.native_topic.clone(), payload)?)
    }

    /// Peers in this node's mesh for the native consensus topic.
    pub fn native_mesh_size(&self) -> usize {
        self.swarm
            .behaviour()
            .gossipsub
            .mesh_peers(&self.native_topic.hash())
            .count()
    }

    /// Peers currently connected, for asking them things.
    pub fn connected_peer_ids(&self) -> Vec<PeerId> {
        self.swarm.connected_peers().copied().collect()
    }

    /// Closes every connection to `peer` (a peer on another chain, for
    /// one). gov5 says goodbye on a status mismatch itself; this is the same
    /// end from our side. A peer that is not connected is ignored.
    pub fn disconnect(&mut self, peer: PeerId) {
        let _ = self.swarm.disconnect_peer_id(peer);
    }

    /// Asks `peer` for a block by hash. The answer arrives as
    /// [`TransportEvent::BlockFetched`] or [`TransportEvent::BlockFetchFailed`].
    pub fn request_block(&mut self, peer: PeerId, hash: B256) {
        let id = self.swarm.behaviour_mut().blocks.send_request(&peer, hash);
        self.block_requests.insert(id, hash);
    }

    /// Asks `peer` for a range of blocks. The answer arrives as
    /// [`TransportEvent::RangeFetched`]. The node asks through
    /// [`Self::request_range_bounded`]; this form stays for tests and tools.
    #[allow(dead_code)]
    pub fn request_range(&mut self, peer: PeerId, request: RangeRequest) {
        self.request_range_bounded(peer, request, 0);
    }

    /// [`Self::request_range`] with a decoded-byte budget for the reply
    /// (`0`: the server's default). Only `bodies_by_range/2` carries it; a
    /// v1 server caps its replies by its own bound.
    pub fn request_range_bounded(&mut self, peer: PeerId, request: RangeRequest, max_bytes: u64) {
        // Sync v1.1 when the peer lists `bodies_by_range/2` (§3.4.2); the
        // reply comes back as the same event, checked and converted.
        if self.v11.speaks(&peer, crate::sync_v11::bodies::BODIES_BY_RANGE_V2_PROTOCOL)
            && let Some(v2) = crate::sync_v11::peers::v2_for_bounded(&request, max_bytes)
        {
            let id = self.swarm.behaviour_mut().ranges_v2.send_request(&peer, Ok(v2));
            self.v11.ranges.insert(id, (request, v2));
            return;
        }
        self.request_range_v1(peer, request);
    }

    /// The sync v1.1 bookkeeping, for tests that stage what identify said.
    #[cfg(test)]
    pub(crate) const fn v11_mut(&mut self) -> &mut crate::sync_v11::peers::V11State {
        &mut self.v11
    }

    fn request_range_v1(&mut self, peer: PeerId, request: RangeRequest) {
        let id = self.swarm.behaviour_mut().ranges.send_request(&peer, request);
        self.range_requests.insert(id, request);
    }

    /// Carries out a sync v1.1 command (inline, or from the pump).
    pub(crate) fn apply_v11(&mut self, command: crate::sync_v11::peers::V11Command) {
        use crate::sync_v11::peers::V11Command;
        match command {
            V11Command::RequestCommitQc(peer, request) => {
                if !self.v11.speaks(&peer, crate::sync_v11::commit_qc::COMMIT_QC_PROTOCOL) {
                    self.pending_events.push(TransportEvent::CommitQcFetched {
                        peer,
                        request,
                        reply: Err("peer does not speak commit_qc/1".to_owned()),
                    });
                    return;
                }
                let id = self.swarm.behaviour_mut().commit_qcs.send_request(&peer, Ok(request));
                self.v11.commit_qcs.insert(id, request);
            }
            V11Command::RespondRangeV2(channel, reply, guard) => {
                let id = channel.1;
                if self.swarm.behaviour_mut().ranges_v2.send_response(channel.0, reply).is_ok()
                    && let Some(guard) = guard
                {
                    self.v11.range_guards.insert(id, guard);
                }
            }
            V11Command::RespondCommitQc(channel, reply) => {
                let _ = self.swarm.behaviour_mut().commit_qcs.send_response(channel.0, reply);
            }
        }
    }

    /// A `bodies_by_range/2` reply as the `/1` event the caller asked for:
    /// checked against its request (§5.1 client MUSTs; a violation is the
    /// peer's provable fault and fails the request), its blocks as chunks.
    fn range_v2_fetched(
        &self,
        peer: PeerId,
        request: RangeRequest,
        v2: crate::sync_v11::bodies::RangeV2Request,
        reply: crate::sync_v11::bodies::RangeV2Reply,
    ) -> TransportEvent {
        let fork_digest = self.our_status().fork_digest();
        let reply = match crate::sync_v11::bodies::check_range_v2(&v2, reply) {
            Err(fault) => {
                tracing::warn!(target: "n42.h2.net", %peer, ?v2, %fault, "bodies_by_range/2 reply contradicts itself: a provable fault");
                Err(format!("bodies_by_range/2 provable fault: {fault}"))
            }
            Ok(Err(refused)) => Err(refused.to_string()),
            Ok(Ok(checked)) => {
                if checked.end.is_none() {
                    tracing::debug!(target: "n42.h2.net", %peer, ?v2, blocks = checked.payloads.len(), "bodies_by_range/2 reply without END: keeping the blocks");
                }
                Ok(checked.payloads.into_iter().map(|rlp| BlockChunk { fork_digest, rlp }).collect())
            }
        };
        TransportEvent::RangeFetched { peer, request, reply }
    }

    /// Asks `peer` for named transactions of a block. The answer arrives as
    /// [`TransportEvent::BlockTxnsFetched`], including when the peer does not
    /// speak the protocol -- then it is the error, and the caller asks for
    /// the whole body as it always did.
    pub fn request_block_txns(&mut self, peer: PeerId, request: BlockTxnsRequest) {
        let id = self.swarm.behaviour_mut().block_txns.send_request(&peer, request.clone());
        self.txns_requests.insert(id, request);
    }

    /// Answers a [`TransportEvent::BlockTxnsRequested`].
    pub fn respond_block_txns(&mut self, channel: BlockTxnsChannel, reply: BlockTxnsReply) {
        let _ = self.swarm.behaviour_mut().block_txns.send_response(channel.0, reply);
    }

    /// [`Self::respond_block_txns`], holding `guard` until libp2p has sent
    /// the reply (audit 2026-10 R2-I6).
    pub fn respond_block_txns_holding(&mut self, channel: BlockTxnsChannel, reply: BlockTxnsReply, guard: ServeGuard) {
        let id = channel.1;
        if self.swarm.behaviour_mut().block_txns.send_response(channel.0, reply).is_ok() {
            self.txns_guards.insert(id, guard);
        }
    }

    /// Answers a [`TransportEvent::RangeRequest`] with the blocks this node
    /// has, in order — as many as it could find from the start, which is
    /// how gov5 serves a range it only partly holds.
    pub fn respond_range(&mut self, channel: RangeRequestChannel, rlps: Vec<Vec<u8>>) {
        let fork_digest = self.our_status().fork_digest();
        let chunks = rlps
            .into_iter()
            .map(|rlp| BlockChunk { fork_digest, rlp: rlp.into() })
            .collect();
        let _ = self.swarm.behaviour_mut().ranges.send_response(channel.0, Ok(chunks));
    }

    /// [`Self::respond_range`], holding `guard` until libp2p has sent the
    /// reply (or failed to): what a reply's bytes cost the server is counted
    /// until they leave it, not only until they are queued.
    pub fn respond_range_holding(&mut self, channel: RangeRequestChannel, rlps: Vec<Vec<u8>>, guard: ServeGuard) {
        let id = channel.1;
        let fork_digest = self.our_status().fork_digest();
        let chunks = rlps
            .into_iter()
            .map(|rlp| BlockChunk { fork_digest, rlp: rlp.into() })
            .collect();
        // A connection already gone takes the reply back: nothing to hold.
        if self.swarm.behaviour_mut().ranges.send_response(channel.0, Ok(chunks)).is_ok() {
            self.range_guards.insert(id, guard);
        }
    }

    /// Refuses a [`TransportEvent::RangeRequest`] with the protocol's
    /// server-error code (a busy server, for one).
    pub fn respond_range_error(&mut self, channel: RangeRequestChannel, message: String) {
        let _ = self.swarm.behaviour_mut().ranges.send_response(channel.0, Err(message));
    }

    /// Answers a [`TransportEvent::BlockRequest`]: the block's gov5 RLP, or
    /// gov5's "not found" when this node does not have it.
    /// Hands `chunk` straight to `peer`, unasked.
    ///
    /// One stream per member, so the body does not wait on the mesh forwarding
    /// it. Fire and forget from the caller's side: the acknowledgement is
    /// consumed by the transport, and a peer that does not speak the protocol
    /// fails the request rather than the block — the topic still carries it.
    pub fn push_block(&mut self, peer: PeerId, rlp: alloy_primitives::Bytes) {
        let chunk = BlockChunk {
            fork_digest: self.our_status().fork_digest(),
            rlp,
        };
        self.swarm.behaviour_mut().pushes.send_request(&peer, chunk);
    }

    /// Hands `rlp` to every connected peer at once, returning how many were
    /// sent to. The fanout is what tells a leader whether the mesh still has
    /// to carry the body for anyone.
    /// Hands the same block to every connected member, copying it once.
    ///
    /// The bytes are wrapped once and the wrapper is what each peer's request
    /// gets, so a fanout of six costs six refcounts rather than six copies of
    /// the block.
    pub fn push_block_to_all(&mut self, rlp: &[u8]) -> usize {
        let shared = alloy_primitives::Bytes::copy_from_slice(rlp);
        let peers = self.connected_peer_ids();
        for peer in &peers {
            self.push_block(*peer, shared.clone());
        }
        peers.len()
    }

    /// `rlp` is shared bytes, not a `Vec`: a body is 26 MB and the store
    /// already holds it as shared, so answering a peer is a refcount rather
    /// than a copy made on the consensus loop.
    pub fn respond_block(
        &mut self,
        channel: BlockRequestChannel,
        rlp: Option<alloy_primitives::Bytes>,
    ) {
        let reply = match rlp {
            Some(rlp) => Ok(BlockChunk {
                fork_digest: self.our_status().fork_digest(),
                rlp,
            }),
            None => Err("block not found".to_owned()),
        };
        // A closed channel means the peer went away; nothing to do about it.
        let _ = self.swarm.behaviour_mut().blocks.send_response(channel.0, reply);
    }

    /// [`Self::respond_block`], holding `guard` until libp2p has sent the
    /// reply (audit 2026-10 R2-I6).
    pub fn respond_block_holding(
        &mut self,
        channel: BlockRequestChannel,
        rlp: Option<alloy_primitives::Bytes>,
        guard: ServeGuard,
    ) {
        let id = channel.1;
        let reply = match rlp {
            Some(rlp) => Ok(BlockChunk { fork_digest: self.our_status().fork_digest(), rlp }),
            None => Err("block not found".to_owned()),
        };
        if self.swarm.behaviour_mut().blocks.send_response(channel.0, reply).is_ok() {
            self.block_guards.insert(id, guard);
        }
    }

    /// Publishes a compressed transaction batch on the chain's transaction
    /// topic; see [`crate::tx_gossip`].
    pub fn publish_transactions(&mut self, data: Vec<u8>) -> Result<gossipsub::MessageId, PublishError> {
        Ok(self
            .swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.tx_topic.clone(), data)?)
    }

    /// Publishes raw bytes on one of the mobile-verification topics;
    /// refused as a missing subscription when the node did not join them.
    pub fn publish_mobile(&mut self, topic: MobileTopic, data: Vec<u8>) -> Result<gossipsub::MessageId, PublishError> {
        let Some((packet, registration)) = &self.mobile_topics else {
            return Err(PublishError::Gossipsub(gossipsub::PublishError::NoPeersSubscribedToTopic));
        };
        let topic = match topic {
            MobileTopic::Packet => packet.clone(),
            MobileTopic::Registration => registration.clone(),
        };
        Ok(self.swarm.behaviour_mut().gossipsub.publish(topic, data)?)
    }

    /// Publishes an already-encoded block body on the chain's block topic.
    ///
    /// Takes the compressed bytes from [`crate::block_gossip::encode_block_gossip`]
    /// rather than a payload, so the profile decision stays with the caller.
    pub fn publish_block(&mut self, data: Vec<u8>) -> Result<gossipsub::MessageId, PublishError> {
        Ok(self
            .swarm
            .behaviour_mut()
            .gossipsub
            .publish(self.block_topic.clone(), data)?)
    }

    /// Sends a direct vote (or hello) to `peer`; fire and forget.
    pub fn send_vote(&mut self, peer: PeerId, request: crate::rpc::VoteRequest) {
        let _ = self.swarm.behaviour_mut().votes.send_request(&peer, request);
    }

    /// Asks `peer` for its signed view report over `nonce` (v1.4 V14-1).
    pub fn request_view_report(&mut self, peer: PeerId, nonce: B256) {
        let id = self.swarm.behaviour_mut().view_reports.send_request(&peer, nonce);
        self.view_reports.requests.insert(id, nonce);
    }

    /// Answers a [`TransportEvent::ViewReportRequest`].
    pub fn respond_view_report(&mut self, channel: crate::view_report::ViewReportChannel, body: Vec<u8>) {
        let _ = self.swarm.behaviour_mut().view_reports.send_response(channel.0, body);
    }

    /// Asks `peer` for a certificate that takes this node out of `view`
    /// (the TC-gap rule).
    pub fn request_view_cert(&mut self, peer: PeerId, view: u64) {
        let id = self.swarm.behaviour_mut().view_certs.send_request(&peer, view);
        self.view_certs.requests.insert(id, view);
    }

    /// Answers a [`TransportEvent::ViewCertRequest`].
    pub fn respond_view_cert(&mut self, channel: crate::view_cert::ViewCertChannel, reply: crate::view_cert::ViewCertResponse) {
        let _ = self.swarm.behaviour_mut().view_certs.send_response(channel.0, reply);
    }

    /// Sends one consensus message (an uncompressed v4 envelope) to `peer`
    /// over the AM42 transport; the result arrives as
    /// [`TransportEvent::ConsensusMsgSent`].
    pub fn send_consensus_msg(&mut self, peer: PeerId, envelope: Vec<u8>) {
        // Off the protocol (not profile 1): nothing is sent.
        if let Some(behaviour) = self.swarm.behaviour_mut().consensus_msgs.as_mut() {
            let _ = behaviour.send_request(&peer, envelope);
        }
    }

    /// Answers a [`TransportEvent::ConsensusMsgRequest`] with its result byte.
    pub fn respond_consensus_msg(&mut self, channel: crate::consensus_msg::ConsensusMsgChannel, code: u8) {
        if let Some(behaviour) = self.swarm.behaviour_mut().consensus_msgs.as_mut() {
            let _ = behaviour.send_response(channel.0, code);
        }
    }

    /// A consensus-message event: a request goes up undecoded, a result or a
    /// failure goes up as [`TransportEvent::ConsensusMsgSent`].
    fn on_consensus_msg(&mut self, event: request_response::Event<Vec<u8>, u8>) -> Option<TransportEvent> {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request { request, channel, .. } => Some(TransportEvent::ConsensusMsgRequest {
                    peer,
                    bytes: request,
                    channel: crate::consensus_msg::ConsensusMsgChannel(channel),
                }),
                request_response::Message::Response { response, .. } => {
                    Some(TransportEvent::ConsensusMsgSent { peer, result: Ok(response), unsupported: false })
                }
            },
            request_response::Event::OutboundFailure { peer, error, .. } => Some(TransportEvent::ConsensusMsgSent {
                peer,
                unsupported: matches!(error, request_response::OutboundFailure::UnsupportedProtocols),
                result: Err(error.to_string()),
            }),
            request_response::Event::ResponseSent { .. } | request_response::Event::InboundFailure { .. } => None,
        }
    }

    /// A view-cert event: every request goes up (whom to answer is the
    /// node's), a reply or a failure goes up as
    /// [`TransportEvent::ViewCertFetched`].
    fn on_view_cert(
        &mut self,
        event: request_response::Event<u64, crate::view_cert::ViewCertResponse>,
    ) -> Option<TransportEvent> {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request { request, channel, .. } => Some(TransportEvent::ViewCertRequest {
                    peer,
                    view: request,
                    channel: crate::view_cert::ViewCertChannel(channel),
                }),
                request_response::Message::Response { request_id, response } => {
                    let view = self.view_certs.requests.remove(&request_id)?;
                    Some(TransportEvent::ViewCertFetched { peer, view, reply: Ok(response) })
                }
            },
            request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                let view = self.view_certs.requests.remove(&request_id)?;
                Some(TransportEvent::ViewCertFetched { peer, view, reply: Err(error.to_string()) })
            }
            request_response::Event::ResponseSent { .. } | request_response::Event::InboundFailure { .. } => None,
        }
    }

    /// The configured fleet members' peer ids.
    pub fn fleet_peer_ids(&self) -> Vec<PeerId> {
        self.fleet.iter().map(|(peer, _)| *peer).collect()
    }

    /// A view-report event: every request goes up (whom to answer is the
    /// node's), a reply or a failure goes up as
    /// [`TransportEvent::ViewReportFetched`].
    fn on_view_report(&mut self, event: request_response::Event<B256, Vec<u8>>) -> Option<TransportEvent> {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request { request, channel, .. } => Some(TransportEvent::ViewReportRequest {
                    peer,
                    nonce: request,
                    channel: crate::view_report::ViewReportChannel(channel),
                }),
                request_response::Message::Response { request_id, response } => {
                    let nonce = self.view_reports.requests.remove(&request_id)?;
                    Some(TransportEvent::ViewReportFetched { peer, nonce, reply: Ok(response) })
                }
            },
            request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                let nonce = self.view_reports.requests.remove(&request_id)?;
                Some(TransportEvent::ViewReportFetched { peer, nonce, reply: Err(error.to_string()) })
            }
            request_response::Event::ResponseSent { .. } | request_response::Event::InboundFailure { .. } => None,
        }
    }

    /// What a request on the vote protocol is, as a transport event.
    fn direct_vote_event(&self, peer: PeerId, request: crate::rpc::VoteRequest) -> TransportEvent {
        direct_vote_event(self.identity, peer, request)
    }

    /// Publishes already-encoded bytes on one of the four topics.
    pub(crate) fn publish_raw(
        &mut self,
        topic: crate::pump::PubTopic,
        data: Vec<u8>,
    ) -> Result<gossipsub::MessageId, PublishError> {
        let topic = match topic {
            crate::pump::PubTopic::V4 => self.topic.clone(),
            crate::pump::PubTopic::Native => self.native_topic.clone(),
            crate::pump::PubTopic::Block => self.block_topic.clone(),
            crate::pump::PubTopic::Tx => self.tx_topic.clone(),
            crate::pump::PubTopic::Mobile(kind) => return self.publish_mobile(kind, data),
        };
        Ok(self.swarm.behaviour_mut().gossipsub.publish(topic, data)?)
    }

    /// Which mobile-verification topic `hash` is, if the node joined them.
    fn mobile_topic_of(&self, hash: &gossipsub::TopicHash) -> Option<MobileTopic> {
        let (packet, registration) = self.mobile_topics.as_ref()?;
        if *hash == packet.hash() {
            Some(MobileTopic::Packet)
        } else if *hash == registration.hash() {
            Some(MobileTopic::Registration)
        } else {
            None
        }
    }

    /// Profile 1 (AM36): judges one gossip message, reports the verdict and
    /// returns what the caller is handed. A rejected message surfaces as
    /// [`TransportEvent::Rejected`]; an ignored one is dropped, except a
    /// stale consensus message, which the engine still gets (AM34 item 6).
    fn validate_profile1(
        &mut self,
        propagation_source: PeerId,
        message_id: gossipsub::MessageId,
        message: gossipsub::Message,
    ) -> Option<TransportEvent> {
        use crate::validate::{transactions_verdict, GossipVerdict};
        let profile1 = self.profile1.as_ref().expect("checked by the caller");
        let rejected = |reason: String| TransportEvent::Rejected { from: Some(propagation_source), reason };
        let topic = &message.topic;
        let (verdict, event) = if *topic == self.block_topic.hash() {
            let verdict = profile1.block_verdict(&message.data);
            (verdict, Some(TransportEvent::Block { from: message.source, data: message.data }))
        } else if *topic == self.tx_topic.hash() {
            let verdict = transactions_verdict(&message.data);
            (verdict, Some(TransportEvent::Transactions { from: message.source, data: message.data }))
        } else if let Some(kind) = self.mobile_topic_of(topic) {
            let verdict = profile1.mobile_verdict(kind, &message.data);
            let event = match kind {
                MobileTopic::Packet => TransportEvent::MobilePacket { from: message.source, data: message.data },
                MobileTopic::Registration => {
                    TransportEvent::MobileRegistration { from: message.source, data: message.data }
                }
            };
            (verdict, Some(event))
        } else if *topic == self.native_topic.hash() {
            match decode_gov5_gossip_message(&message.data) {
                Ok(decoded) => (
                    profile1.consensus_verdict(&decoded),
                    Some(TransportEvent::Native {
                        from: message.source,
                        message: Box::new(decoded),
                        signature_verified: false,
                    }),
                ),
                Err(err) => (GossipVerdict::Reject(format!("native message: {err}")), None),
            }
        } else if *topic == self.topic.hash() {
            match decode_gossip(&message.data, self.identity) {
                Ok(envelope) => (
                    profile1.consensus_verdict(&envelope.message),
                    Some(TransportEvent::Envelope {
                        from: message.source,
                        envelope: Box::new(envelope),
                        signature_verified: false,
                    }),
                ),
                Err(err) => (crate::validate::envelope_error_verdict(&err), None),
            }
        } else {
            (GossipVerdict::Ignore("not a topic this node follows"), None)
        };
        // Verify before forward (flood fix phase 2): a consensus message
        // AM36 accepts is judged by the guard, off this task; its verdict
        // is reported when the check comes back (`finish_guard`). AM36's
        // Reject is unchanged and its Ignore stays an Ignore (amendment 2 D).
        //
        // A copy the guard may never forward -- over budget (layer 2's local
        // path) or stale (AM36 Ignore, still owed to the engine's late
        // checks) -- is reported Ignore at once and queued as a no-forward
        // job in its peer's own queue (review R2): it counts toward that
        // peer's pause, is verified on the blocking pool, and reaches the
        // engine only if its signature verifies, so the service task runs
        // no pairing for a forgery and a flood is read only as fast as it
        // is checked. Nothing is dropped unchecked (P1).
        let consensus = matches!(event, Some(TransportEvent::Native { .. } | TransportEvent::Envelope { .. }));
        let local = message_id.0.starts_with(crate::gossip_budget::LOCAL_ID_PREFIX);
        let stale = matches!(verdict, GossipVerdict::Ignore(_));
        if self.guard.is_some() && consensus && (verdict == GossipVerdict::Accept || stale) {
            let no_forward = local || stale;
            if no_forward {
                let acceptance = gossipsub::MessageAcceptance::Ignore;
                let _ = self.swarm.behaviour_mut().gossipsub.report_message_validation_result(
                    &message_id,
                    &propagation_source,
                    acceptance,
                );
                log_gossip_vote(&message_id, topic, &propagation_source, event.as_ref(), acceptance);
            }
            if let (Some(guard), Some(event)) = (self.guard.as_mut(), event) {
                guard.submit(crate::vbf::GuardJob {
                    message_id,
                    source: propagation_source,
                    event,
                    no_forward,
                    queued_at: None,
                });
            }
            return None;
        }
        let _ = self.swarm.behaviour_mut().gossipsub.report_message_validation_result(
            &message_id,
            &propagation_source,
            verdict.acceptance(),
        );
        log_gossip_vote(&message_id, topic, &propagation_source, event.as_ref(), verdict.acceptance());
        match verdict {
            GossipVerdict::Accept => event,
            GossipVerdict::Reject(reason) => Some(rejected(reason)),
            // Not forwarded, but a stale vote or proposal still reaches the
            // engine's late-message checks.
            GossipVerdict::Ignore(_) => {
                event.filter(|e| matches!(e, TransportEvent::Native { .. } | TransportEvent::Envelope { .. }))
            }
        }
    }

    /// The second half of [`Self::validate_profile1`] for a consensus copy
    /// the guard checked: forward (Accept) or not (Ignore, amendment 2 D),
    /// and hand it to the engine unless the guard says the engine has it or
    /// it is a forgery (section 4).
    fn finish_guard(&mut self, done: crate::vbf::GuardDone) -> Option<TransportEvent> {
        let commit_view = self.profile1.as_ref().map_or(0, |p| p.commit_view.get());
        let guard = self.guard.as_mut()?;
        let decision = guard.finish(&done, commit_view);
        let crate::vbf::GuardDone { job, checked } = done;
        // A no-forward job was reported Ignore when it was queued.
        if !job.no_forward {
            let acceptance =
                if decision.forward { gossipsub::MessageAcceptance::Accept } else { gossipsub::MessageAcceptance::Ignore };
            let _ = self.swarm.behaviour_mut().gossipsub.report_message_validation_result(
                &job.message_id,
                &job.source,
                acceptance,
            );
            let topic = match &job.event {
                TransportEvent::Native { .. } => self.native_topic.hash(),
                _ => self.topic.hash(),
            };
            log_gossip_vote(&job.message_id, &topic, &job.source, Some(&job.event), acceptance);
        }
        if !checked.why.is_empty() {
            tracing::debug!(target: "n42.h2.net.vbf", source = %job.source, kind = ?checked.key.kind,
                view = checked.key.view, signer = checked.key.signer, why = checked.why, "gossip guard check failed");
        }
        if !decision.deliver {
            return None;
        }
        // Verified in the engine's own domain: a progress vote verifies over
        // another message than the vote it travels as, so it is not flagged.
        let signature_verified = checked.signature_ok && checked.key.kind != crate::vbf::GuardKind::ProgressVote;
        // One message id reaches the engine once, whichever copy (the
        // router's or the over-budget one) is checked first: neither waits
        // for the other (review B1).
        let guard = self.guard.as_mut()?;
        if !guard.hand_to_engine(&job.message_id, &job.source, checked.key.kind, signature_verified) {
            return None;
        }
        Some(match job.event {
            TransportEvent::Native { from, message, .. } => TransportEvent::Native { from, message, signature_verified },
            TransportEvent::Envelope { from, envelope, .. } => {
                TransportEvent::Envelope { from, envelope, signature_verified }
            }
            other => other,
        })
    }

    /// The verify-before-forward guard's counters, when it is on.
    pub(crate) fn gossip_vbf_stats(&self) -> Option<std::sync::Arc<crate::vbf::VbfStats>> {
        self.guard.as_ref().map(crate::vbf::GuardRuntime::stats)
    }

    /// Drives the swarm until something worth reporting happens.
    ///
    /// Returns `None` only if the swarm stream ends, which it does not do in
    /// normal operation.
    pub async fn next_event(&mut self) -> Option<TransportEvent> {
        if !self.pending_events.is_empty() {
            return Some(self.pending_events.remove(0));
        }
        if self.redial.is_none() {
            // The first tick one interval from now: the start-up dials are
            // already in flight.
            let mut redial = tokio::time::interval_at(
                tokio::time::Instant::now() + self.redial_interval,
                self.redial_interval,
            );
            redial.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            self.redial = Some(redial);
        }
        if self.allowlist_tick.is_none()
            && let Some(watch) = &self.allowlist
        {
            let mut tick = tokio::time::interval(watch.tick_every());
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            self.allowlist_tick = Some(tick);
        }
        loop {
            let event = tokio::select! {
                event = self.swarm.select_next_some() => event,
                done = guard_done(&mut self.guard) => {
                    match self.finish_guard(done) {
                        Some(event) => return Some(event),
                        None => continue,
                    }
                }
                _ = self.redial.as_mut().expect("made above").tick() => {
                    self.redial_fleet();
                    continue;
                }
                () = tick_or_never(&mut self.allowlist_tick) => {
                    if let Some(watch) = &mut self.allowlist {
                        let connected = &self.mesh_peers;
                        watch.tick(|peer| connected.contains(peer));
                    }
                    continue;
                }
            };
            match event {
                SwarmEvent::Behaviour(H2BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                    propagation_source,
                    message_id,
                    message,
                })) if self.profile1.is_some() => {
                    match self.validate_profile1(propagation_source, message_id, message) {
                        Some(event) => return Some(event),
                        None => continue,
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                    propagation_source,
                    message_id,
                    message,
                })) => {
                    // Forwarded only once decoded (R3-N4): a consensus
                    // message that does not decode is rejected and goes no
                    // further, a body or a transaction batch (decoded above
                    // the transport) is accepted, another topic ignored. A
                    // refusal names the peer that delivered it, as an
                    // anonymous message carries no author.
                    let event = if message.topic == self.block_topic.hash() {
                        Some(TransportEvent::Block { from: message.source, data: message.data })
                    } else if message.topic == self.tx_topic.hash() {
                        Some(TransportEvent::Transactions { from: message.source, data: message.data })
                    } else if let Some(kind) = self.mobile_topic_of(&message.topic) {
                        Some(match kind {
                            MobileTopic::Packet => TransportEvent::MobilePacket { from: message.source, data: message.data },
                            MobileTopic::Registration => {
                                TransportEvent::MobileRegistration { from: message.source, data: message.data }
                            }
                        })
                    } else if message.topic == self.native_topic.hash() {
                        Some(match decode_gov5_gossip_message(&message.data) {
                            Ok(decoded) => TransportEvent::Native {
                                from: message.source,
                                message: Box::new(decoded),
                                signature_verified: false,
                            },
                            Err(err) => TransportEvent::Rejected {
                                from: Some(propagation_source),
                                reason: format!("native message: {err}"),
                            },
                        })
                    } else if message.topic == self.topic.hash() {
                        Some(match self.decode_payload(message.source, &message.data) {
                            TransportEvent::Rejected { reason, .. } => {
                                TransportEvent::Rejected { from: Some(propagation_source), reason }
                            }
                            decoded => decoded,
                        })
                    } else {
                        None
                    };
                    let verdict = match &event {
                        None => gossipsub::MessageAcceptance::Ignore,
                        Some(TransportEvent::Rejected { .. }) => gossipsub::MessageAcceptance::Reject,
                        Some(_) => gossipsub::MessageAcceptance::Accept,
                    };
                    log_gossip_vote(&message_id, &message.topic, &propagation_source, event.as_ref(), verdict);
                    let _ = self.swarm.behaviour_mut().gossipsub.report_message_validation_result(
                        &message_id,
                        &propagation_source,
                        verdict,
                    );
                    match event {
                        Some(event) => return Some(event),
                        None => continue,
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Gossipsub(
                    gossipsub::Event::Subscribed { peer_id, topic },
                )) => {
                    tracing::debug!(target: "n42.h2.net", %peer_id, %topic, "peer subscribed");
                    if topic == self.topic.hash() {
                        return Some(TransportEvent::Subscribed);
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Gossipsub(
                    gossipsub::Event::Unsubscribed { peer_id, topic },
                )) => {
                    tracing::debug!(target: "n42.h2.net", %peer_id, %topic, "peer unsubscribed");
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Gossipsub(
                    gossipsub::Event::GossipsubNotSupported { peer_id },
                )) => {
                    // A peer this node cannot gossip with is a peer that will
                    // never hear a proposal: worth more than a debug line.
                    tracing::warn!(target: "n42.h2.net", %peer_id, "peer does not support gossipsub");
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Identify(
                    libp2p::identify::Event::Received { peer_id, info, .. },
                )) => {
                    tracing::debug!(
                        target: "n42.h2.net",
                        %peer_id, agent = %info.agent_version, protocols = info.protocols.len(),
                        "peer identified",
                    );
                    self.v11.learn(peer_id, &info.protocols);
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Identify(_)) => {}
                SwarmEvent::Behaviour(H2BehaviourEvent::Blocks(
                    request_response::Event::Message { peer, message, .. },
                )) => match message {
                    request_response::Message::Request {
                        request_id, request, channel,
                    } => {
                        return Some(TransportEvent::BlockRequest {
                            peer,
                            hash: request,
                            channel: BlockRequestChannel(channel, request_id),
                        });
                    }
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        if let Some(hash) = self.block_requests.remove(&request_id) {
                            return Some(TransportEvent::BlockFetched {
                                peer,
                                hash,
                                reply: response,
                            });
                        }
                    }
                },
                SwarmEvent::Behaviour(H2BehaviourEvent::Blocks(
                    request_response::Event::OutboundFailure {
                        peer,
                        request_id,
                        error,
                        ..
                    },
                )) => {
                    if let Some(hash) = self.block_requests.remove(&request_id) {
                        return Some(TransportEvent::BlockFetchFailed {
                            peer,
                            hash,
                            reason: error.to_string(),
                        });
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Blocks(
                    request_response::Event::ResponseSent { request_id, .. }
                    | request_response::Event::InboundFailure { request_id, .. },
                )) => {
                    self.block_guards.remove(&request_id);
                }
                #[allow(unreachable_patterns)] // event kinds are handled elsewhere; the arm documents them
                SwarmEvent::Behaviour(H2BehaviourEvent::Blocks(_)) => {}
                SwarmEvent::Behaviour(H2BehaviourEvent::Pushes(
                    request_response::Event::Message { peer, message, .. },
                )) => match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => {
                        // Acknowledge before handing it up. The leader counts
                        // these to know whether its fanout resolved, and an
                        // acknowledgement that waited for the block to be
                        // decoded and executed would be measuring something
                        // else entirely.
                        let _ = self.swarm.behaviour_mut().pushes.send_response(
                            channel,
                            crate::status::RESPONSE_CODE_SUCCESS,
                        );
                        return Some(TransportEvent::BlockPushed {
                            peer,
                            chunk: request,
                        });
                    }
                    request_response::Message::Response { .. } => {}
                },
                SwarmEvent::Behaviour(H2BehaviourEvent::Pushes(_)) => {}
                SwarmEvent::Behaviour(H2BehaviourEvent::Ranges(
                    request_response::Event::Message { peer, message, .. },
                )) => match message {
                    request_response::Message::Request {
                        request_id, request, channel,
                    } => {
                        // gov5 syncs only from peers in its status store; a
                        // peer that never completed the handshake for this
                        // chain is not served one either.
                        if !self.statused.contains(&peer) {
                            let _ = self.swarm.behaviour_mut().ranges.send_response(
                                channel,
                                Err("no status exchanged for this chain".to_owned()),
                            );
                            continue;
                        }
                        return Some(TransportEvent::RangeRequest {
                            peer,
                            request,
                            channel: RangeRequestChannel(channel, request_id),
                        });
                    }
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        if let Some(request) = self.range_requests.remove(&request_id) {
                            return Some(TransportEvent::RangeFetched {
                                peer,
                                request,
                                reply: response,
                            });
                        }
                    }
                },
                SwarmEvent::Behaviour(H2BehaviourEvent::Ranges(
                    request_response::Event::OutboundFailure {
                        peer,
                        request_id,
                        error,
                        ..
                    },
                )) => {
                    if let Some(request) = self.range_requests.remove(&request_id) {
                        return Some(TransportEvent::RangeFetched {
                            peer,
                            request,
                            reply: Err(error.to_string()),
                        });
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Ranges(
                    request_response::Event::ResponseSent { request_id, .. }
                    | request_response::Event::InboundFailure { request_id, .. },
                )) => {
                    self.range_guards.remove(&request_id);
                }
                #[allow(unreachable_patterns)] // event kinds are handled elsewhere; the arm documents them
                SwarmEvent::Behaviour(H2BehaviourEvent::Ranges(_)) => {}
                SwarmEvent::Behaviour(H2BehaviourEvent::RangesV2(event)) => {
                    if let Some(event) = self.on_range_v2(event) {
                        return Some(event);
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::CommitQcs(event)) => {
                    if let Some(event) = self.on_commit_qc(event) {
                        return Some(event);
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::BlockTxns(
                    request_response::Event::Message { peer, message, .. },
                )) => match message {
                    request_response::Message::Request { request_id, request, channel } => {
                        return Some(TransportEvent::BlockTxnsRequested {
                            peer,
                            request,
                            channel: BlockTxnsChannel(channel, request_id),
                        });
                    }
                    request_response::Message::Response { request_id, response } => {
                        if let Some(request) = self.txns_requests.remove(&request_id) {
                            return Some(TransportEvent::BlockTxnsFetched { peer, request, reply: response });
                        }
                    }
                },
                SwarmEvent::Behaviour(H2BehaviourEvent::BlockTxns(
                    request_response::Event::OutboundFailure { peer, request_id, error, .. },
                )) => {
                    if let Some(request) = self.txns_requests.remove(&request_id) {
                        return Some(TransportEvent::BlockTxnsFetched {
                            peer,
                            request,
                            reply: Err(error.to_string()),
                        });
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::BlockTxns(
                    request_response::Event::ResponseSent { request_id, .. }
                    | request_response::Event::InboundFailure { request_id, .. },
                )) => {
                    self.txns_guards.remove(&request_id);
                }
                #[allow(unreachable_patterns)] // event kinds are handled elsewhere; the arm documents them
                SwarmEvent::Behaviour(H2BehaviourEvent::BlockTxns(_)) => {}
                SwarmEvent::Behaviour(H2BehaviourEvent::Votes(
                    request_response::Event::Message { peer, message, .. },
                )) => match message {
                    request_response::Message::Request { request, channel, .. } => {
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .votes
                            .send_response(channel, crate::status::RESPONSE_CODE_SUCCESS);
                        return Some(self.direct_vote_event(peer, request));
                    }
                    request_response::Message::Response { .. } => {}
                },
                SwarmEvent::Behaviour(H2BehaviourEvent::Votes(
                    request_response::Event::OutboundFailure { peer, error, .. },
                )) => {
                    // A peer without the protocol (every gov5 member) or one
                    // that went away: the vote also went by gossip, or the
                    // sender falls back to it.
                    tracing::debug!(target: "n42.h2.net", %peer, %error, "direct vote not delivered");
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Votes(_)) => {}
                SwarmEvent::Behaviour(H2BehaviourEvent::ViewReports(event)) => {
                    if let Some(event) = self.on_view_report(event) {
                        return Some(event);
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::ViewCerts(event)) => {
                    if let Some(event) = self.on_view_cert(event) {
                        return Some(event);
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::ConsensusMsgs(event)) => {
                    if let Some(event) = self.on_consensus_msg(event) {
                        return Some(event);
                    }
                }
                SwarmEvent::Behaviour(H2BehaviourEvent::Status(
                    request_response::Event::Message { peer, message, .. },
                )) => {
                    if let Some(event) = self.handle_status_message(peer, message) {
                        return Some(event);
                    }
                }
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    // Ask for their status as soon as we connect. gov5 also
                    // initiates, but asking makes the exchange symmetric and
                    // gives us their head without waiting to be asked.
                    let our_status = self.our_status();
                    self.swarm
                        .behaviour_mut()
                        .status
                        .send_request(&peer_id, our_status);
                    if self.mesh_peers.insert(peer_id) {
                        return Some(TransportEvent::PeerConnected(peer_id));
                    }
                }
                SwarmEvent::ConnectionClosed {
                    peer_id,
                    num_established: 0,
                    ..
                } => {
                    self.statused.remove(&peer_id);
                    self.v11.forget(&peer_id);
                    if self.mesh_peers.remove(&peer_id) {
                        return Some(TransportEvent::PeerDisconnected(peer_id));
                    }
                }
                SwarmEvent::NewListenAddr { address, .. } => {
                    return Some(TransportEvent::Listening(address));
                }
                SwarmEvent::IncomingConnectionError {
                    error: libp2p::swarm::ListenError::Denied { cause },
                    ..
                } => {
                    self.note_denied(true, &cause);
                }
                SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                    if let libp2p::swarm::DialError::Denied { cause } = &error {
                        self.note_denied(false, cause);
                    }
                    return Some(TransportEvent::DialFailed {
                        peer: peer_id,
                        reason: error.to_string(),
                    });
                }
                _ => {}
            }
        }
    }

    /// The status this node advertises.
    ///
    /// It reports the configured chain's genesis hash, which is what gov5's
    /// fork-digest check actually compares. Height is whatever the caller set
    /// via [`Self::set_advertised_height`] — a node that has not synced
    /// anything honestly reports 0 rather than mirroring the peer's height back
    /// at them.
    fn our_status(&self) -> Status {
        Status::new(self.identity.genesis_hash, self.advertised_height)
    }

    /// A `bodies_by_range/2` event: an inbound request goes up (or is
    /// refused here), a reply goes up as the `/1` event, a peer that does
    /// not speak `/2` is marked v1-only and asked again over `/1` (§5.0).
    fn on_range_v2(
        &mut self,
        event: request_response::Event<
            crate::sync_v11::bodies::InboundRangeV2,
            crate::sync_v11::bodies::RangeV2Reply,
        >,
    ) -> Option<TransportEvent> {
        use crate::sync_v11::bodies::{RangeV2Reply, BODIES_BY_RANGE_V2_PROTOCOL};
        use crate::sync_v11::frame::{CodeError, CODE_INVALID_REQUEST, CODE_RESOURCE_UNAVAILABLE};
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request { request_id, request, channel } => {
                    let refusal = match request {
                        Err(message) => CodeError { code: CODE_INVALID_REQUEST, message },
                        Ok(_) if !self.statused.contains(&peer) => CodeError {
                            code: CODE_RESOURCE_UNAVAILABLE,
                            message: "no status exchanged for this chain".to_owned(),
                        },
                        Ok(request) => {
                            return Some(TransportEvent::RangeV2Request {
                                peer,
                                request,
                                channel: crate::sync_v11::peers::RangeV2Channel(channel, request_id),
                            });
                        }
                    };
                    let _ = self.swarm.behaviour_mut().ranges_v2.send_response(channel, RangeV2Reply::Refused(refusal));
                    None
                }
                request_response::Message::Response { request_id, response } => {
                    let (request, v2) = self.v11.ranges.remove(&request_id)?;
                    Some(self.range_v2_fetched(peer, request, v2, response))
                }
            },
            request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                let (request, _) = self.v11.ranges.remove(&request_id)?;
                if matches!(error, request_response::OutboundFailure::UnsupportedProtocols) {
                    tracing::debug!(target: "n42.h2.net", %peer, "peer does not speak bodies_by_range/2: v1-only for an hour, asking over /1");
                    self.v11.mark_refused(peer, BODIES_BY_RANGE_V2_PROTOCOL);
                    self.request_range_v1(peer, request);
                    return None;
                }
                Some(TransportEvent::RangeFetched { peer, request, reply: Err(error.to_string()) })
            }
            request_response::Event::ResponseSent { request_id, .. }
            | request_response::Event::InboundFailure { request_id, .. } => {
                self.v11.range_guards.remove(&request_id);
                None
            }
        }
    }

    /// A `commit_qc/1` event: an inbound request goes up (or is refused
    /// here), a reply goes up as [`TransportEvent::CommitQcFetched`].
    fn on_commit_qc(
        &mut self,
        event: request_response::Event<
            crate::sync_v11::commit_qc::InboundCommitQc,
            crate::sync_v11::commit_qc::CommitQcReply,
        >,
    ) -> Option<TransportEvent> {
        use crate::sync_v11::commit_qc::COMMIT_QC_PROTOCOL;
        use crate::sync_v11::frame::{CodeError, CODE_INVALID_REQUEST, CODE_RESOURCE_UNAVAILABLE};
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request { request, channel, .. } => {
                    let refusal = match request {
                        Err(message) => CodeError { code: CODE_INVALID_REQUEST, message },
                        Ok(_) if !self.statused.contains(&peer) => CodeError {
                            code: CODE_RESOURCE_UNAVAILABLE,
                            message: "no status exchanged for this chain".to_owned(),
                        },
                        Ok(request) => {
                            return Some(TransportEvent::CommitQcRequest {
                                peer,
                                request,
                                channel: crate::sync_v11::peers::CommitQcChannel(channel),
                            });
                        }
                    };
                    let _ = self.swarm.behaviour_mut().commit_qcs.send_response(channel, Err(refusal));
                    None
                }
                request_response::Message::Response { request_id, response } => {
                    let request = self.v11.commit_qcs.remove(&request_id)?;
                    Some(TransportEvent::CommitQcFetched { peer, request, reply: response.map_err(|e| e.to_string()) })
                }
            },
            request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                let request = self.v11.commit_qcs.remove(&request_id)?;
                if matches!(error, request_response::OutboundFailure::UnsupportedProtocols) {
                    self.v11.mark_refused(peer, COMMIT_QC_PROTOCOL);
                }
                Some(TransportEvent::CommitQcFetched { peer, request, reply: Err(error.to_string()) })
            }
            request_response::Event::ResponseSent { .. } | request_response::Event::InboundFailure { .. } => None,
        }
    }

    /// Answers an inbound status request and reports what a peer told us.
    fn handle_status_message(
        &mut self,
        peer: PeerId,
        message: request_response::Message<Status, Status>,
    ) -> Option<TransportEvent> {
        let (their_status, channel) = match message {
            request_response::Message::Request {
                request, channel, ..
            } => (request, Some(channel)),
            request_response::Message::Response { response, .. } => (response, None),
        };

        // Answer before judging: gov5 responds to a mismatched peer with its own
        // status and only then disconnects, so the peer learns *why* it was
        // dropped instead of seeing a bare stream reset.
        if let Some(channel) = channel {
            let our_status = self.our_status();
            let _ = self
                .swarm
                .behaviour_mut()
                .status
                .send_response(channel, our_status);
        }

        let ours = self.our_status();
        let fork_matches = their_status.fork_digest() == ours.fork_digest();
        if fork_matches {
            self.statused.insert(peer);
        } else {
            self.statused.remove(&peer);
        }
        Some(TransportEvent::StatusExchanged {
            peer,
            genesis_hash: their_status.genesis_hash,
            height: their_status.height(),
            fork_matches,
        })
    }

    /// Decodes one gossip payload.
    ///
    /// Split out from the event loop so it can be tested without a network:
    /// this is where the chain-binding half of the cross-client contract lands.
    pub fn decode_payload(&self, from: Option<PeerId>, data: &[u8]) -> TransportEvent {
        decode_payload_for(self.identity, from, data)
    }
}

/// Decodes one v4 gossip payload for the chain `identity`.
/// What a request on the vote protocol is, as a transport event. Only what
/// this node sends there reaches the engine -- votes, commit votes and
/// retransmitted timeouts; any other message is refused, as it is not
/// de-duplicated the way gossip is (audit 2026-10 round 3, R3-N5).
pub(crate) fn direct_vote_event(identity: H2V4ChainIdentity, peer: PeerId, request: crate::rpc::VoteRequest) -> TransportEvent {
    let inner = match request {
        crate::rpc::VoteRequest::Hello { index, signature } => {
            return TransportEvent::VoteHello { peer, index, signature };
        }
        crate::rpc::VoteRequest::Native(bytes) => match decode_gov5_gossip_message(&bytes) {
            Ok(decoded) => TransportEvent::Native {
                from: Some(peer),
                message: Box::new(decoded),
                signature_verified: false,
            },
            Err(err) => TransportEvent::Rejected {
                from: Some(peer),
                reason: format!("direct vote: {err}"),
            },
        },
        crate::rpc::VoteRequest::Envelope(bytes) => decode_payload_for(identity, Some(peer), &bytes),
    };
    let kind = match &inner {
        TransportEvent::Native { message, .. } => Some(message.kind()),
        TransportEvent::Envelope { envelope, .. } => Some(envelope.message.kind()),
        _ => None,
    };
    if let Some(kind) = kind.filter(|kind| {
        !matches!(
            kind,
            n42_h2_wire::h2_wire::H2MessageKind::Vote | n42_h2_wire::h2_wire::H2MessageKind::CommitVote | n42_h2_wire::h2_wire::H2MessageKind::Timeout
        )
    }) {
        return TransportEvent::Rejected {
            from: Some(peer),
            reason: format!("direct vote: a {kind:?} is not carried on the vote protocol"),
        };
    }
    TransportEvent::DirectVote {
        peer,
        inner: Box::new(inner),
    }
}

pub(crate) fn decode_payload_for(
    identity: H2V4ChainIdentity,
    from: Option<PeerId>,
    data: &[u8],
) -> TransportEvent {
    match decode_gossip(data, identity) {
        Ok(envelope) => TransportEvent::Envelope {
            from,
            envelope: Box::new(envelope),
            signature_verified: false,
        },
        Err(err) => TransportEvent::Rejected {
            from,
            reason: format!("envelope: {err}"),
        },
    }
}

impl std::fmt::Debug for TransportCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportCore")
            .field("local_peer_id", self.swarm.local_peer_id())
            .field("topic", &self.topic.to_string())
            .field("chain_id", &self.identity.chain_id)
            .field("connected_peers", &self.mesh_peers.len())
            .finish()
    }
}

/// A bidirectional member of a gov5 HotStuff-2 v4 gossip mesh.
///
/// Two ways to run the swarm, with one API: *inline*
/// ([`Self::with_keypair`]), polled by whoever awaits [`Self::next_event`],
/// which is the validator's consensus loop; or *off the loop*
/// ([`Self::with_keypair_off_loop`], `N42_GOSSIP_OFF_LOOP=1`), polled by its
/// own tokio task that decodes and forwards events through a bounded channel
/// and takes publishes and requests through two others. The bytes on the
/// wire and every GossipSub parameter are the same either way.
pub struct H2V4Transport {
    inner: Inner,
    identity: H2V4ChainIdentity,
    local_peer_id: PeerId,
    commit_qc_peers: crate::sync_v11::peers::CommitQcPeers,
    /// Profile 1: the commit view the transport judges staleness by.
    commit_view: Option<crate::validate::CommitViewHint>,
    /// The configured fleet members' peer ids (static).
    fleet_peers: Vec<PeerId>,
    /// The connection allowlist's counters, when it is configured.
    allowlist_stats: Option<std::sync::Arc<crate::allowlist::AllowlistStats>>,
    /// The gossip flood guard's counters.
    gossip_budget_stats: std::sync::Arc<crate::gossip_budget::BudgetStats>,
    /// The verify-before-forward guard's counters, when it is on.
    gossip_vbf_stats: Option<std::sync::Arc<crate::vbf::VbfStats>>,
}

enum Inner {
    Inline(Box<TransportCore>),
    OffLoop(crate::pump::OffLoop),
}

impl H2V4Transport {
    /// Builds a transport with a freshly generated identity.
    pub fn new(config: TransportConfig) -> Result<Self, TransportError> {
        Self::with_keypair(config, Keypair::generate_ed25519())
    }

    /// Builds a transport with a caller-supplied libp2p identity. Use this when
    /// the fleet gates inbound connections on a known peer id, which a
    /// validator's fleet generally does.
    pub fn with_keypair(config: TransportConfig, keypair: Keypair) -> Result<Self, TransportError> {
        let commit_view = config.profile1.as_ref().map(|p| p.commit_view.clone());
        let core = TransportCore::with_keypair(config, keypair)?;
        Ok(Self {
            identity: core.identity(),
            local_peer_id: *core.local_peer_id(),
            commit_qc_peers: core.v11.commit_qc_peers(),
            commit_view,
            fleet_peers: core.fleet_peer_ids(),
            allowlist_stats: core.allowlist_stats(),
            gossip_budget_stats: core.gossip_budget_stats(),
            gossip_vbf_stats: core.gossip_vbf_stats(),
            inner: Inner::Inline(Box::new(core)),
        })
    }

    /// [`Self::with_keypair`], with the swarm polled on its own tokio task
    /// rather than by the caller (`N42_GOSSIP_OFF_LOOP=1`).
    ///
    /// Must be called inside a tokio runtime; on a multi-thread runtime the
    /// task runs on a worker, so gossip decoding (envelopes, native messages,
    /// the G2 decompression of every vote signature) and GossipSub's own state
    /// machine leave the thread that awaits [`Self::next_event`]. Events keep
    /// the order the swarm produced them in.
    pub fn with_keypair_off_loop(config: TransportConfig, keypair: Keypair) -> Result<Self, TransportError> {
        let commit_view = config.profile1.as_ref().map(|p| p.commit_view.clone());
        let core = TransportCore::with_keypair(config, keypair)?;
        Ok(Self {
            identity: core.identity(),
            local_peer_id: *core.local_peer_id(),
            commit_qc_peers: core.v11.commit_qc_peers(),
            commit_view,
            fleet_peers: core.fleet_peer_ids(),
            allowlist_stats: core.allowlist_stats(),
            gossip_budget_stats: core.gossip_budget_stats(),
            gossip_vbf_stats: core.gossip_vbf_stats(),
            inner: Inner::OffLoop(crate::pump::OffLoop::spawn(core)),
        })
    }

    /// Profile 1: the hint the consensus loop raises to its latest commit
    /// QC's view, so the transport can tell a stale message (AM36 item 6).
    /// `None` when the transport does not validate under profile 1.
    pub fn commit_view_hint(&self) -> Option<crate::validate::CommitViewHint> {
        self.commit_view.clone()
    }

    /// Whether this node speaks the AM42 transport
    /// ([`crate::consensus_msg::CONSENSUS_MSG_PROTOCOL`]): on a profile-1
    /// transport only ([`TransportConfig::profile1`]). Off, the protocol is
    /// neither advertised nor served, and [`Self::send_consensus_msg`] sends
    /// nothing.
    pub const fn speaks_consensus_msg(&self) -> bool {
        self.commit_view.is_some()
    }

    /// The verify-before-forward guard's counters ([`crate::vbf`]), when it
    /// is on.
    pub fn gossip_vbf_stats(&self) -> Option<std::sync::Arc<crate::vbf::VbfStats>> {
        self.gossip_vbf_stats.clone()
    }

    /// The gossip flood guard's counters ([`crate::gossip_budget`]); all
    /// zero while it is off.
    pub fn gossip_budget_stats(&self) -> std::sync::Arc<crate::gossip_budget::BudgetStats> {
        self.gossip_budget_stats.clone()
    }

    /// The connection allowlist's counters (flood fix phase 1), when the
    /// transport was built with one ([`TransportConfig::connection_allowlist`]).
    pub fn allowlist_stats(&self) -> Option<std::sync::Arc<crate::allowlist::AllowlistStats>> {
        self.allowlist_stats.clone()
    }

    /// Whether the swarm runs on its own task.
    pub const fn is_off_loop(&self) -> bool {
        matches!(self.inner, Inner::OffLoop(_))
    }

    /// This node's peer id — hand it to the fleet if it gates inbound peers.
    pub const fn local_peer_id(&self) -> &PeerId {
        &self.local_peer_id
    }

    /// Peers currently connected.
    pub fn connected_peers(&self) -> usize {
        match &self.inner {
            Inner::Inline(core) => core.connected_peers(),
            Inner::OffLoop(off) => off.shared().connected_count(),
        }
    }

    /// gossipsub's score of `peer`: `None` without scoring
    /// ([`TransportConfig::gossip_scoring`]) or while the swarm runs off
    /// the loop.
    pub fn gossip_peer_score(&self, peer: &PeerId) -> Option<f64> {
        match &self.inner {
            Inner::Inline(core) => core.swarm.behaviour().gossipsub.peer_score(peer),
            Inner::OffLoop(_) => None,
        }
    }

    /// Peers that have this node in their gossip mesh for the v4 topic.
    ///
    /// This, not [`Self::connected_peers`], is what determines whether a publish
    /// can succeed: a connected peer that has not meshed will not relay.
    pub fn mesh_size(&self) -> usize {
        match &self.inner {
            Inner::Inline(core) => core.mesh_size(),
            Inner::OffLoop(off) => off.shared().mesh_size(),
        }
    }

    /// The chain this transport is bound to.
    pub const fn identity(&self) -> H2V4ChainIdentity {
        self.identity
    }

    /// Dials an additional fleet member. Off the loop the dial is queued and
    /// a failure arrives as [`TransportEvent::DialFailed`].
    pub fn dial(&mut self, addr: Multiaddr) -> Result<(), libp2p::swarm::DialError> {
        match &mut self.inner {
            Inner::Inline(core) => core.dial(addr),
            Inner::OffLoop(off) => {
                off.command(crate::pump::Command::Dial(addr));
                Ok(())
            }
        }
    }

    /// Sets the head height advertised to peers.
    pub fn set_advertised_height(&mut self, height: u64) {
        match &mut self.inner {
            Inner::Inline(core) => core.set_advertised_height(height),
            Inner::OffLoop(off) => off.command(crate::pump::Command::SetHeight(height)),
        }
    }

    /// Publishes a consensus envelope to the fleet.
    ///
    /// The envelope must name the chain this transport is bound to; a mismatch
    /// is refused rather than sent, because such a message would be dropped by
    /// every recipient and by this node's own decoder, making the resulting
    /// silence very hard to diagnose. Off the loop the publish is queued: the
    /// id returned is empty, and a full queue is reported as the transient
    /// [`gossipsub::PublishError::AllQueuesFull`].
    pub fn publish(&mut self, envelope: &H2V4Envelope) -> Result<gossipsub::MessageId, PublishError> {
        match &mut self.inner {
            Inner::Inline(core) => core.publish(envelope),
            Inner::OffLoop(off) => {
                if envelope.identity != self.identity {
                    return Err(PublishError::IdentityMismatch);
                }
                let payload = encode_gossip(envelope)?;
                off.publish(crate::pump::PubTopic::V4, payload)
            }
        }
    }

    /// Publishes a consensus message on the chain's native topic, in gov5's
    /// own encoding — what a Go fleet member listens for.
    pub fn publish_native(&mut self, message: &H2Message) -> Result<gossipsub::MessageId, PublishError> {
        match &mut self.inner {
            Inner::Inline(core) => core.publish_native(message),
            Inner::OffLoop(off) => {
                let payload = encode_gov5_gossip_message(message)
                    .map_err(|e| PublishError::Encode(n42_h2_wire::H2V4Error::Wire(e)))?;
                off.publish(crate::pump::PubTopic::Native, payload)
            }
        }
    }

    /// Peers in this node's mesh for the native consensus topic.
    pub fn native_mesh_size(&self) -> usize {
        match &self.inner {
            Inner::Inline(core) => core.native_mesh_size(),
            Inner::OffLoop(off) => off.shared().native_mesh_size(),
        }
    }

    /// Peers currently connected, for asking them things.
    pub fn connected_peer_ids(&self) -> Vec<PeerId> {
        match &self.inner {
            Inner::Inline(core) => core.connected_peer_ids(),
            Inner::OffLoop(off) => off.shared().connected_peer_ids(),
        }
    }

    /// The configured fleet members' peer ids (`bootstrap_peers` with a
    /// `/p2p/` part): the peers a validator answers view reports for.
    pub fn fleet_peer_ids(&self) -> &[PeerId] {
        &self.fleet_peers
    }

    /// Peers this node can hold connections to at once: the inbound cap
    /// ([`max_inbound_connections`]) plus the outbound one
    /// ([`max_outbound_connections`]); every connection is to one peer, so
    /// the two caps bound the peers.
    pub fn max_connected_peers(&self) -> usize {
        max_inbound_connections() as usize + max_outbound_connections(self.fleet_peers.len()) as usize
    }

    /// Asks `peer` for its signed view report over `nonce` (v1.4 V14-1);
    /// the answer arrives as [`TransportEvent::ViewReportFetched`].
    pub fn request_view_report(&mut self, peer: PeerId, nonce: B256) {
        match &mut self.inner {
            Inner::Inline(core) => core.request_view_report(peer, nonce),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RequestViewReport(peer, nonce)),
        }
    }

    /// Answers a [`TransportEvent::ViewReportRequest`] with a report body.
    pub fn respond_view_report(&mut self, channel: crate::view_report::ViewReportChannel, body: Vec<u8>) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_view_report(channel, body),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondViewReport(channel, body)),
        }
    }

    /// Asks `peer` for a certificate that takes this node out of `view`
    /// (the TC-gap rule); the answer arrives as
    /// [`TransportEvent::ViewCertFetched`].
    pub fn request_view_cert(&mut self, peer: PeerId, view: u64) {
        match &mut self.inner {
            Inner::Inline(core) => core.request_view_cert(peer, view),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RequestViewCert(peer, view)),
        }
    }

    /// Answers a [`TransportEvent::ViewCertRequest`].
    pub fn respond_view_cert(&mut self, channel: crate::view_cert::ViewCertChannel, reply: crate::view_cert::ViewCertResponse) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_view_cert(channel, reply),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondViewCert(channel, reply)),
        }
    }

    /// Sends one consensus message (an uncompressed v4 envelope) to `peer`
    /// over the AM42 transport (`/rpc/consensus_msg/1/ssz_snappy`); the
    /// result arrives as [`TransportEvent::ConsensusMsgSent`].
    pub fn send_consensus_msg(&mut self, peer: PeerId, envelope: Vec<u8>) {
        match &mut self.inner {
            Inner::Inline(core) => core.send_consensus_msg(peer, envelope),
            Inner::OffLoop(off) => off.command(crate::pump::Command::SendConsensusMsg(peer, envelope)),
        }
    }

    /// Answers a [`TransportEvent::ConsensusMsgRequest`] with its result byte.
    pub fn respond_consensus_msg(&mut self, channel: crate::consensus_msg::ConsensusMsgChannel, code: u8) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_consensus_msg(channel, code),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondConsensusMsg(channel, code)),
        }
    }

    /// Asks `peer` for a block by hash. The answer arrives as
    /// [`TransportEvent::BlockFetched`] or [`TransportEvent::BlockFetchFailed`].
    pub fn request_block(&mut self, peer: PeerId, hash: B256) {
        match &mut self.inner {
            Inner::Inline(core) => core.request_block(peer, hash),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RequestBlock(peer, hash)),
        }
    }

    /// Asks `peer` for a range of blocks. The answer arrives as
    /// [`TransportEvent::RangeFetched`].
    pub fn request_range(&mut self, peer: PeerId, request: RangeRequest) {
        self.request_range_bounded(peer, request, 0);
    }

    /// Asks `peer` for a range of blocks within a decoded-byte budget; see
    /// [`TransportCore::request_range_bounded`].
    pub fn request_range_bounded(&mut self, peer: PeerId, request: RangeRequest, max_bytes: u64) {
        match &mut self.inner {
            Inner::Inline(core) => core.request_range_bounded(peer, request, max_bytes),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RequestRange(peer, request, max_bytes)),
        }
    }

    /// Asks `peer` for named transactions of a block. The answer arrives as
    /// [`TransportEvent::BlockTxnsFetched`], including when the peer does not
    /// speak the protocol -- then it is the error, and the caller asks for
    /// the whole body as it always did.
    pub fn request_block_txns(&mut self, peer: PeerId, request: BlockTxnsRequest) {
        match &mut self.inner {
            Inner::Inline(core) => core.request_block_txns(peer, request),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RequestTxns(peer, request)),
        }
    }

    /// Answers a [`TransportEvent::BlockTxnsRequested`].
    pub fn respond_block_txns(&mut self, channel: BlockTxnsChannel, reply: BlockTxnsReply) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_block_txns(channel, reply),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondTxns(channel, reply)),
        }
    }

    /// Answers a named-transactions request, holding `guard` until the reply
    /// is sent.
    pub fn respond_block_txns_holding(&mut self, channel: BlockTxnsChannel, reply: BlockTxnsReply, guard: ServeGuard) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_block_txns_holding(channel, reply, guard),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondTxnsHolding(channel, reply, guard)),
        }
    }

    /// Answers a [`TransportEvent::RangeRequest`] with the blocks this node
    /// has, in order — as many as it could find from the start, which is
    /// how gov5 serves a range it only partly holds.
    pub fn respond_range(&mut self, channel: RangeRequestChannel, rlps: Vec<Vec<u8>>) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_range(channel, rlps),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondRange(channel, rlps)),
        }
    }

    /// [`Self::respond_range`], holding `guard` until libp2p has sent the
    /// reply or given up on it (audit 2026-10 B-4).
    pub fn respond_range_holding(&mut self, channel: RangeRequestChannel, rlps: Vec<Vec<u8>>, guard: ServeGuard) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_range_holding(channel, rlps, guard),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondRangeHolding(channel, rlps, guard)),
        }
    }

    /// Refuses a [`TransportEvent::RangeRequest`] with the protocol's
    /// server-error code, so the asker tries elsewhere or later.
    pub fn respond_range_error(&mut self, channel: RangeRequestChannel, message: String) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_range_error(channel, message),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondRangeError(channel, message)),
        }
    }

    fn v11_command(&mut self, command: crate::sync_v11::peers::V11Command) {
        match &mut self.inner {
            Inner::Inline(core) => core.apply_v11(command),
            Inner::OffLoop(off) => off.command(crate::pump::Command::SyncV11(command)),
        }
    }

    /// Whether this node asks `peer` over `commit_qc/1`: the client is on,
    /// the peer listed it in identify and has not refused it.
    pub fn speaks_commit_qc(&self, peer: &PeerId) -> bool {
        self.commit_qc_peers.read().is_ok_and(|peers| peers.contains(peer))
    }

    /// Asks `peer` for the commit QC anchoring `request` over `commit_qc/1`.
    /// The answer arrives as [`TransportEvent::CommitQcFetched`] -- at once,
    /// as an error, when the peer does not list the protocol in identify.
    pub fn request_commit_qc(&mut self, peer: PeerId, request: crate::sync_v11::commit_qc::CommitQcRequest) {
        self.v11_command(crate::sync_v11::peers::V11Command::RequestCommitQc(peer, request));
    }

    /// Answers a [`TransportEvent::RangeV2Request`], holding `guard` (when
    /// given) until libp2p has sent the reply or given up on it.
    pub fn respond_range_v2(
        &mut self,
        channel: crate::sync_v11::peers::RangeV2Channel,
        reply: crate::sync_v11::bodies::RangeV2Reply,
        guard: Option<ServeGuard>,
    ) {
        self.v11_command(crate::sync_v11::peers::V11Command::RespondRangeV2(channel, reply, guard));
    }

    /// Answers a [`TransportEvent::CommitQcRequest`].
    pub fn respond_commit_qc(
        &mut self,
        channel: crate::sync_v11::peers::CommitQcChannel,
        reply: crate::sync_v11::commit_qc::CommitQcReply,
    ) {
        self.v11_command(crate::sync_v11::peers::V11Command::RespondCommitQc(channel, reply));
    }

    /// Closes every connection to `peer`; see [`TransportCore::disconnect`].
    /// The [`TransportEvent::PeerDisconnected`] follows as for any close.
    pub fn disconnect(&mut self, peer: PeerId) {
        match &mut self.inner {
            Inner::Inline(core) => core.disconnect(peer),
            Inner::OffLoop(off) => off.command(crate::pump::Command::Disconnect(peer)),
        }
    }

    /// Hands `rlp` straight to `peer`, unasked; see
    /// [`crate::rpc::BLOCK_PUSH_PROTOCOL`].
    pub fn push_block(&mut self, peer: PeerId, rlp: alloy_primitives::Bytes) {
        match &mut self.inner {
            Inner::Inline(core) => core.push_block(peer, rlp),
            Inner::OffLoop(off) => off.command(crate::pump::Command::PushBlock(peer, rlp)),
        }
    }

    /// Hands the same block to every connected member, copying it once, and
    /// returns how many were sent to.
    pub fn push_block_to_all(&mut self, rlp: &[u8]) -> usize {
        match &mut self.inner {
            Inner::Inline(core) => core.push_block_to_all(rlp),
            Inner::OffLoop(off) => {
                let peers = off.shared().connected_peer_ids();
                let shared = alloy_primitives::Bytes::copy_from_slice(rlp);
                for peer in &peers {
                    off.command(crate::pump::Command::PushBlock(*peer, shared.clone()));
                }
                peers.len()
            }
        }
    }

    /// Sends a vote (or a hello) straight to `peer` over
    /// [`crate::rpc::VOTE_PROTOCOL`]; fire and forget.
    pub fn send_vote(&mut self, peer: PeerId, request: crate::rpc::VoteRequest) {
        match &mut self.inner {
            Inner::Inline(core) => core.send_vote(peer, request),
            Inner::OffLoop(off) => off.command(crate::pump::Command::SendVote(peer, request)),
        }
    }

    /// Answers a [`TransportEvent::BlockRequest`]: the block's gov5 RLP, or
    /// gov5's "not found" when this node does not have it.
    pub fn respond_block(&mut self, channel: BlockRequestChannel, rlp: Option<alloy_primitives::Bytes>) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_block(channel, rlp),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondBlock(channel, rlp)),
        }
    }

    /// Answers a block request, holding `guard` until the reply is sent.
    pub fn respond_block_holding(
        &mut self,
        channel: BlockRequestChannel,
        rlp: Option<alloy_primitives::Bytes>,
        guard: ServeGuard,
    ) {
        match &mut self.inner {
            Inner::Inline(core) => core.respond_block_holding(channel, rlp, guard),
            Inner::OffLoop(off) => off.command(crate::pump::Command::RespondBlockHolding(channel, rlp, guard)),
        }
    }

    /// Publishes a compressed transaction batch on the chain's transaction
    /// topic; see [`crate::tx_gossip`].
    pub fn publish_transactions(&mut self, data: Vec<u8>) -> Result<gossipsub::MessageId, PublishError> {
        match &mut self.inner {
            Inner::Inline(core) => core.publish_transactions(data),
            Inner::OffLoop(off) => off.publish(crate::pump::PubTopic::Tx, data),
        }
    }

    /// Publishes raw bytes on a mobile-verification topic (the transport
    /// must have been built with [`TransportConfig::mobileverify`]).
    pub fn publish_mobile(&mut self, topic: MobileTopic, data: Vec<u8>) -> Result<gossipsub::MessageId, PublishError> {
        match &mut self.inner {
            Inner::Inline(core) => core.publish_mobile(topic, data),
            Inner::OffLoop(off) => off.publish(crate::pump::PubTopic::Mobile(topic), data),
        }
    }

    /// Publishes an already-encoded block body on the chain's block topic.
    pub fn publish_block(&mut self, data: Vec<u8>) -> Result<gossipsub::MessageId, PublishError> {
        match &mut self.inner {
            Inner::Inline(core) => core.publish_block(data),
            Inner::OffLoop(off) => off.publish(crate::pump::PubTopic::Block, data),
        }
    }

    /// The next event: polls the swarm inline, or takes what the transport's
    /// own task forwarded.
    ///
    /// Returns `None` only if the swarm stream (or its task) ends, which it
    /// does not do in normal operation.
    pub async fn next_event(&mut self) -> Option<TransportEvent> {
        match &mut self.inner {
            Inner::Inline(core) => core.next_event().await,
            Inner::OffLoop(off) => off.next_event().await,
        }
    }

    /// Decodes one gossip payload.
    ///
    /// Split out from the event loop so it can be tested without a network:
    /// this is where the chain-binding half of the cross-client contract lands.
    pub fn decode_payload(&self, from: Option<PeerId>, data: &[u8]) -> TransportEvent {
        decode_payload_for(self.identity, from, data)
    }

    /// Off the loop: the deepest the inbound queue got and the microseconds
    /// the task spent polling the swarm since the last call (both reset).
    /// Inline: `(0, 0)` -- the caller times its own polls.
    pub fn take_loop_stats(&self) -> (usize, u64) {
        match &self.inner {
            Inner::Inline(_) => (0, 0),
            Inner::OffLoop(off) => off.shared().take_stats(),
        }
    }
}

impl std::fmt::Debug for H2V4Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2V4Transport")
            .field("local_peer_id", &self.local_peer_id)
            .field("chain_id", &self.identity.chain_id)
            .field("off_loop", &self.is_off_loop())
            .field("connected_peers", &self.connected_peers())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    /// Audit 2026-10 round 3 (R3-N5): any peer could send any consensus
    /// message on the vote protocol, past gossip's de-duplication -- a
    /// proposal or a decide as often as it liked, each verified again. The
    /// protocol carries what this node sends on it: votes, commit votes and
    /// retransmitted timeouts.
    #[test]
    fn the_vote_protocol_carries_only_votes_and_timeouts() {
        use n42_h2_wire::h2_wire::{H2Decide, H2QuorumCertificate, H2Timeout, H2Vote};
        let identity = super::H2V4ChainIdentity { chain_id: 1, genesis_hash: super::B256::ZERO };
        let signature = n42_h2_primitives::BlsSecretKey::random().expect("a key").sign(b"m");
        let qc = H2QuorumCertificate {
            view: 1,
            block_hash: super::B256::ZERO,
            aggregate_signature: signature.to_bytes().to_vec(),
            signers_bitmap: vec![1, 0, 1],
        };
        let vote = super::H2Message::Vote(H2Vote {
            view: 2,
            block_hash: super::B256::ZERO,
            voter: 0,
            signature: signature.clone(),
            high_tc: None,
        });
        let commit_vote = super::H2Message::CommitVote(H2Vote {
            view: 2,
            block_hash: super::B256::ZERO,
            voter: 0,
            signature: signature.clone(),
            high_tc: None,
        });
        let timeout = super::H2Message::Timeout(H2Timeout {
            view: 2,
            high_qc: qc.clone(),
            sender: 0,
            signature,
            high_tc: None,
        });
        let decide = super::H2Message::Decide(H2Decide { view: 2, block_hash: super::B256::ZERO, commit_qc: qc });
        let peer = super::PeerId::random();
        let reaches_the_node = |request| {
            matches!(
                super::direct_vote_event(identity, peer, request),
                super::TransportEvent::DirectVote { inner, .. }
                    if matches!(*inner, super::TransportEvent::Native { .. } | super::TransportEvent::Envelope { .. })
            )
        };
        for (message, allowed) in [(vote, true), (commit_vote, true), (timeout, true), (decide, false)] {
            let native = super::encode_gov5_gossip_message(&message).expect("encodes");
            assert_eq!(reaches_the_node(crate::rpc::VoteRequest::Native(native)), allowed, "{:?}", message.kind());
            let envelope = super::encode_gossip(&super::H2V4Envelope {
                identity,
                changes_hash: super::B256::ZERO,
                message: message.clone(),
            })
            .expect("encodes");
            assert_eq!(reaches_the_node(crate::rpc::VoteRequest::Envelope(envelope)), allowed, "{:?}", message.kind());
        }
    }

    #[test]
    fn the_inbound_cap_defaults_to_128_and_takes_a_positive_override() {
        assert_eq!(super::max_inbound_from(None), 128);
        assert_eq!(super::max_inbound_from(Some("32")), 32);
        assert_eq!(super::max_inbound_from(Some("0")), 128);
        assert_eq!(super::max_inbound_from(Some("lots")), 128);
    }

    #[test]
    fn the_outbound_cap_defaults_to_128_and_always_covers_the_fleet() {
        assert_eq!(super::max_outbound_from(None, 6), 128);
        assert_eq!(super::max_outbound_from(Some("16"), 6), 16);
        assert_eq!(super::max_outbound_from(Some("4"), 6), 12, "two per fleet member at least");
        assert_eq!(super::max_outbound_from(Some("0"), 0), 128);
        assert_eq!(super::max_outbound_from(None, 100), 200);
    }

    #[test]
    fn identify_private_is_off_unless_asked_and_hides_and_forgets_addresses() {
        assert!(!super::identify_private_from(None));
        assert!(!super::identify_private_from(Some("0")));
        assert!(!super::identify_private_from(Some("lots")));
        assert!(super::identify_private_from(Some("1")));
        assert!(super::identify_private_from(Some(" on ")));
        let key = libp2p::identity::Keypair::generate_ed25519();
        let base = || libp2p::identify::Config::new("/test/1".into(), key.public());
        let open = super::identify_config(base(), false);
        assert!(!open.hide_listen_addrs());
        assert!(open.cache_size() > 0);
        let private = super::identify_config(base(), true);
        assert!(private.hide_listen_addrs());
        assert_eq!(private.cache_size(), 0);
    }
}
