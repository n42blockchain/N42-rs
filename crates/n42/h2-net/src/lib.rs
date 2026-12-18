// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! GossipSub transport for HotStuff-2 v4 cross-client traffic.
//!
//! This is the piece that lets a Rust node join a Go (gov5) fleet's gossip mesh
//! and follow its finality. It carries the router parameters, topic strings, and
//! message-ID function gov5 uses, so a Rust member behaves like a Go one at the
//! pubsub layer; the envelope codec and the finality check live in
//! [`n42_h2_wire`] and [`n42_h2_consensus`].
//!
//! [`transport::H2V4Transport`] is the bidirectional mesh member: it subscribes,
//! decodes, and publishes, and hands envelopes up without judging them.
//! [`observer::H2V4Observer`] is the read-only use of it — follow finality,
//! never speak — which is what monitoring and sync-target consumers want.
//! Neither one runs consensus: the state machine lives in [`n42_h2_consensus`],
//! and the layer that drives it from these events is the node service.
//! See `docs/N42_26_PORT.md`.

pub mod allowlist;
pub mod block_gossip;
pub mod tx_gossip;
pub mod config;
pub mod consensus_msg;
pub mod gossip_budget;
pub mod message_id;
pub mod observer;
mod pump;
pub mod rpc;
pub mod status;
pub mod sync_v11;
pub mod topic;
pub mod transport;
pub mod validate;
pub mod vbf;
pub mod view_cert;
pub mod view_report;

pub use block_gossip::{
    compress_block_rlp, decode_block_gossip, decode_block_rlp, decompress_block_gossip,
    decode_block_rlp_raw, decode_block_rlp_shared,
    encode_block_gossip, encode_block_rlp, encode_block_rlp_parts, encode_block_rlp_raw, gov5_block_topic, gov5_header_view, BlockGossipError,
    GossipBlock, HeaderProfile, RawGossipBlock,
};
pub use allowlist::{AllowlistConfig, AllowlistStats};
pub use gossip_budget::{BudgetStats, GossipBudgetConfig, Rate as GossipRate};
pub use vbf::{GossipScoring, GuardVerifier, VbfStats};
/// The peer identity type, so consumers need not depend on libp2p.
pub use libp2p::PeerId;
pub use rpc::{
    BlockChunk, BlockReply, BlockTxnsReply, BlockTxnsRequest, RangeReply, RangeRequest,
    BLOCK_BY_HASH_PROTOCOL, BLOCK_PUSH_PROTOCOL, BLOCK_TXNS_PROTOCOL, BODIES_BY_RANGE_PROTOCOL,
    MAX_BLOCK_TXNS_BYTES, MAX_RANGE_BLOCKS, MAX_RANGE_READ_BYTES, MAX_RANGE_REPLY_BYTES, RANGE_REQUEST_TIMEOUT, VOTE_PROTOCOL, VoteRequest, vote_hello_message,
};
pub use config::{gov5_gossipsub_config, max_block_chunk, max_gossip_size, max_gossip_wire_size, set_max_block_bytes};
pub use message_id::{gov5_message_id_fn, gov5_message_id_parts};
pub use observer::{H2V4Observer, ObserverConfig, ObserverError, ObserverEvent};
pub use status::{Status, StatusError, STATUS_PROTOCOL};
pub use topic::{h2_v4_topic, H2_V4_TOPIC, H2_V4_TOPIC_BASE};
pub use transport::{
    BlockRequestChannel, BlockTxnsChannel, H2V4Transport, RangeRequestChannel, PublishError, ServeGuard, TransportConfig,
    TransportError, TransportEvent, MAX_CONNECTIONS_PER_PEER, MobileTopic, MOBILEVERIFY_PACKET_KIND,
    MOBILEVERIFY_REGISTRATION_KIND,
};
pub use consensus_msg::{ConsensusMsgChannel, CONSENSUS_MSG_PROTOCOL};
pub use view_cert::{ViewCertChannel, ViewCertResponse, VIEW_CERT_PROTOCOL};
pub use view_report::{ViewReportChannel, VIEW_REPORT_PROTOCOL};
pub use validate::{CommitViewHint, GossipVerdict, MobilePacketCheck, MobilePacketGate, Profile1Gossip};
pub use pump::{INBOUND_CAPACITY, PUBLISH_CAPACITY, RETRY_CAPACITY};
pub use tx_gossip::{decode_tx_batch, encode_tx_batch, TxGossipError, TX_BATCH_MAX_BYTES, TX_BATCH_MAX_TXS};
