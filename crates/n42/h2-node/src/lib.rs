// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node service that turns the HotStuff-2 pieces into a fleet member.
//!
//! `n42-h2-net` carries bytes, `n42-h2-consensus` decides what they mean, and
//! `n42-h2-execution` runs the blocks. Each is independently testable and none
//! of them knows about the others. [`H2Service`] is the loop that connects them:
//! inbound envelopes become consensus events, engine outputs become published
//! envelopes and execution calls, and the execution layer's answers come back as
//! further consensus events.
//!
//! This is the layer that was missing between "follows a gov5 fleet" and
//! "participates in one". A node running [`H2Service`] votes.
//!
//! It deliberately does not own peer discovery, key management, or persistence —
//! those belong to whatever builds the service. See `docs/N42_26_PORT.md` for
//! what `../N42-26`'s equivalent (`n42-consensus-service`) carries that this
//! does not.

pub mod build_throttle;
mod check_queue;
pub mod consensus_msgs;
pub mod cp1_anchor;
pub mod direct_votes;
pub mod equivocations;
pub mod execution_halt;
pub mod handover;
pub mod log_file;
pub mod look;
mod lost_publish;
pub mod member_start;
mod message_ledger;
mod own_queue;
pub mod mobile;
pub mod ops;
pub mod p1_args;
pub mod persistence;
pub mod room;
#[cfg(test)]
mod room_tests;
pub mod safety_halt;
pub mod secret_file;
pub mod service;
pub mod settlement_start;
pub mod start_rules;
pub mod start_report;
pub mod straggler;
pub mod sync_anchor;
pub mod sync_pipeline;
pub mod sync_safety;
#[cfg(feature = "test-hooks")]
pub mod test_equivocate;
mod tx_shares;
pub mod tx_source;
pub mod unnamed_gate;
pub mod view_certs;
pub mod view_reports;
pub mod void_views;

pub mod block_journal;
pub mod first_start;
pub mod body_channel;
#[cfg(test)]
mod view1_restart_tests;
pub use persistence::{ConsensusCheckpoint, ConsensusStore, FileVoteLog, FloorStart, StartPlan, StoreError, VoteFloorRecord, VoteRecord};
pub use service::{H2Service, ServiceError, ServiceEvent, ProposalContext, StartRecord};
