// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HotStuff-2 consensus: the protocol core, the validator set, and read-only
//! finality verification.
//!
//! This carries both halves of the consensus that do not need an execution
//! engine:
//!
//! - [`protocol`] — the HotStuff-2 state machine: proposal, voting, quorum
//!   assembly, the pacemaker, view changes, and timeout certificates. Enough to
//!   *participate*, not just observe.
//! - [`validator`] — the validator set, epoch management, and leader selection.
//! - [`h2_finality`] — verify a committed gov5 H2-v4 `Decide` without running a
//!   consensus engine, for observers and mobile verifiers.
//!
//! What is deliberately absent is the binding to execution. N42-26's
//! `adapter.rs` (reth `FullConsensus`, header validation, receipts root) and its
//! `n42-consensus-service` orchestrator are not ported, because those are where
//! the reth-version wall actually is. See `docs/N42_26_PORT.md`.

pub mod commit_qc_chain;
pub mod committed_head_marker;
pub mod dir_lock;
pub mod error;
pub mod first_commit_file;
pub mod h2_finality;
pub mod header_profile;
pub mod header_rules;
pub mod light_client;
pub mod protocol;
pub mod rotor;
pub mod validator;
mod validator_info;
pub mod vote_log;
pub mod vote_rules;
pub mod wire_bridge;

pub mod block_body;
pub mod deferred_depth;
pub mod committee_pool;
pub mod compact_body;
pub use block_body::{
    body_fits_header, check_next_block, check_profile1_body_shape, decode_bound_block_body, gov5_wire_len, decode_raw_block_body_ref_with, decode_raw_block_body_ref_within,
    decode_raw_block_body_with, decode_raw_block_body_within, BodyLimits, MAX_BODY_REWARDS, profile1_body_rules, set_profile1_body_rules,
    decode_block_body_header, decode_raw_block_body, decode_raw_block_body_ref,
    encode_block_rlp_raw, validate_body_header, BlockBodyError, RawBlockBody, RawBlockBodyRef,
};
pub use compact_body::{
    decode_compact_body, decode_compact_body_header, decode_compact_body_header_with, decode_compact_body_with, encode_compact_body, encode_compact_frame_body,
    is_compact_body, is_compact_frame_body,
    merge_fill, rebuild_gov5_body, with_fill, write_compact, CompactBlockBody,
};
/// Marks an execution layer's refusal that is no verdict on the block: the
/// carried ancestor's execution result is not known there yet (AM25's
/// carried requests hash, the deferred check's parent result). The execution
/// layer can only answer INVALID to a payload it cannot convert; a consensus
/// layer that finds this text in the validation error retries the import
/// instead of rejecting the block.
pub const NO_VERDICT_PARENT_UNKNOWN: &str = "[no verdict: parent result unknown here]";

/// Whether an execution layer's validation error is
/// [`NO_VERDICT_PARENT_UNKNOWN`]'s, not a verdict on the block.
pub fn is_no_verdict_parent_unknown(validation_error: &str) -> bool {
    validation_error.contains(NO_VERDICT_PARENT_UNKNOWN)
}

/// The engine-API carriers of the header's registry root.
pub use n42_header::engine as header_engine;
pub use committee_pool::{CommitteePoolConfig, CommitteePoolError, ConsensusEvidence, SimulatedCommitteePool};
pub use error::{ConsensusError, ConsensusResult};
pub use header_profile::{
    block_for_header, block_for_header_with_rewards, execution_data_for_block, gov5_receipts_root,
    gov5_h2_header_for_view, gov5_h2_header_for_view_with_qc, gov5_rewards_root, header_view,
    normalize_to_gov5_h2,
    normalize_to_gov5_h2_with_header, normalize_to_gov5_h2_with_header_with_qc,
    normalize_to_gov5_h2_from_header, normalize_to_gov5_h2_from_header_with_qc,
    execution_data_for_block_with_bal, execution_data_from_raw_parts,
    reconstruct_gov5_h2_block, reconstruct_gov5_h2_block_from, reconstruct_gov5_h2_block_from_or_tx_root, reconstruct_gov5_h2_block_carrying_requests, rewards_to_withdrawals, seal_hash, seal_header,
    withdrawals_to_rewards,
    validate_gov5_h2_header, validate_gov5_header_tail, verify_seal, HeaderTailRules, HeaderExtra, HeaderProfileError, N42HeaderProfile,
    ReceiptView, N42Header,
    EXTRA_SEAL_LEN, GOV5_HEADER_EXTRA_MAGIC, GOV5_NIL_HASH,
    MAX_HEADER_EXTRA_LEN,
};
pub use header_rules::{
    check_profile1_slot, check_profile1_vote_time, decode_profile1_extra, profile1_base_fee, profile1_timestamp,
    validate_profile1_against_parent, validate_profile1_genesis_header, validate_profile1_header,
    verify_profile1_seal, HeaderRules, Profile1Error, ProposerSchedule, SlotGrid, PROFILE1_FUTURE_SLACK_SECS,
    PROFILE1_MAX_BLOCK_BYTES, PROFILE1_REQUESTS_HASH,
};
pub use protocol::quorum::{
    validator_changes_hash, verify_commit_qc, verify_commit_qc_with_profile, verify_qc, verify_tc,
};
pub use protocol::state_machine::{
    AuthenticatedConsensusMessage, DEFAULT_VOTE_LOG_FATAL_AFTER, FUTURE_VIEW_WINDOW, MAX_RECOVERED_CONSECUTIVE_TIMEOUTS,
    SyncQcJob, SyncQcVerdict, VOTERS_SEEN_WINDOW,
};
pub use protocol::adoption::{QcAdoption, QcCarrier};
pub use protocol::committed_head::{ChConflict, ChVerdict, CommittedHead, ComparedCommit, HeldBack};
pub use protocol::RestartRepair;
pub use protocol::void_views::{VoidGate, VoidViews, VoidViewsError};
pub use protocol::own_key::{log_own_signature, BarredFloor, HandedRange, OnRecord, OwnKeyRecord, OwnKeyState, OwnKind, OwnMessage, LINE_OWN_KEY_HALT};
pub use protocol::equivocation::{EquivocationEvidence, EquivocationKind, SignedValue};
pub use protocol::member_equivocation::side_verification_budget;
#[cfg(feature = "test-hooks")]
pub use protocol::test_equivocation::twin_block_hash;
pub use protocol::{ConsensusEngine, ConsensusEvent, EngineOutput, Pacemaker, Phase, profile1_effective_timeouts_ms,
    profile1_view_timer_deadline_ms, profile1_view_timer_margin_ms, RoundState,
    TimeoutCollector, ViewTiming, VoteCollector, VoteFloor, WallClock};
pub use validator::{
    EpochManager, LeaderSelector, ValidatorSet, DEFAULT_MAX_HISTORICAL_EPOCHS,
    MAX_HISTORICAL_EPOCHS_LIMIT,
};
pub use validator_info::ValidatorInfo;
pub use vote_log::{NoopVoteLog, VoteLogWriter};
pub use vote_rules::VoteRules;
