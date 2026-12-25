// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--consensus.void-views <number>:<hash>:<L>:<F>`: the views `(L, F]` after
//! the block `<number>:<hash>` certify nothing on this chain.
//!
//! Refused by every road: a quorum certificate of such a view, a message that
//! carries one (as a whole), a single vote or commit vote of such a view, and a
//! block or a proposal of such a view with whatever builds on it. Not refused:
//! a Timeout, a NewView and a TC of such a view whose high QC is outside the
//! range, for those only move the view on. Outside the range nothing changes,
//! and without the setting nothing does.
//!
//! The question is one ([`VoidViews::contains`]) and it is asked before a
//! signature is looked at. A refusal is nobody's fault: it is counted and said
//! once a minute ([`VoidGate::due_warning`]), never charged to a peer.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{ConsensusMessage, EntryCertificate, QuorumCertificate, TimeoutCertificate, ViewNumber};

use super::state_machine::ConsensusEngine;
use super::VoteFloor;

/// How often a refusal is said.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// The range, and the block it stands after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoidViews {
    /// The height of the last block before the range.
    pub number: u64,
    /// Its hash.
    pub hash: B256,
    /// The view of the commit certificate on it: the last view that counts.
    pub after: ViewNumber,
    /// The last view of the range.
    pub to: ViewNumber,
}

/// Why a value is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VoidViewsError {
    /// Not four parts.
    #[error("not <number>:<hash>:<last view that counts>:<last void view>")]
    Form,
    /// A part that is no number, or no hash.
    #[error("{0} does not read")]
    Part(&'static str),
    /// An empty range, or one from view 0.
    #[error("the range ({after}, {to}] is empty or starts at view 0")]
    Range {
        /// The last view that counts.
        after: ViewNumber,
        /// The last void view.
        to: ViewNumber,
    },
    /// A head without a number or a hash.
    #[error("the block before the range has number 0 or the zero hash")]
    Head,
}

impl VoidViews {
    /// Checks the four parts.
    pub fn new(number: u64, hash: B256, after: ViewNumber, to: ViewNumber) -> Result<Self, VoidViewsError> {
        if after == 0 || to <= after || to == ViewNumber::MAX {
            return Err(VoidViewsError::Range { after, to });
        }
        if number == 0 || hash == B256::ZERO {
            return Err(VoidViewsError::Head);
        }
        Ok(Self { number, hash, after, to })
    }

    /// Whether `view` is in the range.
    pub const fn contains(&self, view: ViewNumber) -> bool {
        view > self.after && view <= self.to
    }

    /// The view in the range that `tc` names by its high QC. The TC's own view
    /// is not looked at.
    pub fn in_tc(&self, tc: &TimeoutCertificate) -> Option<ViewNumber> {
        self.of(tc.high_qc.view)
    }

    /// The view in the range for which `message` is refused, if there is one.
    pub fn in_message(&self, message: &ConsensusMessage) -> Option<ViewNumber> {
        match message {
            ConsensusMessage::Proposal(m) => self
                .of(m.view)
                .or_else(|| self.of(m.justify_qc.view))
                .or_else(|| m.prepare_qc.as_ref().and_then(|qc| self.of(qc.view))),
            ConsensusMessage::Vote(m) => self.of(m.view),
            ConsensusMessage::CommitVote(m) => self.of(m.view),
            ConsensusMessage::PrepareQC(m) => self.of(m.view).or_else(|| self.of(m.qc.view)),
            ConsensusMessage::Decide(m) => self.of(m.view).or_else(|| self.of(m.commit_qc.view)),
            ConsensusMessage::Timeout(m) => self.of(m.high_qc.view),
            ConsensusMessage::NewView(m) => self.in_tc(&m.timeout_cert),
        }
    }

    /// `view` when it is in the range.
    pub fn of(&self, view: ViewNumber) -> Option<ViewNumber> {
        self.contains(view).then_some(view)
    }

    /// What every start says.
    pub fn start_line(&self) -> String {
        format!("void views {} to {} after head {}:{:#x}", self.after + 1, self.to, self.number, self.hash)
    }
}

/// As the flag takes it.
impl fmt::Display for VoidViews {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{:#x}:{}:{}", self.number, self.hash, self.after, self.to)
    }
}

impl FromStr for VoidViews {
    type Err = VoidViewsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // As it is printed and no other way: no sign, no space, no zero in front.
        let number = |part: &str, name| {
            part.parse::<u64>().ok().filter(|value| value.to_string() == part).ok_or(VoidViewsError::Part(name))
        };
        let parts: Vec<&str> = text.split(':').collect();
        let [head, hash, after, to] = parts[..] else { return Err(VoidViewsError::Form) };
        let hash = hash
            .strip_prefix("0x")
            .filter(|digits| digits.len() == 64)
            .and_then(|digits| digits.parse::<B256>().ok())
            .ok_or(VoidViewsError::Part("the hash"))?;
        Self::new(number(head, "the number")?, hash, number(after, "the last view that counts")?, number(to, "the last void view")?)
    }
}

/// What was refused last, for the line.
#[derive(Debug, Default)]
struct Said {
    source: Option<String>,
    last: Option<(ViewNumber, String)>,
    said: Option<(Instant, u64)>,
}

/// The range with the count of what it refused. One for the engine and the node
/// around it.
#[derive(Debug)]
pub struct VoidGate {
    range: VoidViews,
    refused: AtomicU64,
    said: Mutex<Said>,
}

impl VoidGate {
    /// Nothing refused yet.
    pub fn new(range: VoidViews) -> Self {
        Self { range, refused: AtomicU64::new(0), said: Mutex::default() }
    }

    /// The range.
    pub const fn range(&self) -> &VoidViews {
        &self.range
    }

    /// Who sent what is looked at from now on.
    pub fn from_now(&self, source: Option<String>) {
        self.said().source = source;
    }

    /// Whether `view` is in the range; counted as refused when it is.
    pub fn refuses(&self, view: ViewNumber) -> bool {
        self.refuse(self.range.of(view)).is_some()
    }

    /// Counts the refusal of `view`, if there is one, and gives it back.
    pub fn refuse(&self, view: Option<ViewNumber>) -> Option<ViewNumber> {
        if let Some(view) = view {
            self.refused.fetch_add(1, Ordering::Relaxed);
            let mut said = self.said();
            let source = said.source.clone().unwrap_or_else(|| "this node".to_owned());
            said.last = Some((view, source));
        }
        view
    }

    /// How many were refused.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// The line to say now: once a minute at most, and only after a refusal
    /// that no line counted yet.
    pub fn due_warning(&self, now: Instant) -> Option<String> {
        let refused = self.refused();
        let mut said = self.said();
        let (before, due) = said.said.map_or((0, true), |(at, count)| (count, now.saturating_duration_since(at) >= WARN_EVERY));
        if !due || refused == before {
            return None;
        }
        let (view, source) = said.last.clone()?;
        said.said = Some((now, refused));
        let VoidViews { after, to, .. } = self.range;
        Some(format!(
            "void views: refused {refused} certificates or blocks of views {} to {to}, the last of view {view} from {source}",
            after + 1
        ))
    }

    fn said(&self) -> std::sync::MutexGuard<'_, Said> {
        self.said.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ConsensusEngine {
    /// Puts the range in force, before the first message and before the floor.
    /// The error names what this engine already holds of it.
    pub fn set_void_views(&mut self, gate: Arc<VoidGate>) -> Result<(), String> {
        let range = gate.range();
        let mut held = vec![("the lock", self.locked_qc().view), ("the last commit", self.last_committed_qc().view)];
        // One that the start holds back is among the journalled only.
        let journalled = self.journalled_entry().cloned();
        held.extend(self.held_certificates().iter().chain(&journalled).filter_map(|cert| match cert {
            EntryCertificate::Qc(qc) => Some(("a certificate held", qc.view)),
            EntryCertificate::Tc(tc) => Some(("the high QC of a TC held", tc.high_qc.view)),
            EntryCertificate::Jc(_) => None,
        }));
        if let Some((what, view)) = held.into_iter().find(|(_, view)| range.contains(*view)) {
            return Err(format!("{what} is of view {view}, inside the void views {} to {}", range.after + 1, range.to));
        }
        self.void_views = Some(gate);
        Ok(())
    }

    /// The range in force, with its count.
    pub const fn void_gate(&self) -> Option<&Arc<VoidGate>> {
        self.void_views.as_ref()
    }

    /// Whether a certificate or a block of `view` is refused; counted.
    pub fn refuses_view(&self, view: ViewNumber) -> bool {
        self.void_views.as_ref().is_some_and(|gate| gate.refuses(view))
    }

    /// Whether `message` is refused for a view of the range; counted.
    pub fn refuses_message(&self, message: &ConsensusMessage) -> bool {
        self.void_views.as_ref().is_some_and(|gate| gate.refuse(gate.range().in_message(message)).is_some())
    }

    /// Whether `view` is in the range, asked without a refusal to count.
    pub(super) fn is_void_view(&self, view: ViewNumber) -> bool {
        self.void_views.as_ref().is_some_and(|gate| gate.range().contains(view))
    }

    /// Whether `qc` may be used: the second lock, behind every check of one.
    pub(super) fn is_void_qc(&self, qc: &QuorumCertificate) -> bool {
        self.is_void_view(qc.view)
    }

    /// The floor in force is not below the last void view.
    pub(super) fn floor_over_void_views(&self, floor: ViewNumber) -> ViewNumber {
        self.void_views.as_ref().map_or(floor, |gate| floor.max(gate.range().to))
    }

    /// Whether the floor in force is below the last void view, which no start
    /// leaves behind.
    pub fn floor_is_below_void_views(&self) -> bool {
        matches!(self.vote_floor(), VoteFloor::At(floor) if self.floor_over_void_views(*floor) > *floor)
    }
}
