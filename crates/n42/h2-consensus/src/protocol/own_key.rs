// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Messages of this member's own key that its record does not hold.
//!
//! Every signature is on record before it leaves, so a message of the own key
//! in a view above the highest one on record was signed somewhere else. The
//! member then waits for a commit above that view before it signs again
//! ([`OwnKeyState::Waits`]), whatever floor or lock it had: written first, so a
//! restart waits too. While it waits, whatever it waits for, a further message
//! only raises that view. After it has come back the next one is judged by what
//! was counted before ([`OwnKeyRecord::counted`]). With a counted one it shows
//! another signer and not a lost record: the member halts
//! ([`OwnKeyState::SecondSigner`]). Without one it waits again, and that is the
//! counted one. Heard while the member signed, or above a given or a handed
//! floor, a message is counted. Heard under a collected floor it is not: it is
//! of the life before the loss. When people have looked at a halt and let the
//! member start again it waits first, above the highest view heard, and its halt
//! stays counted.
//!
//! A proposal, a vote or a commit vote of a view on record that names another
//! block than the one signed here is a second signature of that view: a halt
//! that no start ends ([`OwnKeyState::DoubleSigned`]), at any time: also while the
//! member waits, whatever for, and after a halt for a second signer. A Timeout and a NewView may
//! honestly go out twice with different certificates: only their view counts.
//! The kinds looked at are those written before they leave: a proposal and a
//! vote with their view, a Timeout with both marks, a NewView with the view
//! entered. A view report is on no record and shows nothing. Where nothing is on record for a view
//! and kind (after a restart, or in a new directory) an old message of the key
//! says nothing new.
//!
//! On record is every view up to the highest one signed in, by the marks of votes,
//! commit votes, own proposals and seals, and Timeouts, up to the last one heard,
//! and up to the floor in force. A view that was only entered is on record for a
//! NewView alone, which has no mark of its own ([`OnRecord`]). Under a floor that
//! was collected from view reports every view entered, and every one up to the
//! last commit, is on record for all kinds. A member that signs waits above all of
//! these. While it abstains under
//! a floor, a view on record is one signed in, or not above the floor. While it has
//! no floor yet its earlier life is all it can hear of: such a message raises the
//! least floor, on the disk too, and is not counted.
//!
//! A handover file names how far the key had signed when its member left the old
//! directory ([`HandedRange`]). The floor in force when the handed lock's block ends
//! the wait is higher, and in the views between the two this directory casts no vote
//! and seals no block. That floor stays the upper end, whatever a later one is; until
//! then there is none, and a wait that a commit ends leaves no such views, since the
//! lock is above the floor then. So for a member that was
//! started with one a message counts from above the named view on, not from above
//! the floor. While it waits, that message turns the wait for the handed lock's
//! block into one for a commit above the floor and the message. After the return a
//! proposal, a vote or a commit vote from between the two is no old message: it is
//! judged like one above everything on record, and the commit then has to be above
//! that. A Timeout or a NewView may be this member's own there, since no floor bars
//! them: a Timeout counts above the highest view signed in, a NewView above the view
//! entered. This ends with the
//! first message that is counted ([`OwnKeyRecord::counted`], in the same write): the
//! commit that the member then waits for brings a lock above the floor, so what
//! comes from between the two later on is old, and the floor counts like any other.
//! What the record names already is no new message.
//!
//! A member that is halted for another reason and only follows signs nothing. What
//! was on record when it halted is what a message has to be above then: the views
//! it follows through since show no signature of its own. The first one above
//! that is counted, a further one raises the view, and the wait begins when the
//! halt is over ([`ConsensusEngine::listen_while_halted`]).
//!
//! Only a message whose signature and certificates hold gets here, and only one
//! of a chain with H2-v4 signatures, which name the chain, is looked at. An observer,
//! which signs nothing, does not look.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use alloy_primitives::{Bytes, B256};
use bitvec::order::Msb0;
use bitvec::slice::BitSlice;
use n42_h2_primitives::bls::BlsSignature;
use n42_h2_primitives::consensus::{ConsensusMessage, QuorumCertificate, TimeoutCertificate, ViewNumber};
use n42_h2_wire::h2_v4::encode_envelope;
use serde::{Deserialize, Serialize};

use super::message_check::MessageCheck;
use super::quorum::ConsensusSigningProfile;
use super::state_machine::ConsensusEngine;
use super::vote_floor::VoteFloor;

/// How many own signatures are kept to compare with, the latest ones.
const KEPT_SIGNATURES: usize = 4096;
/// How many heard messages a record names, the latest ones.
const KEPT_MESSAGES: usize = 16;
/// How often a waiting member says that it has heard its key again.
const SAY_EVERY: Duration = Duration::from_secs(60);

/// What the line of a halt on messages of the own key begins with, at the halt
/// and at a start that shows it.
pub const LINE_OWN_KEY_HALT: &str = "OWN KEY HALT";

/// The line of a signature this key gave, once its record is on the disk. The
/// text is common to all clients and stands in the message, free of what a
/// log format does to fields.
pub fn log_own_signature(kind: &str, view: ViewNumber, block: Option<B256>) {
    let block = block.map_or_else(|| "none".to_owned(), |hash| hash.to_string());
    tracing::info!(target: "n42::cl::signature", "own signature kind={kind} view={view} block={block}");
}

/// The kind of a signed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnKind {
    /// A proposal.
    Proposal,
    /// A Round 1 vote.
    Vote,
    /// A Round 2 vote.
    CommitVote,
    /// A Timeout.
    Timeout,
    /// A NewView.
    NewView,
}

/// A message under this member's key: what is on record of one signed here, and
/// all of one that was heard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnMessage {
    /// Its kind.
    pub kind: OwnKind,
    /// Its view.
    pub view: ViewNumber,
    /// The block it names, if its kind names one.
    pub block_hash: Option<B256>,
    /// The message as it is sent, of one that was heard.
    pub message: Option<Bytes>,
}

/// What a member does about its key's messages from elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnKeyState {
    /// It waits for a commit above [`OwnKeyRecord::view`].
    Waits,
    /// That commit came, and it signs again.
    CameBack,
    /// It heard one after it had come back, and one was counted before: it signs
    /// nothing until people have looked, and waits then.
    SecondSigner,
    /// Its key has signed two blocks of one view: it signs nothing more.
    DoubleSigned,
}

impl OwnKeyState {
    /// Whether the member has halted.
    pub const fn is_halt(self) -> bool {
        matches!(self, Self::SecondSigner | Self::DoubleSigned)
    }
}

/// The record of it, kept beside the vote log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnKeyRecord {
    /// What the member does.
    pub state: OwnKeyState,
    /// The highest view heard that the vote record did not hold, or what was on
    /// record where that is higher: the commit has to be above it.
    pub view: ViewNumber,
    /// One of the messages was counted, or a halt was: after the member has come
    /// back the next message halts it.
    pub counted: bool,
    /// The messages. For two of one view and kind the first is the one signed
    /// here.
    pub messages: Vec<OwnMessage>,
    /// While the member waited a message was lost unchecked. Beside a collected
    /// floor no operator's floor ends such a wait, only one collected since. A
    /// record without the field does not say, and is taken for a loss.
    #[serde(default = "not_said")]
    pub floor_lost: bool,
}

const fn not_said() -> bool {
    true
}

/// A floor that a lost message has barred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarredFloor {
    /// The floor.
    pub floor: ViewNumber,
    /// It was given, or handed over with a lock, and not collected.
    pub given: bool,
}

/// What the start with a handover file was given: views in which this key signs
/// no vote and no proposal here, and signed nothing before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandedRange {
    /// The highest view that the old directory names, one only entered included.
    pub signed_up_to: ViewNumber,
    /// The floor in force when the block of the handed lock ended the wait, `None`
    /// before that.
    pub up_to: Option<ViewNumber>,
}

impl HandedRange {
    fn holds(&self, view: ViewNumber) -> bool {
        self.signed_up_to < view && self.up_to.is_none_or(|up_to| view <= up_to)
    }
}

/// What a member that signs, or signed until it was halted, has on record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnRecord {
    /// The highest view signed in or heard of, or the floor in force where that is
    /// higher.
    pub signed: ViewNumber,
    /// The highest view, one that was only entered included.
    pub entered: ViewNumber,
}

impl OnRecord {
    /// The view above which a message of `kind` is news.
    pub const fn covers(&self, kind: OwnKind) -> ViewNumber {
        match kind {
            OwnKind::NewView => self.entered,
            OwnKind::Proposal | OwnKind::Vote | OwnKind::CommitVote | OwnKind::Timeout => self.signed,
        }
    }
}

/// The engine's part.
#[derive(Debug, Default)]
pub(super) struct OwnKey {
    /// Whether this node looks at all: a validator with a store does.
    watched: bool,
    record: Option<OwnKeyRecord>,
    /// The vote log does not have `record` yet.
    unwritten: bool,
    /// A floor that is barred: what counts is still what is above it.
    barred_floor: Option<BarredFloor>,
    /// A message was lost unchecked in this abstention, and no floor was collected
    /// since.
    lost: bool,
    /// The views of the start with a handover file, over every later start.
    handed: Option<HandedRange>,
    /// What was on record when a member that signed was halted, or `None`.
    halted_from: Option<OnRecord>,
    /// The last floor that came from view reports, with the commit above it.
    collected: Option<ViewNumber>,
    /// What this process signed, by view and kind.
    signed: BTreeMap<(ViewNumber, OwnKind), B256>,
    /// The least floor by what was heard without a floor, and the one of it that
    /// the vote log has.
    least: (ViewNumber, ViewNumber),
    /// An old message was named in the log.
    said_old: bool,
    /// When a waiting member last named a message in the log.
    said_waiting: Option<Instant>,
    #[cfg(test)]
    lines: usize,
    #[cfg(test)]
    seen: usize,
}

impl OwnKey {
    fn has_halted(&self) -> bool {
        self.record.as_ref().is_some_and(|record| record.state.is_halt())
    }

    /// The views of the start with a handover file, until a message was counted.
    fn handed(&self) -> Option<HandedRange> {
        self.handed.filter(|_| !self.record.as_ref().is_some_and(|record| record.counted))
    }

    /// Whether the record names this message already.
    fn names(&self, kind: OwnKind, view: ViewNumber, block_hash: Option<B256>) -> bool {
        let same = |heard: &OwnMessage| (heard.kind, heard.view, heard.block_hash) == (kind, view, block_hash);
        self.record.as_ref().is_some_and(|record| record.messages.iter().any(same))
    }

    /// The highest view that a member waiting under `floor`, given or handed,
    /// hears nothing new in.
    fn covered_by(&self, floor: ViewNumber) -> ViewNumber {
        self.handed().map_or(floor, |handed| handed.signed_up_to)
    }
}

/// A certificate that lists this member's key: as what the key signed, the view,
/// and the block if it names one.
type OwnCertificate = (OwnKind, ViewNumber, Option<B256>);

const fn signer_of(message: &ConsensusMessage) -> Option<u32> {
    match message {
        ConsensusMessage::Proposal(m) => Some(m.proposer),
        ConsensusMessage::Vote(m) => Some(m.voter),
        ConsensusMessage::CommitVote(m) => Some(m.voter),
        ConsensusMessage::Timeout(m) => Some(m.sender),
        ConsensusMessage::NewView(m) => Some(m.leader),
        ConsensusMessage::PrepareQC(_) | ConsensusMessage::Decide(_) => None,
    }
}

fn parts(message: &ConsensusMessage) -> Option<(OwnKind, ViewNumber, Option<B256>, &BlsSignature)> {
    Some(match message {
        ConsensusMessage::Proposal(m) => (OwnKind::Proposal, m.view, Some(m.block_hash), &m.signature),
        ConsensusMessage::Vote(m) => (OwnKind::Vote, m.view, Some(m.block_hash), &m.signature),
        ConsensusMessage::CommitVote(m) => (OwnKind::CommitVote, m.view, Some(m.block_hash), &m.signature),
        ConsensusMessage::Timeout(m) => (OwnKind::Timeout, m.view, None, &m.signature),
        ConsensusMessage::NewView(m) => (OwnKind::NewView, m.view, None, &m.signature),
        ConsensusMessage::PrepareQC(_) | ConsensusMessage::Decide(_) => return None,
    })
}

impl ConsensusEngine {
    /// Has this node look at messages of its own key from now on, with the
    /// record an earlier start left and the barred floor on its disk. For a
    /// validator that keeps a store, before its floor is set.
    pub fn watch_own_key(&mut self, record: Option<OwnKeyRecord>, barred_floor: Option<BarredFloor>) {
        if let Some(record) = record.as_ref().filter(|record| record.state == OwnKeyState::Waits) {
            self.entry.own_voted_view = self.entry.own_voted_view.max(record.view);
            self.note_shown_view(record.view);
        }
        let own = &mut self.entry.own_key;
        (own.watched, own.record, own.barred_floor) = (true, record, barred_floor);
    }

    /// Tells this node which views the start with a handover file left without a
    /// signature. Beside [`Self::watch_own_key`], at every start of the directory.
    pub const fn note_handed_range(&mut self, handed: HandedRange) {
        self.entry.own_key.handed = Some(handed);
    }

    /// Tells this node that the floor its record holds came from view reports.
    /// Beside [`Self::watch_own_key`], at every start of the directory.
    pub const fn note_floor_from_reports(&mut self, floor: ViewNumber) {
        self.entry.own_key.collected = Some(floor);
    }

    /// Whether the floor in force came from view reports. One that an operator has
    /// raised since did not.
    pub(super) fn floor_is_from_reports(&self) -> bool {
        matches!(*self.vote_floor(), VoteFloor::At(floor) if self.entry.own_key.collected == Some(floor))
    }

    /// Goes on looking at messages of its own key while this member is halted and
    /// only follows. A message then has to be above `base`, or above what is on
    /// record now where none is given and the member signed until now; one that
    /// waits or abstains goes on by its floor. The first call decides.
    pub fn listen_while_halted(&mut self, base: Option<OnRecord>) {
        let base = base.or_else(|| self.on_record_while_signing());
        let own = &mut self.entry.own_key;
        own.halted_from = own.halted_from.or(base);
    }

    /// The highest view signed in, or heard of and on record.
    fn signed_on_record(&self) -> ViewNumber {
        let heard = self.entry.own_key.record.as_ref().map_or(0, |record| record.view);
        self.round_state.last_voted_view().max(self.round_state.last_commit_voted_view()).max(heard)
    }

    /// The highest view on record, one that was only entered included.
    fn entered_on_record(&self) -> ViewNumber {
        self.signed_on_record().max(self.current_view()).max(self.journalled_enter()).max(self.last_committed_qc().view)
    }

    /// What a member that signs has on record; `None` for one that does not sign.
    fn on_record_while_signing(&self) -> Option<OnRecord> {
        let floor = match *self.vote_floor() {
            VoteFloor::Off => 0,
            VoteFloor::At(floor) => floor,
            VoteFloor::Abstaining | VoteFloor::Collected(_) | VoteFloor::Given(_) | VoteFloor::Handed(_) => return None,
        };
        let entered = self.entered_on_record().max(floor);
        let signed = if self.floor_is_from_reports() { entered } else { self.signed_on_record().max(floor) };
        Some(OnRecord { signed, entered })
    }

    /// The record of the own key's messages from elsewhere.
    pub const fn own_key_record(&self) -> Option<&OwnKeyRecord> {
        self.entry.own_key.record.as_ref()
    }

    /// The view that a commit has to be above because of such a message.
    pub(super) fn own_key_waits(&self) -> Option<ViewNumber> {
        self.entry.own_key.record.as_ref().filter(|record| record.state == OwnKeyState::Waits).map(|record| record.view)
    }

    /// Whether this member has halted on messages of its own key.
    pub(super) fn own_key_has_halted(&self) -> bool {
        self.entry.own_key.has_halted()
    }

    /// Whether no abstention may end now: this member has stopped, or what it
    /// heard is not on the disk yet.
    pub(super) fn own_key_bars_the_end(&self) -> bool {
        self.entry.own_key.unwritten || self.entry.own_key.has_halted()
    }

    /// Whether a floor is barred and no operator's one takes its place here: one
    /// that was given, or a collected one beside a message that is waited for.
    pub fn takes_no_floor_here(&self) -> bool {
        let own = &self.entry.own_key;
        let lost = own.record.as_ref().is_some_and(|record| record.state == OwnKeyState::Waits && record.floor_lost);
        matches!(self.vote_floor(), VoteFloor::Abstaining) && (lost || own.barred_floor.is_some_and(|barred| barred.given))
    }

    #[cfg(test)]
    pub(super) const fn own_messages_seen(&self) -> usize {
        self.entry.own_key.seen
    }

    #[cfg(test)]
    pub(super) const fn own_key_lines(&self) -> usize {
        self.entry.own_key.lines
    }

    pub(super) fn note_barred_floor(&mut self, barred: BarredFloor) {
        let own = &mut self.entry.own_key;
        own.barred_floor = Some(barred);
    }

    /// A message was lost unchecked: that is kept beside a message of the own key
    /// that this member waits above, whatever floor it has, and for one that it
    /// hears later.
    pub(super) fn note_loss(&mut self) {
        let abstains = self.vote_floor().is_abstaining();
        let own = &mut self.entry.own_key;
        own.lost |= abstains;
        if let Some(record) = own.record.as_mut().filter(|record| abstains && record.state == OwnKeyState::Waits && !record.floor_lost) {
            record.floor_lost = true;
            own.unwritten = true;
            self.record_own_key();
        }
    }

    /// A floor was collected, and is on the disk, after what was lost: the loss
    /// is over. A run without an end keeps it.
    pub(super) fn end_loss(&mut self) {
        if self.entry.held {
            return;
        }
        let own = &mut self.entry.own_key;
        (own.barred_floor, own.lost) = (None, false);
        if let Some(record) = own.record.as_mut().filter(|record| record.floor_lost) {
            record.floor_lost = false;
            own.unwritten = true;
            self.record_own_key();
        }
    }

    /// An abstention ended with `floor`: that is the upper end of the views of a
    /// handover file where its lock ended the wait, `by_lock`. A commit that ends
    /// the first one leaves no such views.
    pub(super) fn note_end_of_the_wait(&mut self, floor: ViewNumber, by_lock: bool) {
        let own = &mut self.entry.own_key;
        own.lost = false;
        own.handed = own.handed.and_then(|handed| match handed.up_to {
            _ if by_lock => Some(HandedRange { up_to: Some(floor), ..handed }),
            Some(_) => Some(handed),
            None => None,
        });
    }

    /// Logs a signature given here and keeps its block, to compare with what
    /// comes back.
    pub(super) fn note_own_signature(&mut self, kind: OwnKind, view: ViewNumber, block_hash: B256) {
        let name = match kind {
            OwnKind::Proposal => "proposal",
            OwnKind::Vote => "vote",
            OwnKind::CommitVote => "commit_vote",
            OwnKind::Timeout => "timeout",
            OwnKind::NewView => "new_view",
        };
        log_own_signature(name, view, Some(block_hash));
        let own = &mut self.entry.own_key;
        if !own.watched {
            return;
        }
        own.signed.insert((view, kind), block_hash);
        while own.signed.len() > KEPT_SIGNATURES {
            own.signed.pop_first();
        }
    }

    /// The highest view in which a message of this key is no news to a member
    /// that waits under a floor given by an operator, or handed over; `None` for
    /// any other member.
    pub fn own_message_counts_above(&self) -> Option<ViewNumber> {
        let (VoteFloor::Given(floor) | VoteFloor::Handed(floor)) = *self.vote_floor() else { return None };
        let own = &self.entry.own_key;
        own.watched.then(|| self.signed_on_record().max(own.covered_by(floor)))
    }

    /// The same for a member that a halt keeps from signing while the floor given to
    /// it is out of force: what is above this bars that floor when it is lost.
    pub fn own_message_bars_above(&self) -> Option<ViewNumber> {
        let own = &self.entry.own_key;
        let barred = own.barred_floor.filter(|barred| barred.given && matches!(self.vote_floor(), VoteFloor::Abstaining))?;
        own.watched.then(|| self.signed_on_record().max(own.covered_by(barred.floor)))
    }

    /// Whether the index `sender` in `view` may be this member's key: it is its
    /// own one, and no set known here gives it to another key in that view.
    pub fn may_be_own_key(&self, sender: u32, view: ViewNumber) -> bool {
        let known = self.epoch_manager.known_validator_set_for_view(view);
        sender == self.my_index && known.is_none_or(|set| set.get_public_key(sender).ok() == Some(&self.secret_key.public_key()))
    }

    /// The check of the sender's signature alone in a message that names this
    /// member ([`Self::may_be_own_key`]), under this member's key: whether the key
    /// signed it, whatever stands beside the signature.
    pub fn own_signature_check(&self, message: &ConsensusMessage) -> Option<MessageCheck> {
        let (_, view, _, signature) = parts(message)?;
        let names = signer_of(message).is_some_and(|sender| self.may_be_own_key(sender, view));
        if !names || !matches!(self.signing_profile, ConsensusSigningProfile::H2V4(_)) {
            return None;
        }
        let messages = self.signed_by_sender(message)?;
        Some(MessageCheck::of_signature(self.signing_profile, self.secret_key.public_key(), signature.clone(), messages))
    }

    /// Whether `signers` of a certificate of `view` list this member's key.
    fn lists_own_key(&self, view: ViewNumber, signers: &BitSlice<u8, Msb0>) -> bool {
        view > 0
            && signers.get(self.my_index as usize).is_some_and(|bit| *bit)
            && self.epoch_manager.known_validator_set_for_view(view).is_some()
            && self.may_be_own_key(self.my_index, view)
    }

    /// The certificates in `message`, and in `high_tc` beside it, that list this
    /// member's key. Nothing is verified here.
    fn own_certificates(&self, message: &ConsensusMessage, high_tc: Option<&TimeoutCertificate>) -> Vec<OwnCertificate> {
        let mut found = Vec::new();
        // Either round's: the lower kind.
        let mut quorum = |kind: OwnKind, qc: &QuorumCertificate| {
            if self.lists_own_key(qc.view, &qc.signers) {
                found.push((kind, qc.view, Some(qc.block_hash)));
            }
        };
        let mut timeouts: Vec<&TimeoutCertificate> = high_tc.into_iter().collect();
        match message {
            ConsensusMessage::Vote(_) | ConsensusMessage::CommitVote(_) => {}
            ConsensusMessage::Timeout(m) => quorum(OwnKind::Vote, &m.high_qc),
            ConsensusMessage::Proposal(m) => {
                quorum(OwnKind::Vote, &m.justify_qc);
                if let Some(qc) = &m.prepare_qc {
                    quorum(OwnKind::Vote, qc);
                }
            }
            ConsensusMessage::NewView(m) => timeouts.push(&m.timeout_cert),
            ConsensusMessage::PrepareQC(m) => quorum(OwnKind::Vote, &m.qc),
            ConsensusMessage::Decide(m) => quorum(OwnKind::CommitVote, &m.commit_qc),
        }
        for tc in &timeouts {
            quorum(OwnKind::Vote, &tc.high_qc);
        }
        found.extend(timeouts.iter().filter(|tc| self.lists_own_key(tc.view, &tc.signers)).map(|tc| (OwnKind::Timeout, tc.view, None)));
        found
    }

    /// Whether a certificate in `message`, or in `high_tc` beside it, lists this
    /// member's key in a view above `above`. Nothing is verified here.
    pub fn certificates_name_own_key_above(&self, message: &ConsensusMessage, high_tc: Option<&TimeoutCertificate>, above: ViewNumber) -> bool {
        self.own_certificates(message, high_tc).iter().any(|(_, view, _)| *view > above)
    }

    /// The view above which a message of this key, or a certificate that lists
    /// it, is news to a member that signs or that waits under an operator's
    /// floor; `None` for any other member.
    pub fn own_key_news_above(&self) -> Option<OnRecord> {
        if let Some(on_record) = self.on_record_while_signing() {
            return self.entry.own_key.watched.then_some(on_record);
        }
        self.own_message_counts_above().map(|above| OnRecord { signed: above, entered: above })
    }

    /// Takes the certificates in `message`, and `high_tc` beside it, which hold:
    /// one that lists this member's key counts like a message of the key.
    pub fn note_own_certificates(&mut self, message: &ConsensusMessage, high_tc: Option<&TimeoutCertificate>) {
        if self.entry.own_key.watched {
            for (kind, view, block_hash) in self.own_certificates(message, high_tc) {
                self.judge_own_certificate(kind, view, block_hash);
            }
        }
    }

    /// The same for a quorum certificate that came by another road.
    pub fn note_own_quorum(&mut self, qc: &QuorumCertificate) {
        if self.entry.own_key.watched && self.lists_own_key(qc.view, &qc.signers) {
            self.judge_own_certificate(OwnKind::Vote, qc.view, Some(qc.block_hash));
        }
    }

    /// The same for a timeout certificate, with the certificate in it.
    pub(super) fn note_own_timeouts(&mut self, tc: &TimeoutCertificate) {
        self.note_own_quorum(&tc.high_qc);
        if self.entry.own_key.watched && self.lists_own_key(tc.view, &tc.signers) {
            self.judge_own_certificate(OwnKind::Timeout, tc.view, None);
        }
    }

    fn judge_own_certificate(&mut self, kind: OwnKind, view: ViewNumber, block_hash: Option<B256>) {
        if self.entry.own_key.has_halted() || !matches!(self.signing_profile, ConsensusSigningProfile::H2V4(_)) {
            return;
        }
        self.judge_heard(kind, view, block_hash, None);
    }

    /// Whether the sender of `message` is this member's key, by the set of its
    /// view.
    pub(super) fn names_own_key(&self, message: &ConsensusMessage) -> bool {
        parts(message).is_some_and(|(_, view, _, _)| {
            signer_of(message).is_some_and(|sender| self.may_be_own_key(sender, view))
                && self.epoch_manager.known_validator_set_for_view(view).is_some()
        })
    }

    /// Takes a message whose signature by this key holds
    /// ([`Self::own_signature_check`]). The certificates in it are not looked at.
    pub fn note_own_message(&mut self, message: &ConsensusMessage) {
        self.judge_own_message(message);
    }

    /// Looks at `message`, which this key has signed.
    pub(super) fn judge_own_message(&mut self, message: &ConsensusMessage) {
        if signer_of(message) != Some(self.my_index) || !self.entry.own_key.watched {
            return;
        }
        // Nothing goes beyond this halt. Beside the other one, which people can
        // let go on, a second signature still counts.
        if self.entry.own_key.record.as_ref().is_some_and(|record| record.state == OwnKeyState::DoubleSigned) {
            return;
        }
        // Only these signatures name the chain they are for.
        if !matches!(self.signing_profile, ConsensusSigningProfile::H2V4(_)) {
            return;
        }
        #[cfg(test)]
        {
            self.entry.own_key.seen += 1;
        }
        let Some((kind, view, block_hash, signature)) = parts(message) else { return };
        // The index is the own one in the current set; the key decides.
        let key = self.secret_key.public_key();
        // A progress vote has the form of a vote and is none.
        if let (OwnKind::Vote, Some(block), true) = (kind, block_hash, self.vote_rules.progress_votes_allowed())
            && !self.signing_profile.verify_single(&key, &self.signing_profile.vote_message(view, block), signature)
        {
            return;
        }
        let handed = self.entry.own_key.handed().filter(|handed| handed.holds(view));
        if let Some(block) = block_hash
            && let Some(signed) = self.entry.own_key.signed.get(&(view, kind)).copied()
        {
            if signed != block {
                tracing::error!(target: "n42::cl::own_key", view, ?kind, here = %signed, heard = %block,
                    "{LINE_OWN_KEY_HALT}: this key has signed two blocks of one view; this member signs nothing more. Look for a second process or a copied directory");
                let here = OwnMessage { kind, view, block_hash: Some(signed), message: None };
                let heard = self.heard(message, kind, view, block_hash);
                self.halt_own_key(OwnKeyState::DoubleSigned, vec![here, heard]);
                return;
            }
            if handed.is_none() {
                return;
            }
        }
        if self.entry.own_key.has_halted() {
            return;
        }
        self.judge_heard(kind, view, block_hash, Some(message));
    }

    /// What it means that this key has signed in `view`: by `message`, or by a
    /// certificate that lists it.
    fn judge_heard(&mut self, kind: OwnKind, view: ViewNumber, block_hash: Option<B256>, message: Option<&ConsensusMessage>) {
        let handed = self.entry.own_key.handed().filter(|handed| handed.holds(view));
        // What was heard and is on record already is no news.
        let signed_in = self.signed_on_record();
        let signing = self.on_record_while_signing();
        let own = &self.entry.own_key;
        let halted_from = own.halted_from.filter(|_| matches!(self.vote_floor(), VoteFloor::Off | VoteFloor::At(_) | VoteFloor::Abstaining));
        // Whether the member signs, whether a message counts, and what is on
        // record.
        let (signs, counts, on_record) = match *self.vote_floor() {
            _ if halted_from.is_some() => (false, true, signed_in.max(halted_from.map_or(0, |base| base.covers(kind)))),
            VoteFloor::Off | VoteFloor::At(_) => (true, true, signing.map_or(0, |base| base.covers(kind))),
            VoteFloor::Given(floor) | VoteFloor::Handed(floor) => (false, true, signed_in.max(own.covered_by(floor))),
            VoteFloor::Collected(floor) => (false, false, signed_in.max(floor)),
            VoteFloor::Abstaining => match own.barred_floor {
                Some(barred) if barred.given => (false, true, signed_in.max(own.covered_by(barred.floor))),
                Some(barred) => (false, false, signed_in.max(barred.floor)),
                // Its earlier life is what such a member hears of.
                None => return self.raise_least_floor(kind, view, block_hash, message),
            },
        };
        // Between the views of a handover file nothing was signed before, and here
        // only what no floor bars.
        let own_here = match kind {
            OwnKind::Proposal | OwnKind::Vote | OwnKind::CommitVote => false,
            OwnKind::Timeout => view <= self.round_state.last_voted_view().max(self.round_state.last_commit_voted_view()),
            OwnKind::NewView => view <= self.entered_on_record(),
        };
        // All that a member has on record that signs, or signed when it was halted:
        // only a commit above that ends its wait.
        let all = halted_from.or(signing).map(|base| base.entered.max(signed_in));
        let between = handed.is_some()
            && !own_here
            && all.is_some()
            && !own.names(kind, view, block_hash);
        if view <= on_record && !between {
            if signs && block_hash.is_some() && !std::mem::replace(&mut self.entry.own_key.said_old, true) {
                tracing::warn!(target: "n42::cl::own_key", view, ?kind, on_record,
                    "an old message of this key, of a view that nothing is kept of here; named once");
            }
            return;
        }
        let heard = match message {
            Some(message) => self.heard(message, kind, view, block_hash),
            None => OwnMessage { kind, view, block_hash, message: None },
        };
        // The one place that decides between waiting and halting. A halted member
        // that had come back before is one that signed.
        let came_back = |record: &OwnKeyRecord| record.state == OwnKeyState::CameBack && halted_from.is_some();
        if self.entry.own_key.record.as_ref().is_some_and(|record| record.counted && (signs || came_back(record))) {
            tracing::error!(target: "n42::cl::own_key", view, ?kind, on_record,
                "{LINE_OWN_KEY_HALT}: this key has signed elsewhere again: there is a second signer, and this member signs nothing until people have \
                 looked. Look for a second process or a copied directory");
            return self.halt_own_key(OwnKeyState::SecondSigner, vec![heard]);
        }
        let above = view.max(all.unwrap_or(0));
        self.say_waiting(signs, counts, kind, view, above);
        self.wait_above(heard, above, counts);
    }

    /// Names a message that the member waits for now. One that waits already
    /// says it at a bounded rate.
    fn say_waiting(&mut self, signs: bool, counts: bool, kind: OwnKind, view: ViewNumber, above: ViewNumber) {
        let own = &mut self.entry.own_key;
        if !signs && own.said_waiting.is_some_and(|at| at.elapsed() < SAY_EVERY) {
            return;
        }
        own.said_waiting = Some(Instant::now());
        #[cfg(test)]
        {
            own.lines += 1;
        }
        if counts {
            tracing::error!(target: "n42::cl::own_key", view, ?kind,
                "this key has signed elsewhere; look for a second process or a copied directory: no wait shows that it has ended. Nothing is \
                 signed until a commit above view {above} is durable here");
        } else {
            tracing::warn!(target: "n42::cl::own_key", view, ?kind,
                "a message of this key from above the collected vote floor: nothing is signed until a commit above view {above} is durable here");
        }
    }

    /// Nothing is signed until a commit above `view`, because of `heard`. In force
    /// in memory at once, and on the disk before any end.
    fn wait_above(&mut self, heard: OwnMessage, view: ViewNumber, counts: bool) {
        self.note_shown_view(view);
        self.entry.own_voted_view = self.entry.own_voted_view.max(view);
        let raised = self.vote_floor().floor().map_or(view, |floor| floor.max(view));
        // The floor that is there stays in force as a least one. A handed lock
        // ends nothing any more: it is older than what was signed.
        *self.round_state.vote_floor_mut() = match self.vote_floor() {
            VoteFloor::Abstaining => VoteFloor::Abstaining,
            VoteFloor::Collected(_) => VoteFloor::Collected(raised),
            VoteFloor::Off | VoteFloor::At(_) | VoteFloor::Given(_) | VoteFloor::Handed(_) => VoteFloor::Given(raised),
        };
        self.write_own_key(OwnKeyState::Waits, view, counts, vec![heard]);
    }

    fn halt_own_key(&mut self, state: OwnKeyState, heard: Vec<OwnMessage>) {
        *self.round_state.vote_floor_mut() = VoteFloor::Abstaining;
        let view = heard.iter().map(|message| message.view).max().unwrap_or(0);
        self.write_own_key(state, view, true, heard);
    }

    /// `message` as evidence. One that has no wire form here is named by its
    /// parts alone.
    fn heard(&self, message: &ConsensusMessage, kind: OwnKind, view: ViewNumber, block_hash: Option<B256>) -> OwnMessage {
        let bytes = match self.signing_profile {
            ConsensusSigningProfile::H2V4(identity) => {
                crate::wire_bridge::to_wire(message, identity, B256::ZERO).ok().and_then(|envelope| encode_envelope(&envelope).ok())
            }
            ConsensusSigningProfile::Native | ConsensusSigningProfile::Gov5Legacy => None,
        };
        OwnMessage { kind, view, block_hash, message: bytes.map(Bytes::from) }
    }

    /// A message of an earlier life in `view`: no floor is below it, after a
    /// restart either.
    fn raise_least_floor(&mut self, kind: OwnKind, view: ViewNumber, block_hash: Option<B256>, message: Option<&ConsensusMessage>) {
        if view <= self.entry.own_key.least.0.max(self.entry.disk_view) {
            return;
        }
        self.entry.own_key.least.0 = view;
        self.note_shown_view(view);
        tracing::warn!(target: "n42::cl::own_key", view, "a message of this key from before the loss of its record: no vote floor is below that view");
        self.record_own_key();
        let heard = match message {
            Some(message) => self.heard(message, kind, view, block_hash),
            None => OwnMessage { kind, view, block_hash, message: None },
        };
        self.write_own_key(OwnKeyState::Waits, view, false, vec![heard]);
    }

    fn write_own_key(&mut self, state: OwnKeyState, view: ViewNumber, counts: bool, heard: Vec<OwnMessage>) {
        let own = &mut self.entry.own_key;
        let before = own.record.take();
        let view = before.as_ref().map_or(view, |record| record.view.max(view));
        let counted = counts || before.as_ref().is_some_and(|record| record.counted);
        let floor_lost = own.lost || before.as_ref().is_some_and(|record| record.state == OwnKeyState::Waits && record.floor_lost);
        let mut messages = before.map(|record| record.messages).unwrap_or_default();
        messages.extend(heard);
        messages.drain(..messages.len().saturating_sub(KEPT_MESSAGES));
        own.record = Some(OwnKeyRecord { state, view, counted, messages, floor_lost });
        own.unwritten = true;
        self.record_own_key();
    }

    /// Writes the record if that is still to be done: the node calls it again
    /// after a write that failed. The message that a wait is for comes after the least
    /// floor that it raised.
    pub(super) fn record_own_key(&mut self) {
        let without_a_floor = matches!(self.vote_floor(), VoteFloor::Abstaining);
        let own = &mut self.entry.own_key;
        if without_a_floor && own.barred_floor.is_none() && own.least.0 > own.least.1 {
            match self.vote_log.record_collected_floor(own.least.0) {
                Ok(()) => own.least.1 = own.least.0,
                Err(error) => {
                    tracing::warn!(target: "n42::cl::own_key", %error, "could not record the least vote floor; tried again");
                    return;
                }
            }
        }
        let Some(record) = own.record.as_ref().filter(|_| own.unwritten) else { return };
        match self.vote_log.record_own_key(record) {
            Ok(()) => own.unwritten = false,
            Err(error) => tracing::error!(target: "n42::cl::own_key", %error,
                "could not record a message of this key from elsewhere; nothing is signed, and it is tried again"),
        }
    }

    /// The commit above the view is durable and the floor that covers it is
    /// recorded: written before the member signs.
    pub(super) fn own_key_came_back(&mut self) -> crate::ConsensusResult<()> {
        if self.own_key_waits().is_none() {
            return Ok(());
        }
        let own = &mut self.entry.own_key;
        let Some(record) = own.record.as_ref() else { return Ok(()) };
        let back = OwnKeyRecord { state: OwnKeyState::CameBack, floor_lost: false, ..record.clone() };
        self.vote_log.record_own_key(&back)?;
        own.record = Some(back);
        Ok(())
    }
}
