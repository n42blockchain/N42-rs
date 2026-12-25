// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--consensus.void-views` on the roads of the node
//! ([`n42_h2_consensus::protocol::void_views`]): messages before their check,
//! headers and blocks on every road, and the peers whose answers it refuses.

use std::collections::{HashMap, HashSet};
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use n42_h2_consensus::{header_view, VoidGate};
use n42_h2_execution::ExecutionLayer;
use tracing::{debug, warn};

use super::{H2Service, Header, PeerId, ServiceEvent};
use crate::void_views::{header_qc, void_view_of_header};

/// For how long a peer whose answer was refused is not asked for blocks, and
/// its height is nobody's aim. It pays nothing else.
pub(super) const SET_ASIDE_FOR: Duration = Duration::from_secs(300);

/// The refused block hashes remembered.
const REMEMBERED: usize = 4096;

/// How many certificates of messages on the block before the range that hold as
/// no commit are looked at in a minute. One in a header is always looked at.
pub(super) const TRIES_A_MINUTE: u32 = 16;

/// The fatal reason of a range that does not go with the chain.
pub const VOID_VIEWS_WRONG: &str = "void_views_wrong";

/// What the node keeps of it.
pub(super) struct VoidRoads {
    pub(super) gate: Arc<VoidGate>,
    /// Refused blocks: their children are refused by the parent's hash.
    blocks: RefCell<HashSet<B256>>,
    /// The chain shows another block or view than the setting.
    pub(super) wrong: RefCell<Option<String>>,
    /// The peers set aside, and until when.
    aside: HashMap<PeerId, Instant>,
    counted: u64,
    /// The view of the commit certificate on the block before the range was
    /// compared with the setting.
    pub(super) head_checked: Cell<bool>,
    /// The start found another block, that nothing certifies, at the height of
    /// the one before the range, and that one was not imported since.
    left_proposal: Cell<bool>,
    /// Since when, and how many certificates of messages on that block did not
    /// hold as commits.
    in_vain: Cell<(Option<Instant>, u32)>,
}

impl VoidRoads {
    pub(super) fn new(gate: Arc<VoidGate>, head_checked: bool, left_proposal: bool) -> Self {
        Self { gate, blocks: RefCell::default(), wrong: RefCell::default(), aside: HashMap::new(), counted: 0, head_checked: Cell::new(head_checked), in_vain: Cell::default(), left_proposal: Cell::new(left_proposal) }
    }
}

impl<E: ExecutionLayer> H2Service<E> {
    /// Why `header` is refused by the range, on whatever road it came: its own
    /// view, the certificate in it, a parent that was refused, or another block
    /// in the place of the last one before the range.
    pub(super) fn void_header_refusal(&self, header: &Header) -> Option<String> {
        let void = self.void.as_ref()?;
        let range = void.gate.range();
        let own_view = header_view(header).unwrap_or(0);
        let refuse = |view: u64, reason: String| {
            void.gate.refuse(Some(view));
            let mut blocks = void.blocks.borrow_mut();
            if blocks.len() >= REMEMBERED {
                blocks.clear();
            }
            blocks.insert(header.hash_slow());
            Some(reason)
        };
        if header.number == range.number {
            let hash = header.hash_slow();
            if hash != range.hash {
                return refuse(own_view, format!("void views: block {} is {:#x} on this chain, not {hash:#x}", range.number, range.hash));
            }
            if own_view > range.after {
                self.void_views_are_wrong(format!(
                    "block {}:{hash:#x} is of view {own_view}, above view {}, the last that counts by --consensus.void-views",
                    range.number, range.after
                ));
                return Some("void views: the setting does not go with this block".to_owned());
            }
        }
        if let Some(qc) = header_qc(header)
            && self.shows_a_wrong_last_view(&qc)
        {
            return Some("void views: the setting does not go with the certificate on its block".to_owned());
        }
        if let Some(view) = void_view_of_header(range, header) {
            return refuse(view, format!("void views: a block or a certificate of view {view}"));
        }
        if header.number == range.number + 1 && header.parent_hash != range.hash {
            return refuse(own_view, format!("void views: block {} does not follow {:#x}", header.number, range.hash));
        }
        if void.blocks.borrow().contains(&header.parent_hash) {
            return refuse(own_view, format!("void views: built on the refused block {:#x}", header.parent_hash));
        }
        None
    }

    /// Whether `qc` is a commit of the block before the range in another view than
    /// the setting's last one that counts: then the setting is wrong and the run
    /// ends. It is asked of every commit certificate that comes, until one of
    /// the right view was seen: the start may have had none to compare
    /// (`head_checked`). After that a second one is only refused, or left alone.
    pub(super) fn shows_a_wrong_last_view(&self, qc: &n42_h2_wire::h2_wire::H2QuorumCertificate) -> bool {
        let Some(void) = &self.void else { return false };
        let range = void.gate.range();
        // Above the range nothing is said of it.
        if void.head_checked.get() || qc.block_hash != range.hash || qc.view > range.to || !self.is_a_commit(qc) {
            return false;
        }
        if qc.view == range.after {
            void.head_checked.set(true);
            return false;
        }
        self.void_views_are_wrong(format!(
            "the commit certificate on block {}:{:#x} is of view {}, not {} as --consensus.void-views says",
            range.number, range.hash, qc.view, range.after
        ));
        true
    }

    /// Whether `qc` holds as a commit of its view, asked past the range.
    fn is_a_commit(&self, qc: &n42_h2_wire::h2_wire::H2QuorumCertificate) -> bool {
        let Some(set) = self.engine.epoch_manager().known_validator_set_for_view(qc.view) else { return false };
        n42_h2_consensus::wire_bridge::qc_to_engine(qc, set.len() as usize, "header QC").is_ok_and(|qc| {
            n42_h2_consensus::verify_commit_qc_with_profile(&qc, set, &B256::ZERO, self.engine.signing_profile()).is_ok()
        })
    }

    /// [`Self::shows_a_wrong_last_view`] for what anybody can send without being
    /// asked: at most [`TRIES_A_MINUTE`] that come to nothing.
    pub(super) fn sent_a_wrong_last_view(&self, qc: &n42_h2_wire::h2_wire::H2QuorumCertificate) -> bool {
        let Some(void) = &self.void else { return false };
        if void.head_checked.get() || qc.block_hash != void.gate.range().hash || qc.view > void.gate.range().to {
            return false;
        }
        let now = Instant::now();
        let (since, tries) = match void.in_vain.get() {
            (Some(since), tries) if now.duration_since(since) < Duration::from_secs(60) => (since, tries),
            _ => (now, 0),
        };
        if tries >= TRIES_A_MINUTE {
            return false;
        }
        let wrong = self.shows_a_wrong_last_view(qc);
        if !wrong && !void.head_checked.get() {
            void.in_vain.set((Some(since), tries + 1));
        }
        wrong
    }

    /// The height a pull has to start at while a left proposal stands in the
    /// place of the block before the range: until that one is imported.
    pub(super) fn left_proposal_from(&self) -> Option<u64> {
        let void = self.void.as_ref().filter(|void| void.left_proposal.get())?;
        let range = void.gate.range();
        if self.imported.contains(&range.hash) {
            void.left_proposal.set(false);
            return None;
        }
        Some(range.number)
    }

    /// The certificate in a peer's `view_cert/1` answer or view report.
    pub(super) fn look_at_answered_certificate(&self, cert: Option<n42_h2_wire::view_report::ViewReportCert>) {
        if let Some(cert) = cert
            && let Some(qc) = crate::void_views::certificate_of_answer(&cert)
        {
            self.sent_a_wrong_last_view(qc);
        }
    }

    fn void_views_are_wrong(&self, detail: String) {
        if let Some(void) = &self.void {
            void.wrong.borrow_mut().get_or_insert(detail);
        }
    }

    /// Whether `hash` was refused: nobody is asked for it.
    pub(super) fn is_void_block(&self, hash: &B256) -> bool {
        self.void.as_ref().is_some_and(|void| void.blocks.borrow().contains(hash))
    }

    /// Asks `peer` for the body of `hash`: the one way out of this node, so that
    /// no road asks for a refused block.
    pub(super) fn request_body(&mut self, peer: PeerId, hash: B256) {
        if !self.is_void_block(&hash) {
            self.transport.request_block(peer, hash);
        }
    }

    /// Whether a message, or the TC beside it, is refused. Before anything of it
    /// is checked, and no word on who sent it.
    pub(super) fn refuses_wire_message(
        &self,
        message: &n42_h2_wire::h2_wire::H2Message,
        high_tc: Option<&n42_h2_wire::h2_wire::H2TimeoutCertificate>,
    ) -> bool {
        self.void.as_ref().is_some_and(|void| {
            let certificates = crate::void_views::certificates_of_wire(message, high_tc);
            if certificates.into_iter().any(|qc| self.sent_a_wrong_last_view(qc)) {
                return true;
            }
            let view = crate::void_views::void_view_of_wire(void.gate.range(), message, high_tc);
            void.gate.refuse(view).is_some()
        })
    }

    /// Whose bytes are looked at from now on, for the line.
    pub(super) fn void_source(&self, peer: Option<PeerId>) {
        if let Some(void) = &self.void {
            void.gate.from_now(peer.map(|peer| peer.to_string()));
        }
    }

    /// `peer` answered with what the range refuses: for a while it has nothing
    /// this node wants. It stays connected and is not charged.
    pub(super) fn set_peer_aside(&mut self, peer: PeerId) {
        if let Some(void) = self.void.as_mut() {
            debug!(target: "n42.h2.node", %peer, "void views: this peer's blocks are refused; others are asked");
            let now = Instant::now();
            void.aside.retain(|_, until| now < *until);
            void.aside.insert(peer, now + SET_ASIDE_FOR);
        }
    }

    /// Whether `peer` is set aside.
    pub(super) fn is_set_aside(&self, peer: &PeerId) -> bool {
        self.void.as_ref().and_then(|void| void.aside.get(peer)).is_some_and(|until| Instant::now() < *until)
    }

    /// A pulled block the range refuses: the pull goes on with the other peers
    /// when it is pipelined (`true`), else it ends, and the next begins at once.
    pub(super) fn pulled_void_block(&mut self, peer: PeerId, events: &mut Vec<ServiceEvent>) -> bool {
        self.set_peer_aside(peer);
        if self.catch_up.as_ref().is_some_and(|c| c.sched.is_some()) {
            return true;
        }
        self.finish_catch_up(events, false);
        self.catch_up_retry_after = None;
        false
    }

    /// The line, the counter, and the end when the setting is wrong.
    pub(super) fn report_void_views(&mut self) {
        let Some(void) = self.void.as_mut() else { return };
        let refused = void.gate.refused();
        if refused > void.counted {
            metrics::counter!(crate::ops::METRIC_VOID_VIEWS_REFUSED_TOTAL).increment(refused - void.counted);
            void.counted = refused;
            if let Some(line) = void.gate.due_warning(Instant::now()) {
                warn!(target: "n42.h2.node", "{line}");
            }
        }
        if let Some(detail) = void.wrong.get_mut().take() {
            self.fatal.get_or_insert((VOID_VIEWS_WRONG, detail));
        }
    }
}
