// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Consensus gossip verify-before-forward (flood fix phase 2, release 1):
//! `RULING-flood-phase2-verify-before-forward-2026-12-18` sections 2-4 with
//! amendments 2 and 3. Off by default (`TransportConfig::gossip_vbf`); with
//! it off nothing here runs and the transport is what it was.
//!
//! Two halves:
//!
//! - [`GuardVerifier::check`]: the BLS work, run on the blocking pool, never
//!   on the service task (R1). It verifies one decoded consensus message
//!   against the validator set of its view and returns a [`Checked`]: its
//!   budget key `(kind, view, signer)` (section 3), its signing root, whether
//!   the signature verifies (section 2a), whether every carried certificate
//!   verifies (section 2b, one cache entry per certificate), and the rank of
//!   its highest carried certificate. A certificate-only message (PrepareQC,
//!   Decide, on both topics) counts as signed only when its certificate
//!   verifies for the set AND is bound to it: same view, same block hash,
//!   the domain of its type (amendment 2 A).
//! - [`ForwardState::decide`]: cheap bookkeeping on the transport, which
//!   turns a [`Checked`] into forward or not, and deliver or not:
//!   - at most two distinct roots per key are forwarded, and only verified
//!     copies take a root slot (section 3; amendment 2 A);
//!   - a copy of a root already forwarded is forwarded again only with a
//!     strictly higher carried certificate, at most twice (section 3;
//!     amendment 2 B); a copy received directly from the peer mapped to its
//!     signer, with a strictly higher certificate, is forwarded past the two
//!     (amendment 2 B, bounded by that peer's own-signed lane in
//!     [`crate::gossip_budget`]); without a mapping there is no exemption;
//!   - local delivery is never refused by these counters (section 4): every
//!     copy whose signature verifies is handed to the engine once per
//!     (key, root, carried certificate), a valid signature with an invalid
//!     certificate included; a forged signature is not handed on (the engine
//!     would refuse it, and handing it on is the R2 cost).
//!
//! Every check added here answers Ignore (amendment 2 D); the AM36 Reject
//! verdicts in [`crate::validate`] run first and are unchanged.
//!
//! Scoring (amendments 2 C and 3): rs runs gossipsub without peer scoring
//! unless the operator configures it ([`GossipScoring`]); a guard started
//! with scoring on and a non-zero behaviour penalty or a non-zero invalid
//! delivery weight on the consensus topics is refused at start
//! ([`check_guard_scoring`]). Nothing is zeroed for the operator.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{keccak256, B256};
use n42_h2_consensus::protocol::quorum::{
    verify_commit_qc_with_profile, verify_qc_domain_with_profile, verify_qc_with_profile, verify_tc_with_profile,
    ConsensusSigningProfile,
};
use n42_h2_consensus::wire_bridge::{qc_to_engine, tc_to_engine};
use n42_h2_consensus::ValidatorSet;
use n42_h2_primitives::bls::BlsSignature;
use n42_h2_wire::h2_wire::{H2Message, H2QuorumCertificate, H2TimeoutCertificate};

/// Counter: copies checked by the guard.
pub const METRIC_CHECKED_TOTAL: &str = "n42_gossip_vbf_checked_total";
/// Counter: copies forwarded (Accept), by reason.
pub const METRIC_FORWARDED_TOTAL: &str = "n42_gossip_vbf_forwarded_total";
/// Counter: copies not forwarded (Ignore), by reason.
pub const METRIC_NOT_FORWARDED_TOTAL: &str = "n42_gossip_vbf_not_forwarded_total";
/// Counter: copies handed to the engine.
pub const METRIC_DELIVERED_TOTAL: &str = "n42_gossip_vbf_delivered_total";
/// Counter: certificate checks answered from the cache.
pub const METRIC_CERT_CACHE_HIT_TOTAL: &str = "n42_gossip_vbf_cert_cache_hit_total";
/// Counter: copies handed to the engine that it verifies on its own task
/// (review R2).
pub const METRIC_ENGINE_CHECKS_TOTAL: &str = "n42_gossip_vbf_engine_checks_total";

/// Histogram: seconds from queueing to verdict for a forwardable copy
/// (review R1: the delay the guard adds before a forward).
pub const METRIC_RELAY_WAIT_SECONDS: &str = "n42_gossip_vbf_relay_wait_seconds";

/// Message ids remembered as handed to the engine.
const ENGINE_IDS_CAP: usize = 1 << 16;

/// Peers tracked in [`VbfStats::engine_checks_by_peer`].
const ENGINE_PEERS_CAP: usize = 4096;
/// Counter: far-ahead keys freed for another signer's (review M1).
pub const METRIC_FAR_EVICTED_TOTAL: &str = "n42_gossip_vbf_far_evicted_total";
/// Counter: checks that panicked (judged undecided, review L1).
pub const METRIC_CHECK_PANICKED_TOTAL: &str = "n42_gossip_vbf_check_panicked_total";
/// Counter: copies whose signature failed although they came directly from
/// the peer mapped to their signer: the guard and the engine may disagree
/// (review, decision 1); should stay 0.
pub const METRIC_UNVERIFIED_FROM_SIGNER_TOTAL: &str = "n42_gossip_vbf_unverified_from_signer_total";
/// Counter: verification jobs that waited for a worker (carried over, never
/// dropped).
pub const METRIC_QUEUED_TOTAL: &str = "n42_gossip_vbf_queued_total";

/// The signer index of a certificate-only message's key: it has no single
/// signer.
pub const CERT_ONLY_SIGNER: u32 = u32::MAX;

/// Re-forwards per (key, root) on a strictly higher certificate (section 3).
pub const MAX_REFORWARDS: u8 = 2;

/// Distinct roots forwarded per key (section 3).
pub const MAX_ROOTS: usize = 2;

/// Views below the latest commit view whose keys are still held.
pub const BEHIND_WINDOW: u64 = 64;

/// Views above the latest commit view that count as near; keys beyond it
/// share [`FAR_AHEAD_CAP`] (amendment 2 A: far-ahead state is bounded).
pub const AHEAD_WINDOW: u64 = 256;

/// Keys held for views beyond [`AHEAD_WINDOW`]. When full, a new far-ahead
/// key frees the lowest-view far-ahead key of the signer holding the most
/// (review M1): a Byzantine signer can hold the slots only while no one
/// else needs them, and a signer's newest views are the ones kept.
pub const FAR_AHEAD_CAP: usize = 4096;

/// Keys held in all.
pub const KEY_CAP: usize = 1 << 16;

/// (root, carried certificate) pairs remembered per key for the local
/// delivery dedup; past it every further copy is delivered (section 4: the
/// only bound on local delivery is the per-peer budget). Eight covers an
/// equivocation's two roots with the certificates an honest key carries;
/// at 64 bytes a pair, a key's memory is at most 512 bytes, about 47 MB
/// over [`KEY_CAP`] keys with the rest of the entry (review M3).
const DELIVERED_PER_KEY: usize = 8;

/// Certificate verdicts cached.
const CERT_CACHE_CAP: usize = 4096;

/// The message kinds that have a budget key. A progress vote (a `Vote`
/// whose signature is over the late-import message) is a kind of its own:
/// it is not a second root of the signer's vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GuardKind {
    /// A proposal (signer: the proposer).
    Proposal,
    /// A Round-1 vote.
    Vote,
    /// A progress vote (rs's late-import notice).
    ProgressVote,
    /// A Round-2 commit vote.
    CommitVote,
    /// A timeout (root = identity, view: no equivocation).
    Timeout,
    /// A NewView (root = identity, view).
    NewView,
    /// A PrepareQC message (certificate-only).
    PrepareQc,
    /// A Decide (certificate-only).
    Decide,
}

impl GuardKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Proposal => 1,
            Self::Vote => 2,
            Self::ProgressVote => 3,
            Self::CommitVote => 4,
            Self::Timeout => 5,
            Self::NewView => 6,
            Self::PrepareQc => 7,
            Self::Decide => 8,
        }
    }

    /// Whether the message's content is a certificate (amendment 2 A).
    pub const fn is_cert_only(self) -> bool {
        matches!(self, Self::PrepareQc | Self::Decide)
    }
}

/// The section-3 budget key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuardKey {
    /// The message kind.
    pub kind: GuardKind,
    /// The message's view.
    pub view: u64,
    /// The signer's index, [`CERT_ONLY_SIGNER`] for a certificate-only kind.
    pub signer: u32,
}

/// What the verifier found about one copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The budget key.
    pub key: GuardKey,
    /// The signing root: what the signer signed (for a certificate-only
    /// message, its view, block hash and domain).
    pub root: B256,
    /// Section 2a: the signature verifies against the set of the view; for
    /// a certificate-only message, its certificate verifies and is bound.
    pub signature_ok: bool,
    /// Section 2b: every carried certificate verifies.
    pub certs_ok: bool,
    /// 1 + the view of the highest carried certificate, 0 with none: the
    /// "strictly higher by view" order of sections 3 and 4.
    pub cert_rank: u64,
    /// The identity of the carried certificate(s), zero with none: the
    /// section-4 delivery dedup is per certificate, not per rank (two
    /// certificates of one view are two deliveries; review L3).
    pub cert_id: B256,
    /// Why a check failed, for the log.
    pub why: &'static str,
    /// The check could not be decided: the guard does not know the set of
    /// the view (coordinator ruling on the signature cases, row 2). Not
    /// forwarded, delivered; the engine decides.
    pub undecided: bool,
}

impl Checked {
    /// A check that could not be decided, with no key known: the forward
    /// state judges it [`Reason::Undecided`] before reading the key.
    pub fn undecided(why: &'static str) -> Self {
        Self {
            key: GuardKey { kind: GuardKind::Proposal, view: 0, signer: CERT_ONLY_SIGNER },
            root: B256::ZERO,
            signature_ok: false,
            certs_ok: false,
            cert_rank: 0,
            cert_id: B256::ZERO,
            why,
            undecided: true,
        }
    }
}

/// Which views the guard knows the validator set of. `None` in
/// [`VbfConfig`]: every view (Profile 1 runs the fixed genesis set, AM5).
#[derive(Clone)]
pub struct KnownViews(pub Arc<dyn Fn(u64) -> bool + Send + Sync>);

impl std::fmt::Debug for KnownViews {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KnownViews(..)")
    }
}

/// The cache of certificate verdicts (section 2b: "cache per certificate").
/// A verdict is a function of the certificate's bytes, the domain asked and
/// the set, so a hit can never differ from a fresh check.
#[derive(Debug, Default)]
struct CertCache {
    verdicts: HashMap<B256, bool>,
    order: VecDeque<B256>,
}

/// What the guard verifies with: the validator set of the views it judges
/// (Profile 1 runs a fixed set, AM5) and the engine's signing profile.
#[derive(Debug)]
pub struct GuardVerifier {
    set: Arc<ValidatorSet>,
    profile: ConsensusSigningProfile,
    known: Option<KnownViews>,
    cache: Mutex<CertCache>,
    /// Cache hits so far.
    pub cache_hits: AtomicU64,
}

/// Which domain a carried QC is checked in.
#[derive(Debug, Clone, Copy)]
enum QcAsk {
    /// A justify or high QC: Vote, then Commit (as the engine reads one).
    Any,
    /// The Vote domain only (a PrepareQC).
    Vote,
    /// The Commit domain only (a Decide).
    Commit,
}

impl GuardVerifier {
    /// A verifier for `set` under `profile`.
    pub fn new(set: Arc<ValidatorSet>, profile: ConsensusSigningProfile) -> Self {
        Self { set, profile, known: None, cache: Mutex::default(), cache_hits: AtomicU64::new(0) }
    }

    /// Restricts the guard to the views `known` names; a copy for another
    /// view is undecided ([`Checked::undecided`]).
    pub fn with_known_views(mut self, known: Option<KnownViews>) -> Self {
        self.known = known;
        self
    }

    fn cached(&self, key: B256, check: impl FnOnce() -> bool) -> bool {
        if let Some(verdict) = crate::gossip_budget::lock(&self.cache).verdicts.get(&key).copied() {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(METRIC_CERT_CACHE_HIT_TOTAL).increment(1);
            return verdict;
        }
        let verdict = check();
        let mut cache = crate::gossip_budget::lock(&self.cache);
        if cache.verdicts.insert(key, verdict).is_none() {
            cache.order.push_back(key);
            if cache.order.len() > CERT_CACHE_CAP
                && let Some(old) = cache.order.pop_front()
            {
                cache.verdicts.remove(&old);
            }
        }
        verdict
    }

    fn qc_ok(&self, qc: &H2QuorumCertificate, ask: QcAsk, changes_hash: B256) -> bool {
        let n = self.set.len() as usize;
        // The genesis QC carries no signature and proves nothing: allowed
        // only where the engine allows it (a justify or high QC).
        if qc.view == 0 {
            return matches!(ask, QcAsk::Any) && qc_to_engine(qc, n, "guard").is_ok_and(|qc| qc.view == 0);
        }
        let mut preimage = vec![b'Q', ask as u8];
        preimage.extend_from_slice(&qc.view.to_le_bytes());
        preimage.extend_from_slice(qc.block_hash.as_slice());
        preimage.extend_from_slice(changes_hash.as_slice());
        preimage.extend_from_slice(&(qc.aggregate_signature.len() as u32).to_le_bytes());
        preimage.extend_from_slice(&qc.aggregate_signature);
        preimage.extend_from_slice(&qc.signers_bitmap);
        self.cached(keccak256(&preimage), || {
            let Ok(engine) = qc_to_engine(qc, n, "guard") else { return false };
            match ask {
                QcAsk::Any => verify_qc_domain_with_profile(&engine, &self.set, &changes_hash, self.profile).is_ok(),
                QcAsk::Vote => verify_qc_with_profile(&engine, &self.set, self.profile).is_ok(),
                QcAsk::Commit => {
                    verify_commit_qc_with_profile(&engine, &self.set, &changes_hash, self.profile).is_ok()
                }
            }
        })
    }

    fn tc_ok(&self, tc: &H2TimeoutCertificate, changes_hash: B256) -> bool {
        let n = self.set.len() as usize;
        let mut preimage = vec![b'T'];
        preimage.extend_from_slice(&tc.view.to_le_bytes());
        preimage.extend_from_slice(&(tc.aggregate_signature.len() as u32).to_le_bytes());
        preimage.extend_from_slice(&tc.aggregate_signature);
        preimage.extend_from_slice(&tc.signers_bitmap);
        let own = self.cached(keccak256(&preimage), || {
            tc_to_engine(tc, n).is_ok_and(|engine| verify_tc_with_profile(&engine, &self.set, self.profile).is_ok())
        });
        own && self.qc_ok(&tc.high_qc, QcAsk::Any, changes_hash)
    }

    fn signed_by(&self, signer: u32, message: &[u8], signature: &BlsSignature) -> bool {
        self.set.get_public_key(signer).is_ok_and(|key| self.profile.verify_single(key, message, signature))
    }

    /// Verifies one decoded consensus message (section 2, amendment 2 A).
    /// `changes_hash` is the v4 envelope's, zero on the native topic.
    pub fn check(&self, message: &H2Message, changes_hash: B256) -> Checked {
        let view = crate::validate::message_view(message);
        if let Some(known) = &self.known
            && !(known.0)(view)
        {
            let (kind, signer) = match message {
                H2Message::Proposal(m) => (GuardKind::Proposal, m.proposer),
                H2Message::Vote(m) => (GuardKind::Vote, m.voter),
                H2Message::CommitVote(m) => (GuardKind::CommitVote, m.voter),
                H2Message::Timeout(m) => (GuardKind::Timeout, m.sender),
                H2Message::NewView(m) => (GuardKind::NewView, m.leader),
                H2Message::PrepareQc(_) => (GuardKind::PrepareQc, CERT_ONLY_SIGNER),
                H2Message::Decide(_) => (GuardKind::Decide, CERT_ONLY_SIGNER),
            };
            metrics::counter!(METRIC_CHECKED_TOTAL).increment(1);
            return Checked {
                key: GuardKey { kind, view, signer },
                root: B256::ZERO,
                signature_ok: false,
                certs_ok: false,
                cert_rank: 0,
                cert_id: B256::ZERO,
                why: "the validator set of the view is not known",
                undecided: true,
            };
        }
        let p = self.profile;
        let root_of = |kind: GuardKind, signed: &[u8]| {
            let mut preimage = vec![kind.tag()];
            preimage.extend_from_slice(signed);
            keccak256(&preimage)
        };
        let signed = |kind: GuardKind, view: u64, signer: u32, preimage: Vec<u8>, sig: &BlsSignature| {
            let ok = self.signed_by(signer, &preimage, sig);
            (GuardKey { kind, view, signer }, root_of(kind, &preimage), ok)
        };
        let tc_rank = |tc: Option<&H2TimeoutCertificate>| tc.map_or(0, |tc| tc.view.saturating_add(1));
        let (key, root, signature_ok, certs_ok, cert_rank, why) = match message {
            H2Message::Proposal(m) => {
                let (key, root, ok) = signed(
                    GuardKind::Proposal,
                    m.view,
                    m.proposer,
                    p.proposal_message(m.view, m.block_hash, &None),
                    &m.signature,
                );
                let certs = ok
                    && self.qc_ok(&m.justify_qc, QcAsk::Any, changes_hash)
                    && m.prepare_qc.as_ref().is_none_or(|qc| self.qc_ok(qc, QcAsk::Vote, changes_hash));
                let rank = m
                    .prepare_qc
                    .as_ref()
                    .map_or(m.justify_qc.view, |qc| qc.view.max(m.justify_qc.view))
                    .saturating_add(1);
                (key, root, ok, certs, rank, "")
            }
            H2Message::Vote(m) => {
                let vote = p.vote_message(m.view, m.block_hash);
                let (mut key, mut root, mut ok) = signed(GuardKind::Vote, m.view, m.voter, vote, &m.signature);
                if !ok {
                    let progress = p.progress_vote_message(m.view, m.block_hash);
                    (key, root, ok) = signed(GuardKind::ProgressVote, m.view, m.voter, progress, &m.signature);
                    if !ok {
                        key.kind = GuardKind::Vote;
                    }
                }
                let certs = ok && m.high_tc.as_ref().is_none_or(|tc| self.tc_ok(tc, changes_hash));
                (key, root, ok, certs, tc_rank(m.high_tc.as_ref()), "")
            }
            H2Message::CommitVote(m) => {
                let preimage = p.commit_message(m.view, m.block_hash, changes_hash);
                let ok_hash = p.check_changes_hash(changes_hash).is_ok();
                let (key, root, ok) = signed(GuardKind::CommitVote, m.view, m.voter, preimage, &m.signature);
                let ok = ok && ok_hash;
                let certs = ok && m.high_tc.as_ref().is_none_or(|tc| self.tc_ok(tc, changes_hash));
                (key, root, ok, certs, tc_rank(m.high_tc.as_ref()), "")
            }
            H2Message::Timeout(m) => {
                let (key, root, ok) =
                    signed(GuardKind::Timeout, m.view, m.sender, p.timeout_message(m.view), &m.signature);
                let certs = ok
                    && self.qc_ok(&m.high_qc, QcAsk::Any, changes_hash)
                    && m.high_tc.as_ref().is_none_or(|tc| self.tc_ok(tc, changes_hash));
                let rank = m.high_qc.view.saturating_add(1).max(tc_rank(m.high_tc.as_ref()));
                (key, root, ok, certs, rank, "")
            }
            H2Message::NewView(m) => {
                let (key, root, ok) =
                    signed(GuardKind::NewView, m.view, m.leader, p.new_view_message(m.view), &m.signature);
                let certs = ok && self.tc_ok(&m.timeout_certificate, changes_hash);
                (key, root, ok, certs, tc_rank(Some(&m.timeout_certificate)), "")
            }
            H2Message::PrepareQc(m) => {
                let key = GuardKey { kind: GuardKind::PrepareQc, view: m.view, signer: CERT_ONLY_SIGNER };
                let root = cert_only_root(GuardKind::PrepareQc, m.view, m.block_hash, B256::ZERO);
                let bound = m.qc.view == m.view && m.qc.block_hash == m.block_hash;
                let ok = bound && self.qc_ok(&m.qc, QcAsk::Vote, changes_hash);
                let why = if !bound { "certificate not bound to the message" } else { "" };
                (key, root, ok, ok, 0, why)
            }
            H2Message::Decide(m) => {
                let key = GuardKey { kind: GuardKind::Decide, view: m.view, signer: CERT_ONLY_SIGNER };
                let root = cert_only_root(GuardKind::Decide, m.view, m.block_hash, changes_hash);
                let bound = m.commit_qc.view == m.view && m.commit_qc.block_hash == m.block_hash;
                let ok = bound && self.qc_ok(&m.commit_qc, QcAsk::Commit, changes_hash);
                let why = if !bound { "certificate not bound to the message" } else { "" };
                (key, root, ok, ok, 0, why)
            }
        };
        let why = match (why, signature_ok, certs_ok) {
            (why, _, _) if !why.is_empty() => why,
            (_, false, _) if key.kind.is_cert_only() => "certificate does not verify",
            (_, false, _) => "signature does not verify",
            (_, true, false) => "a carried certificate does not verify",
            _ => "",
        };
        metrics::counter!(METRIC_CHECKED_TOTAL).increment(1);
        let cert_id = carried_cert_id(message);
        Checked { key, root, signature_ok, certs_ok, cert_rank, cert_id, why, undecided: false }
    }
}

fn qc_id(out: &mut Vec<u8>, qc: &H2QuorumCertificate) {
    out.push(b'Q');
    out.extend_from_slice(&qc.view.to_le_bytes());
    out.extend_from_slice(qc.block_hash.as_slice());
    out.extend_from_slice(&(qc.aggregate_signature.len() as u32).to_le_bytes());
    out.extend_from_slice(&qc.aggregate_signature);
    out.extend_from_slice(&(qc.signers_bitmap.len() as u32).to_le_bytes());
    out.extend_from_slice(&qc.signers_bitmap);
}

fn tc_id(out: &mut Vec<u8>, tc: Option<&H2TimeoutCertificate>) {
    let Some(tc) = tc else {
        out.push(b'-');
        return;
    };
    out.push(b'T');
    out.extend_from_slice(&tc.view.to_le_bytes());
    out.extend_from_slice(&(tc.aggregate_signature.len() as u32).to_le_bytes());
    out.extend_from_slice(&tc.aggregate_signature);
    out.extend_from_slice(&(tc.signers_bitmap.len() as u32).to_le_bytes());
    out.extend_from_slice(&tc.signers_bitmap);
    qc_id(out, &tc.high_qc);
}

/// The identity of what `message` carries besides its own signature (zero
/// for a certificate-only message, whose root names it).
fn carried_cert_id(message: &H2Message) -> B256 {
    let mut out = Vec::new();
    match message {
        H2Message::Proposal(m) => {
            qc_id(&mut out, &m.justify_qc);
            if let Some(qc) = &m.prepare_qc {
                qc_id(&mut out, qc);
            }
        }
        H2Message::Vote(m) => tc_id(&mut out, m.high_tc.as_ref()),
        H2Message::CommitVote(m) => tc_id(&mut out, m.high_tc.as_ref()),
        H2Message::Timeout(m) => {
            qc_id(&mut out, &m.high_qc);
            tc_id(&mut out, m.high_tc.as_ref());
        }
        H2Message::NewView(m) => tc_id(&mut out, Some(&m.timeout_certificate)),
        H2Message::PrepareQc(_) | H2Message::Decide(_) => return B256::ZERO,
    }
    keccak256(&out)
}

/// A certificate-only message's root: its kind, view, block hash and the
/// domain's changes hash.
fn cert_only_root(kind: GuardKind, view: u64, block_hash: B256, changes_hash: B256) -> B256 {
    let mut preimage = vec![kind.tag()];
    preimage.extend_from_slice(&view.to_le_bytes());
    preimage.extend_from_slice(block_hash.as_slice());
    preimage.extend_from_slice(changes_hash.as_slice());
    keccak256(&preimage)
}

/// Why a copy was or was not forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The first root of its key.
    FirstRoot,
    /// The second root: the equivocation proof every member must see.
    SecondRoot,
    /// A strictly higher carried certificate, within the two re-forwards.
    Reforward,
    /// A strictly higher certificate from the signer's own mapped peer,
    /// past the two re-forwards (amendment 2 B).
    SignerExempt,
    /// A third or later root.
    ThirdRoot,
    /// A known root without a strictly higher certificate.
    NotHigher,
    /// A known root, higher certificate, re-forwards spent, not from the
    /// signer's mapped peer.
    ReforwardsSpent,
    /// The signature (or a certificate-only message's certificate) does not
    /// verify, or the certificate is not bound to the message.
    Unverified,
    /// The signature verifies, a carried certificate does not.
    CertInvalid,
    /// Below the held view window.
    Behind,
    /// The far-ahead or total key bound is full.
    StateFull,
    /// Not decidable (the view's set is unknown): delivered, not forwarded.
    Undecided,
    /// A no-forward copy (over budget, or stale) whose signature verifies:
    /// delivered, never forwarded, no forward state (review R2).
    NoForward,
}

impl Reason {
    /// The label used in metrics and counters.
    pub const fn label(self) -> &'static str {
        match self {
            Self::FirstRoot => "first_root",
            Self::SecondRoot => "second_root",
            Self::Reforward => "reforward",
            Self::SignerExempt => "signer_exempt",
            Self::ThirdRoot => "third_root",
            Self::NotHigher => "not_higher",
            Self::ReforwardsSpent => "reforwards_spent",
            Self::Unverified => "unverified",
            Self::CertInvalid => "cert_invalid",
            Self::Behind => "behind",
            Self::StateFull => "state_full",
            Self::Undecided => "undecided",
            Self::NoForward => "no_forward",
        }
    }

    /// Whether the copy is forwarded.
    pub const fn forwards(self) -> bool {
        matches!(self, Self::FirstRoot | Self::SecondRoot | Self::Reforward | Self::SignerExempt)
    }
}

/// The guard's answer on one copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// Why.
    pub reason: Reason,
    /// Forward it (Accept) or not (Ignore).
    pub forward: bool,
    /// Hand it to the engine.
    pub deliver: bool,
}

#[derive(Debug)]
struct RootSlot {
    root: B256,
    /// The highest certificate rank forwarded for this root.
    forwarded_rank: u64,
    reforwards: u8,
}

#[derive(Debug, Default)]
struct KeyEntry {
    slots: Vec<RootSlot>,
    /// (root, certificate id) pairs handed to the engine.
    delivered: Vec<(B256, B256)>,
}

/// The counters of sections 2-4, readable from outside the swarm task.
#[derive(Debug, Default)]
pub struct VbfStats {
    /// Copies judged.
    pub checked: AtomicU64,
    /// Forwarded: a key's first root.
    pub first_root: AtomicU64,
    /// Forwarded: a key's second root.
    pub second_root: AtomicU64,
    /// Forwarded: a strictly higher certificate (<= 2 per root).
    pub reforward: AtomicU64,
    /// Forwarded: the signer's own copy past the two re-forwards.
    pub signer_exempt: AtomicU64,
    /// Not forwarded: a third or later root.
    pub third_root: AtomicU64,
    /// Not forwarded: no strictly higher certificate.
    pub not_higher: AtomicU64,
    /// Not forwarded: re-forwards spent.
    pub reforwards_spent: AtomicU64,
    /// Not forwarded, not delivered: signature (or certificate-only
    /// certificate or binding) does not verify.
    pub unverified: AtomicU64,
    /// Not forwarded, delivered: a carried certificate does not verify.
    pub cert_invalid: AtomicU64,
    /// Not forwarded: below the view window.
    pub behind: AtomicU64,
    /// Not forwarded: the key bounds are full.
    pub state_full: AtomicU64,
    /// Not forwarded, delivered: the check could not be decided.
    pub undecided: AtomicU64,
    /// Not forwarded, delivered: a no-forward copy (over budget or stale)
    /// whose signature verifies (review R2).
    pub no_forward: AtomicU64,
    /// Far-ahead keys freed to make room for another (review M1).
    pub far_evicted: AtomicU64,
    /// Of `unverified`: copies that came directly from the peer mapped to
    /// their signer. Non-zero means the guard and the engine may disagree
    /// on validity (review, decision 1).
    pub unverified_from_signer: AtomicU64,
    /// Copies judged (and forwarded as judged) whose message id the engine
    /// already had from another copy: not delivered again.
    pub engine_had_id: AtomicU64,
    /// Copies handed to the engine that it verifies itself on the service
    /// task (all but guard-verified votes and commit votes, which take the
    /// engine's authenticated path).
    pub engine_checks: AtomicU64,
    /// [`Self::engine_checks`] by the peer that delivered the copy (review
    /// R2: engine-side verifications attributable to each peer).
    pub engine_checks_by_peer: Mutex<HashMap<libp2p::PeerId, u64>>,
    /// Handed to the engine.
    pub delivered: AtomicU64,
    /// Not handed on: the engine had this (key, root, certificate) already.
    pub delivered_duplicate: AtomicU64,
    /// Jobs that waited for a verification worker (carried over).
    pub queued: AtomicU64,
    /// The most jobs ever waiting at once.
    pub queue_high_water: AtomicU64,
}

impl VbfStats {
    /// [`Self::engine_checks`] attributed to `peer`.
    pub fn engine_checks_of(&self, peer: &libp2p::PeerId) -> u64 {
        crate::gossip_budget::lock(&self.engine_checks_by_peer).get(peer).copied().unwrap_or(0)
    }

    fn counter(&self, reason: Reason) -> &AtomicU64 {
        match reason {
            Reason::FirstRoot => &self.first_root,
            Reason::SecondRoot => &self.second_root,
            Reason::Reforward => &self.reforward,
            Reason::SignerExempt => &self.signer_exempt,
            Reason::ThirdRoot => &self.third_root,
            Reason::NotHigher => &self.not_higher,
            Reason::ReforwardsSpent => &self.reforwards_spent,
            Reason::Unverified => &self.unverified,
            Reason::CertInvalid => &self.cert_invalid,
            Reason::Behind => &self.behind,
            Reason::StateFull => &self.state_full,
            Reason::Undecided => &self.undecided,
            Reason::NoForward => &self.no_forward,
        }
    }

    /// The count for `reason`.
    pub fn get(&self, reason: Reason) -> u64 {
        self.counter(reason).load(Ordering::Relaxed)
    }
}

/// The per-key forward and delivery state (sections 3 and 4).
#[derive(Debug, Default)]
pub struct ForwardState {
    keys: HashMap<GuardKey, KeyEntry>,
    /// The far-ahead keys held, per signer, by view.
    far_keys: HashMap<u32, BTreeSet<(u64, GuardKind)>>,
    far_ahead: usize,
    floor: u64,
    stats: Arc<VbfStats>,
}

impl ForwardState {
    /// Empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// The counters.
    pub fn stats(&self) -> Arc<VbfStats> {
        self.stats.clone()
    }

    /// Keys held.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is held.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    const fn far(view: u64, commit_view: u64) -> bool {
        commit_view > 0 && view > commit_view.saturating_add(AHEAD_WINDOW)
    }

    /// Frees every key below the window under `commit_view`.
    fn prune(&mut self, commit_view: u64) {
        let floor = commit_view.saturating_sub(BEHIND_WINDOW);
        if floor > self.floor {
            self.floor = floor;
            self.keys.retain(|key, _| key.view >= floor);
            self.far_keys.clear();
            for key in self.keys.keys().filter(|key| Self::far(key.view, commit_view)) {
                self.far_keys.entry(key.signer).or_default().insert((key.view, key.kind));
            }
            self.far_ahead = self.far_keys.values().map(BTreeSet::len).sum();
        }
    }

    /// Frees the lowest-view far-ahead key of the signer holding the most.
    fn evict_far(&mut self) {
        let Some((&signer, _)) = self.far_keys.iter().max_by_key(|(signer, set)| (set.len(), **signer)) else {
            return;
        };
        let Some(set) = self.far_keys.get_mut(&signer) else { return };
        if let Some((view, kind)) = set.pop_first() {
            self.keys.remove(&GuardKey { kind, view, signer });
            self.far_ahead = self.far_ahead.saturating_sub(1);
            self.stats.far_evicted.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(METRIC_FAR_EVICTED_TOTAL).increment(1);
        }
        if set.is_empty() {
            self.far_keys.remove(&signer);
        }
    }

    /// Judges one checked copy. `from_signer`: the copy came directly from
    /// the peer the operator mapped to its signer (`--peer <i>=<addr>`).
    pub fn decide(&mut self, checked: &Checked, from_signer: bool, commit_view: u64) -> Decision {
        self.prune(commit_view);
        let decision = self.judge(checked, from_signer, commit_view);
        self.count(decision.reason, decision.forward, decision.deliver, from_signer)
    }

    /// Judges a no-forward copy (over budget, or stale; review R2): never
    /// forwarded and no forward state; delivered if its signature verifies
    /// or the check could not be decided, dropped as a forgery otherwise.
    pub fn decide_no_forward(&mut self, checked: &Checked, from_signer: bool) -> Decision {
        let reason = if checked.undecided {
            Reason::Undecided
        } else if !checked.signature_ok {
            Reason::Unverified
        } else {
            Reason::NoForward
        };
        self.count(reason, false, reason != Reason::Unverified, from_signer)
    }

    fn count(&self, reason: Reason, forward: bool, deliver: bool, from_signer: bool) -> Decision {
        self.stats.checked.fetch_add(1, Ordering::Relaxed);
        if reason == Reason::Unverified && from_signer {
            self.stats.unverified_from_signer.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(METRIC_UNVERIFIED_FROM_SIGNER_TOTAL).increment(1);
        }
        self.stats.counter(reason).fetch_add(1, Ordering::Relaxed);
        let metric = if forward { METRIC_FORWARDED_TOTAL } else { METRIC_NOT_FORWARDED_TOTAL };
        metrics::counter!(metric, "reason" => reason.label()).increment(1);
        if deliver {
            self.stats.delivered.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(METRIC_DELIVERED_TOTAL).increment(1);
        }
        Decision { reason, forward, deliver }
    }

    fn judge(&mut self, checked: &Checked, from_signer: bool, commit_view: u64) -> Decision {
        let no = |reason, deliver| Decision { reason, forward: false, deliver };
        // Cannot be decided here: the engine decides; nothing is recorded.
        if checked.undecided {
            return no(Reason::Undecided, true);
        }
        // A forgery takes nothing, and the engine would refuse it.
        if !checked.signature_ok {
            return no(Reason::Unverified, false);
        }
        let key = checked.key;
        if key.view < self.floor {
            return no(Reason::Behind, true);
        }
        let far = Self::far(key.view, commit_view);
        if !self.keys.contains_key(&key) {
            if far && self.far_ahead >= FAR_AHEAD_CAP {
                self.evict_far();
            }
            if self.keys.len() >= KEY_CAP {
                return no(Reason::StateFull, true);
            }
            if far {
                self.far_ahead += 1;
                self.far_keys.entry(key.signer).or_default().insert((key.view, key.kind));
            }
        }
        let entry = self.keys.entry(key).or_default();
        // Section 4: delivered once per (key, root, certificate); never
        // refused by the forward counters below.
        let pair = (checked.root, checked.cert_id);
        // Past the per-key memory every copy is delivered: the dedup is a
        // saving, never a refusal.
        let deliver = if entry.delivered.contains(&pair) {
            false
        } else {
            if entry.delivered.len() < DELIVERED_PER_KEY {
                entry.delivered.push(pair);
            }
            true
        };
        if !deliver {
            self.stats.delivered_duplicate.fetch_add(1, Ordering::Relaxed);
        }
        let reason = if !checked.certs_ok {
            // Valid signature, invalid certificate: delivered, not
            // forwarded, and no root slot (amendment 2 A: verified copies
            // only).
            Reason::CertInvalid
        } else if let Some(slot) = entry.slots.iter_mut().find(|slot| slot.root == checked.root) {
            if checked.cert_rank <= slot.forwarded_rank || key.kind.is_cert_only() {
                Reason::NotHigher
            } else if slot.reforwards < MAX_REFORWARDS {
                slot.reforwards += 1;
                slot.forwarded_rank = checked.cert_rank;
                Reason::Reforward
            } else if from_signer {
                slot.forwarded_rank = checked.cert_rank;
                Reason::SignerExempt
            } else {
                Reason::ReforwardsSpent
            }
        } else if entry.slots.len() < MAX_ROOTS {
            entry.slots.push(RootSlot { root: checked.root, forwarded_rank: checked.cert_rank, reforwards: 0 });
            if entry.slots.len() == 1 { Reason::FirstRoot } else { Reason::SecondRoot }
        } else {
            Reason::ThirdRoot
        };
        Decision { reason, forward: reason.forwards(), deliver }
    }
}

/// The guard's settings (`TransportConfig::gossip_vbf`; `h2_validator
/// --p2p.gossip-vbf`).
#[derive(Debug, Clone)]
pub struct VbfConfig {
    /// The validator set the views are judged against (Profile 1 runs a
    /// fixed set, AM5).
    pub validator_set: Arc<ValidatorSet>,
    /// The engine's signing profile (gov5 legacy or H2-v4), the one its own
    /// checks use.
    pub profile: ConsensusSigningProfile,
    /// Verification jobs in flight for copies within budget, on the
    /// blocking pool (R1: never on the service task).
    pub workers: usize,
    /// The views whose set the guard knows; `None`: all (Profile 1).
    pub known_views: Option<KnownViews>,
}

impl VbfConfig {
    /// A guard for `validator_set` under `profile`, [`DEFAULT_WORKERS`]
    /// workers.
    pub const fn new(validator_set: Arc<ValidatorSet>, profile: ConsensusSigningProfile) -> Self {
        Self { validator_set, profile, workers: DEFAULT_WORKERS, known_views: None }
    }
}

/// Verification workers. At about 0.7 ms a
/// pairing, four workers check some 5,000 single-signature copies a second,
/// 3.4x the section-3 worst case of the relay budget at 1 s views.
pub const DEFAULT_WORKERS: usize = 4;

/// Verification jobs of one peer waiting for a worker before that peer's
/// inbound gossip stream is paused (P1: backpressure, never a drop; needs
/// layer 1). It resumes at half. Within budget a peer starts at most its
/// layer-2 rate of jobs, so the mark is reached only when the workers fall
/// behind that rate.
pub const PEER_BACKLOG_PAUSE: usize = 1024;

/// One copy waiting for, or under, verification: the router's copy within
/// budget, or a no-forward copy (over budget, or stale; review R2). Both
/// wait in their peer's queue and count toward its pause.
#[derive(Debug)]
pub(crate) struct GuardJob {
    pub(crate) message_id: libp2p::gossipsub::MessageId,
    pub(crate) source: libp2p::PeerId,
    pub(crate) event: crate::transport::TransportEvent,
    /// Never forwarded (over budget, or stale): checked, and delivered only
    /// if its signature verifies (review R2).
    pub(crate) no_forward: bool,
    /// When it was queued (set by [`GuardRuntime::submit`]).
    pub(crate) queued_at: Option<std::time::Instant>,
}

/// One peer's waiting jobs: its relay copies (within budget, forwardable)
/// are served before its no-forward copies, so a peer's own over-budget
/// backlog never delays a message it relays within budget (review R1 stays
/// bounded by one relay burst). Both count toward the peer's pause.
#[derive(Debug, Default)]
struct PeerQueue {
    relay: VecDeque<GuardJob>,
    no_forward: VecDeque<GuardJob>,
}

impl PeerQueue {
    fn len(&self) -> usize {
        self.relay.len() + self.no_forward.len()
    }

    fn is_empty(&self) -> bool {
        self.relay.is_empty() && self.no_forward.is_empty()
    }

    fn push(&mut self, job: GuardJob) {
        if job.no_forward { self.no_forward.push_back(job) } else { self.relay.push_back(job) }
    }

    fn pop(&mut self) -> Option<GuardJob> {
        self.relay.pop_front().or_else(|| self.no_forward.pop_front())
    }
}

/// A job back from the worker.
#[derive(Debug)]
pub(crate) struct GuardDone {
    pub(crate) job: GuardJob,
    pub(crate) checked: Checked,
}

/// The guard on the transport: one job queue per peer, served round-robin
/// by [`VbfConfig::workers`] blocking-pool workers (a flooding peer's
/// backlog never sits in front of another peer's copy), the worker results
/// and the forward state. Jobs that find every worker busy wait their turn;
/// none is dropped (P1).
#[derive(Debug)]
pub(crate) struct GuardRuntime {
    verifier: Arc<GuardVerifier>,
    state: ForwardState,
    member_index: HashMap<libp2p::PeerId, u32>,
    workers: usize,
    /// Waiting jobs per peer.
    queues: HashMap<libp2p::PeerId, PeerQueue>,
    /// The peers with waiting jobs, in serving order.
    ring: VecDeque<libp2p::PeerId>,
    waiting: usize,
    in_flight: usize,
    /// Message ids handed to the engine, and their order.
    engine_ids: HashSet<Vec<u8>>,
    engine_order: VecDeque<Vec<u8>>,
    done_tx: tokio::sync::mpsc::UnboundedSender<GuardDone>,
    done_rx: tokio::sync::mpsc::UnboundedReceiver<GuardDone>,
    layer1: Option<crate::gossip_budget::Buckets>,
}

impl GuardRuntime {
    pub(crate) fn new(
        config: &VbfConfig,
        member_index: HashMap<libp2p::PeerId, u32>,
        layer1: Option<crate::gossip_budget::Buckets>,
    ) -> Self {
        let (done_tx, done_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            verifier: Arc::new(
                GuardVerifier::new(config.validator_set.clone(), config.profile)
                    .with_known_views(config.known_views.clone()),
            ),
            state: ForwardState::new(),
            member_index,
            workers: config.workers.max(1),
            queues: HashMap::new(),
            ring: VecDeque::new(),
            waiting: 0,
            in_flight: 0,
            engine_ids: HashSet::new(),
            engine_order: VecDeque::new(),
            done_tx,
            done_rx,
            layer1,
        }
    }

    pub(crate) fn stats(&self) -> Arc<VbfStats> {
        self.state.stats()
    }

    /// Whether a checked copy of `id` (a local id is its real id) goes to
    /// the engine: true the first time an id is handed on, whichever copy
    /// was checked first. Counts the engine-side check the copy will cost
    /// when it is not a guard-verified vote or commit vote.
    pub(crate) fn hand_to_engine(
        &mut self,
        id: &libp2p::gossipsub::MessageId,
        source: &libp2p::PeerId,
        kind: GuardKind,
        flagged: bool,
    ) -> bool {
        let real = id.0.strip_prefix(crate::gossip_budget::LOCAL_ID_PREFIX).unwrap_or(&id.0);
        let stats = self.state.stats();
        if !self.engine_ids.insert(real.to_vec()) {
            stats.engine_had_id.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.engine_order.push_back(real.to_vec());
        if self.engine_order.len() > ENGINE_IDS_CAP
            && let Some(old) = self.engine_order.pop_front()
        {
            self.engine_ids.remove(&old);
        }
        let authenticated = flagged && matches!(kind, GuardKind::Vote | GuardKind::CommitVote);
        if !authenticated {
            stats.engine_checks.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(METRIC_ENGINE_CHECKS_TOTAL, "peer" => source.to_string()).increment(1);
            let mut by_peer = crate::gossip_budget::lock(&stats.engine_checks_by_peer);
            if by_peer.len() < ENGINE_PEERS_CAP || by_peer.contains_key(source) {
                *by_peer.entry(*source).or_default() += 1;
            }
        }
        true
    }

    /// Queues `job` behind its own peer's jobs and starts what the workers
    /// can take.
    pub(crate) fn submit(&mut self, mut job: GuardJob) {
        job.queued_at = Some(std::time::Instant::now());
        let source = job.source;
        let queue = self.queues.entry(source).or_default();
        if queue.is_empty() {
            self.ring.push_back(source);
        }
        queue.push(job);
        if queue.len() >= PEER_BACKLOG_PAUSE
            && let Some(layer1) = &self.layer1
        {
            layer1.pause(source);
        }
        self.waiting += 1;
        let stats = self.state.stats();
        stats.queue_high_water.fetch_max(self.waiting as u64, Ordering::Relaxed);
        self.pump();
        if self.waiting > 0 {
            stats.queued.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(METRIC_QUEUED_TOTAL).increment(1);
        }
    }

    /// Hands the next job of the next peer in the ring to a free worker,
    /// while one is free.
    fn pump(&mut self) {
        while self.in_flight < self.workers
            && let Some(peer) = self.ring.pop_front()
        {
            let Some(queue) = self.queues.get_mut(&peer) else { continue };
            let Some(job) = queue.pop() else {
                self.queues.remove(&peer);
                continue;
            };
            self.waiting = self.waiting.saturating_sub(1);
            if queue.len() <= PEER_BACKLOG_PAUSE / 2
                && let Some(layer1) = &self.layer1
            {
                layer1.resume(&peer);
            }
            if queue.is_empty() {
                self.queues.remove(&peer);
            } else {
                self.ring.push_back(peer);
            }
            self.in_flight += 1;
            self.spawn(job);
        }
    }

    fn spawn(&self, job: GuardJob) {
        let verifier = self.verifier.clone();
        let done = self.done_tx.clone();
        tokio::task::spawn_blocking(move || {
            let checked = check_job(&verifier, &job);
            // A closed channel is a transport shutting down.
            let _ = done.send(GuardDone { job, checked });
        });
    }

    /// The next finished job; pending forever while none is in flight.
    pub(crate) async fn next_done(&mut self) -> GuardDone {
        match self.done_rx.recv().await {
            Some(done) => done,
            None => std::future::pending().await,
        }
    }

    /// Judges a finished job and frees its worker.
    pub(crate) fn finish(&mut self, done: &GuardDone, commit_view: u64) -> Decision {
        self.in_flight = self.in_flight.saturating_sub(1);
        // How long a forwardable copy waited for its verdict: the delay the
        // guard adds before a forward (review R1).
        if !done.job.no_forward
            && let Some(at) = done.job.queued_at
        {
            metrics::histogram!(METRIC_RELAY_WAIT_SECONDS).record(at.elapsed().as_secs_f64());
        }
        self.pump();
        let from_signer = self.member_index.get(&done.job.source) == Some(&done.checked.key.signer);
        if done.job.no_forward {
            return self.state.decide_no_forward(&done.checked, from_signer);
        }
        self.state.decide(&done.checked, from_signer, commit_view)
    }
}

/// Checks one job. Every job comes back (review L1): a check that panics,
/// or a job that is not a consensus copy, comes back undecided (delivered,
/// not forwarded; the engine decides), so its worker slot is freed.
pub(crate) fn check_job(verifier: &GuardVerifier, job: &GuardJob) -> Checked {
    use crate::transport::TransportEvent;
    let run = || match &job.event {
        TransportEvent::Native { message, .. } => Some(verifier.check(message, B256::ZERO)),
        TransportEvent::Envelope { envelope, .. } => Some(verifier.check(&envelope.message, envelope.changes_hash)),
        _ => None,
    };
    checked_or_undecided(run)
}

/// `check()`, or an undecided [`Checked`] when it panics or has nothing to
/// check.
pub(crate) fn checked_or_undecided(check: impl FnOnce() -> Option<Checked>) -> Checked {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)) {
        Ok(Some(checked)) => checked,
        Ok(None) => Checked::undecided("not a consensus copy"),
        Err(_) => {
            metrics::counter!(METRIC_CHECK_PANICKED_TOTAL).increment(1);
            Checked::undecided("the check panicked")
        }
    }
}

/// gossipsub peer scoring as the operator configures it (amendments 2 C
/// and 3). `None` in [`crate::TransportConfig`] (the default, and main's
/// behaviour): no scoring at all.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GossipScoring {
    /// `invalid_message_deliveries_weight` on the consensus topics
    /// (`hotstuff_consensus` and `/n42/h2/4/ssz_snappy`), <= 0.
    pub consensus_invalid_delivery_weight: f64,
    /// `behaviour_penalty_weight` (broken IWANT promises), <= 0.
    pub behaviour_penalty_weight: f64,
    /// `slow_peer_weight` (a peer whose send queue fills; layer-1
    /// backpressure makes a peer look slow), <= 0. The router's default is
    /// -0.2.
    pub slow_peer_weight: f64,
    /// `ip_colocation_factor_weight` (more than 10 peers on one IP), <= 0.
    /// The router's default is -5.
    pub ip_colocation_weight: f64,
}

/// The scoring parameters for `scoring`: the router's defaults, except that
/// the consensus topics carry the operator's invalid-delivery weight and no
/// other term (time in mesh, first and mesh deliveries, mesh failures), and
/// the behaviour penalty, slow-peer and IP-colocation weights are the
/// operator's: with the guard on every penalising term is one the operator
/// set (review M2). The application-specific term stays at the router
/// default, weight 10 over a score rs never sets (0). Every other topic has no topic
/// parameters, as before (amendment 3: other topics untouched).
pub fn score_params(
    scoring: &GossipScoring,
    consensus: impl IntoIterator<Item = libp2p::gossipsub::TopicHash>,
) -> (libp2p::gossipsub::PeerScoreParams, libp2p::gossipsub::PeerScoreThresholds) {
    use libp2p::gossipsub::{PeerScoreParams, PeerScoreThresholds, TopicScoreParams};
    let mut params = PeerScoreParams {
        behaviour_penalty_weight: scoring.behaviour_penalty_weight,
        slow_peer_weight: scoring.slow_peer_weight,
        ip_colocation_factor_weight: scoring.ip_colocation_weight,
        ..Default::default()
    };
    for topic in consensus {
        params.topics.insert(topic, TopicScoreParams {
            invalid_message_deliveries_weight: scoring.consensus_invalid_delivery_weight,
            time_in_mesh_weight: 0.0,
            first_message_deliveries_weight: 0.0,
            mesh_message_deliveries_weight: 0.0,
            mesh_failure_penalty_weight: 0.0,
            ..Default::default()
        });
    }
    (params, PeerScoreThresholds::default())
}

/// The flag names an operator sets, for the refusal message.
pub const FLAG_VBF: &str = "--p2p.gossip-vbf";
/// See [`FLAG_VBF`].
pub const FLAG_SCORE_INVALID: &str = "--p2p.gossip-score-consensus-invalid-weight";
/// See [`FLAG_VBF`].
pub const FLAG_SCORE_BEHAVIOUR: &str = "--p2p.gossip-score-behaviour-penalty-weight";
/// See [`FLAG_VBF`].
pub const FLAG_SCORE_SLOW_PEER: &str = "--p2p.gossip-score-slow-peer-weight";
/// See [`FLAG_VBF`].
pub const FLAG_SCORE_IP_COLOCATION: &str = "--p2p.gossip-score-ip-colocation-weight";

/// The layer-1 flag, for the refusal message.
pub const FLAG_BACKPRESSURE: &str = "--p2p.gossip-backpressure";

/// The layer-2 flag (the per-peer message budget), for the refusal message.
pub const FLAG_MSG_BUDGET: &str = "--p2p.gossip-msg-budget";

/// Coordinator rulings (P5, review B2): the guard needs both layers. Layer
/// 1's pause is the only bound on a peer's backlog of verification jobs,
/// and layer 2's budget is the only bound on the rate of jobs a peer can
/// start; without either the guard does not start, and the error names the
/// flags.
pub fn check_guard_layers(guard_on: bool, layer1_on: bool, layer2_on: bool) -> Result<(), String> {
    if !guard_on {
        return Ok(());
    }
    let missing: Vec<&str> = [(layer1_on, FLAG_BACKPRESSURE), (layer2_on, FLAG_MSG_BUDGET)]
        .into_iter()
        .filter_map(|(on, flag)| (!on).then_some(flag))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{FLAG_VBF} needs {FLAG_BACKPRESSURE} and {FLAG_MSG_BUDGET}; missing {}: layer 1's pause bounds a peer's \
         verification backlog and layer 2's budget bounds the jobs a peer can start (P5)",
        missing.join(" and ")
    ))
}

/// Amendments 2 C and 3 and review M2: release 1 must not be able to cause
/// a penalty. A guard with scoring on is refused unless the operator set
/// every penalising weight to 0: the invalid-delivery weight on the
/// consensus topics, the behaviour penalty, the slow-peer and the
/// IP-colocation weights (the last two default to the router's -0.2 and
/// -5, which layer-1 backpressure and a shared host would trigger). Nothing
/// is changed for the operator.
pub fn check_guard_scoring(guard_on: bool, scoring: Option<&GossipScoring>) -> Result<(), String> {
    let (true, Some(scoring)) = (guard_on, scoring) else { return Ok(()) };
    let mut bad = Vec::new();
    if scoring.behaviour_penalty_weight != 0.0 {
        bad.push(format!("{FLAG_SCORE_BEHAVIOUR} = {}", scoring.behaviour_penalty_weight));
    }
    if scoring.consensus_invalid_delivery_weight != 0.0 {
        bad.push(format!("{FLAG_SCORE_INVALID} = {}", scoring.consensus_invalid_delivery_weight));
    }
    if scoring.slow_peer_weight != 0.0 {
        bad.push(format!("{FLAG_SCORE_SLOW_PEER} = {}", scoring.slow_peer_weight));
    }
    if scoring.ip_colocation_weight != 0.0 {
        bad.push(format!("{FLAG_SCORE_IP_COLOCATION} = {}", scoring.ip_colocation_weight));
    }
    if bad.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{FLAG_VBF} is on with peer scoring on and {}: release 1 of verify-before-forward must not be able to \
         penalise a peer (amendments 2 C and 3); set the weight(s) to 0 explicitly or turn {FLAG_VBF} off",
        bad.join(" and ")
    ))
}

#[cfg(test)]
#[path = "vbf_tests.rs"]
mod tests;
