// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `--consensus.void-views` at a start: what the store has to show before the
//! range is taken, the file that keeps it, and the look at one header.
//!
//! The rule itself, and every road it is asked on, is
//! [`n42_h2_consensus::protocol::void_views`]. Here:
//!
//! - the range is taken once. It is written to [`VOID_VIEWS_FILE`], synced,
//!   before the network opens, and holds from then on without the flag. A start
//!   with another value is refused; no command widens, moves or removes it;
//! - at the first taking the block before the range is looked for in the
//!   execution layer's chain and in the bundle's headers ([`settle_head`]);
//! - a store that already holds a certificate or a block of the range is not
//!   started ([`held_in_range`]). Nothing is cleaned up.

use std::path::{Path, PathBuf};

use alloy_primitives::{keccak256, B256};
use n42_h2_consensus::{committed_head_marker, first_commit_file, header_view, HeaderExtra, N42Header, VoidGate, VoidViews};
use n42_h2_execution::{ElError, ExecutionLayer};
use n42_h2_net::sync_v11::commit_qc::{check_commit_qc_capped, CommitQcRequest};
use n42_h2_primitives::consensus::{EntryCertificate, QuorumCertificate};
use n42_h2_wire::view_report::ViewReportCert;
use n42_h2_wire::h2_wire::{decode_h2_qc, H2Message, H2QuorumCertificate, H2TimeoutCertificate};

use crate::cp1_anchor::{read_anchor, MAX_BUNDLE_ANCHOR_HEADERS};
use crate::first_start::FirstStartHead;
use crate::handover::start::HandoverStart;
use crate::handover::{Handover, Member};
use crate::persistence::{ConsensusStore, StoreError};

/// The file beside the vote floor that keeps the range.
pub const VOID_VIEWS_FILE: &str = "void-views";

/// Why a start with a range is refused. Nothing was written or signed.
#[derive(Debug, thiserror::Error)]
pub enum VoidViewsStartError {
    /// The file cannot be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The execution layer did not answer.
    #[error("--consensus.void-views: {0}")]
    Layer(#[from] ElError),
    /// The file is not one this program wrote.
    #[error("{0}: it does not read as a range of void views; keep the directory as it is and report it")]
    Damaged(PathBuf),
    /// Another value than the one taken before.
    #[error("--consensus.void-views {given}: this directory has taken {held}, and the value of a chain does not change")]
    Other {
        /// The flag's.
        given: VoidViews,
        /// The file's.
        held: VoidViews,
    },
    /// Any other reason.
    #[error("--consensus.void-views: {0}")]
    Refused(String),
}

/// The value in `dir`, if there is one.
pub fn read_range(dir: &Path) -> Result<Option<VoidViews>, VoidViewsStartError> {
    let path = dir.join(VOID_VIEWS_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(StoreError::Io { path, source }.into()),
    };
    let read = || {
        let text = std::str::from_utf8(&bytes).ok()?;
        let range: VoidViews = text.lines().next()?.parse().ok()?;
        (file_text(&range) == text).then_some(range)
    };
    read().map(Some).ok_or(VoidViewsStartError::Damaged(path))
}

/// The value as the flag takes it, and its checksum.
fn file_text(range: &VoidViews) -> String {
    let value = range.to_string();
    format!("{value}\n{:#x}\n", keccak256(value.as_bytes()))
}

/// Writes the value to `dir`, synced. One that is there stands.
pub fn write_range(dir: &Path, range: &VoidViews) -> Result<(), VoidViewsStartError> {
    match read_range(dir)? {
        Some(held) if held == *range => Ok(()),
        Some(held) => Err(VoidViewsStartError::Other { given: *range, held }),
        None => Ok(crate::persistence::replace_durably(&dir.join(VOID_VIEWS_FILE), file_text(range).as_bytes())?),
    }
}

/// The range of this start: the directory's, else the flag's, and whether it is
/// taken for the first time.
pub fn range_of_start(dir: Option<&Path>, given: Option<VoidViews>) -> Result<Option<(VoidViews, bool)>, VoidViewsStartError> {
    let held = dir.map(read_range).transpose()?.flatten();
    match (held, given) {
        (Some(held), Some(given)) if held != given => Err(VoidViewsStartError::Other { given, held }),
        (Some(held), _) => Ok(Some((held, false))),
        (None, given) => Ok(given.map(|given| (given, true))),
    }
}

/// The other words of the command against the range: a given floor is not below
/// the last void view, and all members start new at or above the block before
/// the range.
pub fn check_command(range: &VoidViews, floor: Option<u64>, first: Option<&FirstStartHead>) -> Result<(), VoidViewsStartError> {
    let refuse = |reason: String| Err(VoidViewsStartError::Refused(reason));
    if let Some(floor) = floor.filter(|floor| *floor < range.to) {
        return refuse(format!("the vote floor {floor} is below the last void view {}", range.to));
    }
    if let Some(first) = first {
        if first.number < range.number {
            return refuse(format!("the members start new at block {first}, below the block {} before the range", range.number));
        }
        if first.number == range.number && first.hash != range.hash {
            return refuse(format!("the members start new at block {first}, and the block before the range is {}:{:#x}", range.number, range.hash));
        }
    }
    Ok(())
}

/// The bundle's anchor in a directory: its certificate and its headers, the
/// highest first.
#[derive(Debug, Clone)]
pub struct Anchor {
    /// The certificate, not verified here.
    pub qc: H2QuorumCertificate,
    /// The headers, linked by their hashes.
    pub headers: Vec<(B256, N42Header)>,
}

impl Anchor {
    /// The one in `dir`. One that does not read is none: the start refuses or
    /// leaves it by its own rules.
    pub fn read(dir: &Path) -> Option<Self> {
        let payload = read_anchor(dir).ok().flatten()?;
        let checked = check_commit_qc_capped(&CommitQcRequest::HIGHEST, &payload, MAX_BUNDLE_ANCHOR_HEADERS).ok()?;
        Some(Self { qc: checked.qc, headers: checked.headers })
    }
}

/// What the execution layer's chain shows around the block before the range.
#[derive(Debug, Clone, Default)]
pub struct LayerView {
    /// Its head.
    pub latest: u64,
    /// The block of that height, when the chain is that long.
    pub at_head: Option<N42Header>,
    /// The one after it.
    pub child: Option<N42Header>,
    /// Those after it, at most [`UNCERTIFIED_AT_MOST`], when it is another
    /// block than the one before the range.
    pub above: Vec<N42Header>,
    /// The lowest header that is a block's, when the one asked for is none.
    pub lowest: Option<N42Header>,
}

/// How many blocks a chain that nothing certifies can have from the height of the
/// block before the range on. A longer one is another chain.
const UNCERTIFIED_AT_MOST: u64 = 8;

/// Whether `header` only fills a place below an imported snapshot.
fn is_filler(header: &N42Header) -> bool {
    header.number > 0 && header.timestamp == 0 && header.extra_data.is_empty() && header.parent_hash == B256::ZERO
}

impl LayerView {
    /// Reads it.
    pub async fn read<E: ExecutionLayer>(el: &E, range: &VoidViews) -> Result<Self, ElError> {
        let latest = el.latest_block_number().await?.ok_or_else(|| ElError::new("the execution layer reports no head"))?;
        let mut view = Self { latest, ..Self::default() };
        if latest < range.number {
            return Ok(view);
        }
        view.at_head = el.header_by_number(range.number).await?;
        if latest > range.number {
            view.child = el.header_by_number(range.number + 1).await?.filter(|header| !is_filler(header));
        }
        if view.at_head.as_ref().is_some_and(|header| !is_filler(header) && header.hash_slow() != range.hash) {
            for number in range.number + 1..=latest.min(range.number + UNCERTIFIED_AT_MOST) {
                view.above.extend(el.header_by_number(number).await?);
            }
        }
        if view.at_head.as_ref().is_some_and(is_filler) {
            // Fillers below, blocks above: the first block by halves.
            let (mut filler, mut block) = (range.number, latest);
            while block - filler > 1 {
                let middle = filler + (block - filler) / 2;
                match el.header_by_number(middle).await? {
                    Some(header) if is_filler(&header) => filler = middle,
                    _ => block = middle,
                }
            }
            view.lowest = el.header_by_number(block).await?.filter(|header| !is_filler(header));
        }
        Ok(view)
    }

    /// Whether the layer's chain leaves this one below the block before the
    /// range, and nothing certifies a block of it from there on: a proposal that
    /// was run and never committed, which the next commit replaces.
    fn only_a_left_proposal(&self, range: &VoidViews, commits: &[(B256, u64)]) -> bool {
        let Some(at_head) = &self.at_head else { return false };
        if self.latest - range.number > UNCERTIFIED_AT_MOST || self.above.len() as u64 != self.latest - range.number {
            return false;
        }
        let blocks: Vec<B256> = std::iter::once(at_head).chain(&self.above).map(|header| header.hash_slow()).collect();
        let in_headers = self.above.iter().filter_map(header_qc).map(|qc| qc.block_hash);
        !in_headers.chain(commits.iter().map(|(block, _)| *block)).any(|block| blocks.contains(&block))
    }
}

/// What the store shows of the block before the range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadLook {
    /// It is there, and its commit certificate is of the view named.
    Holds,
    /// It is there; no commit certificate on it is.
    NoCertificate,
    /// Everything here begins above it, and above the range.
    Below,
    /// The store ends below it: only this block is taken at its height.
    NotYet,
    /// As [`Self::NotYet`]; at its height stands this block, which nothing
    /// certifies.
    LeftProposal(B256),
}

impl HeadLook {
    /// The line about it, if one is due.
    pub fn line(&self, range: &VoidViews) -> Option<String> {
        match self {
            Self::Below => Some(format!("void views: head {} is below this store and was not checked", range.number)),
            Self::NotYet => Some(format!("void views: head {} is not here yet", range.number)),
            Self::LeftProposal(hash) => Some(format!(
                "void views: head {} is not here yet; {hash:#x}, which nothing certifies, stands at its height",
                range.number
            )),
            Self::Holds | Self::NoCertificate => None,
        }
    }
}

/// Looks for the block before the range. `commits`: block and view of the commit
/// certificates on record here. An error says why the store does not go with
/// the range.
pub fn settle_head(range: &VoidViews, layer: &LayerView, anchor: Option<&Anchor>, commits: &[(B256, u64)], first: bool) -> Result<HeadLook, String> {
    let VoidViews { number, hash, after, to } = *range;
    let headers = anchor.map(|anchor| anchor.headers.as_slice()).unwrap_or_default();
    let in_bundle = |height: u64| headers.iter().find(|(_, header)| header.number == height);
    let wrong = |there: B256, what: &str| Err(format!("block {number} of {what} is {there:#x}, not {hash:#x}"));

    // The commit certificates by their block, the anchor's among them.
    let commits: Vec<(B256, u64)> = commits.iter().copied().chain(anchor.map(|anchor| (anchor.qc.block_hash, anchor.qc.view))).collect();
    let left_proposal = layer.latest >= number
        && layer.at_head.as_ref().is_some_and(|header| !is_filler(header) && header.hash_slow() != hash)
        && layer.only_a_left_proposal(range, &commits);
    let head = if layer.latest >= number && !left_proposal {
        match &layer.at_head {
            None => return Err(format!("the execution layer does not serve its block {number}")),
            // Looked at once; the bundle's files need not be there later.
            Some(header) if is_filler(header) && !first => return Ok(HeadLook::Below),
            Some(header) if is_filler(header) => {
                let Some(lowest) = &layer.lowest else {
                    return Err(format!("the execution layer holds no block {number}, and none above it"));
                };
                let Some(anchor) = anchor else {
                    return Err(format!("the store begins at block {}, above block {number}, and has no anchor certificate", lowest.number));
                };
                let lowest_view = header_view(lowest).unwrap_or(0);
                if lowest_view <= to || anchor.qc.view <= to {
                    return Err(format!(
                        "the store begins at block {} of view {lowest_view} with an anchor of view {}: both have to be above view {to}",
                        lowest.number, anchor.qc.view
                    ));
                }
                return Ok(HeadLook::Below);
            }
            Some(header) if header.hash_slow() != hash => return wrong(header.hash_slow(), "the execution layer's chain"),
            Some(header) => header,
        }
    } else {
        match in_bundle(number) {
            None => {
                return Ok(match &layer.at_head {
                    Some(other) if left_proposal => HeadLook::LeftProposal(other.hash_slow()),
                    _ => HeadLook::NotYet,
                })
            }
            Some((there, _)) if *there != hash => return wrong(*there, "the bundle"),
            Some((_, header)) => header,
        }
    };
    let own_view = header_view(head).unwrap_or(0);
    if own_view > after {
        return Err(format!("block {number}:{hash:#x} is of view {own_view}, above view {after}, the last that counts by --consensus.void-views"));
    }

    // The commit certificates on it: in the block after it, on record, and the
    // anchor's own.
    let next = [layer.child.as_ref(), in_bundle(number + 1).map(|(_, header)| header)];
    let mut views: Vec<u64> = next
        .into_iter()
        .flatten()
        .filter_map(header_qc)
        .map(|qc| (qc.block_hash, qc.view))
        .chain(commits)
        // Above the range nothing is said of it.
        .filter_map(|(block, view)| (block == hash && view <= to).then_some(view))
        .collect();
    views.sort_unstable();
    match views.iter().find(|view| **view != after) {
        Some(view) => Err(format!("the commit certificate on block {number} is of view {view}, not {after}")),
        None if views.is_empty() => Ok(HeadLook::NoCertificate),
        None => Ok(HeadLook::Holds),
    }
}

/// The certificate in a header, decoded and not verified.
pub fn header_qc(header: &N42Header) -> Option<H2QuorumCertificate> {
    let extra = HeaderExtra::decode(&header.extra_data).ok().filter(|extra| !extra.qc.is_empty())?;
    // Certificate then seal, or the older form without a seal.
    decode_h2_qc(&extra.qc)
        .or_else(|_| decode_h2_qc(&header.extra_data[n42_h2_consensus::header_profile::EXTRA_MIN_LEN..]))
        .ok()
}

/// The view in the range that `header` names, by itself or by the certificate in
/// it.
pub fn void_view_of_header(range: &VoidViews, header: &N42Header) -> Option<u64> {
    header_view(header)
        .ok()
        .and_then(|view| range.of(view))
        .or_else(|| header_qc(header).and_then(|qc| range.of(qc.view)))
}

/// Whether a phone packet of `header` is refused; counted.
pub fn refuses_packet(gate: &VoidGate, header: &N42Header) -> bool {
    let range = gate.range();
    let wrong_head = header.number == range.number
        && (header.hash_slow() != range.hash || header_view(header).is_ok_and(|view| view > range.after));
    let other_parent = header.number.checked_sub(1) == Some(range.number) && header.parent_hash != range.hash;
    let view = void_view_of_header(range, header).or_else(|| (wrong_head || other_parent).then(|| header_view(header).unwrap_or(0)));
    gate.refuse(view).is_some()
}

/// Every quorum certificate in a message and in the TC beside it.
pub fn certificates_of_wire<'a>(message: &'a H2Message, high_tc: Option<&'a H2TimeoutCertificate>) -> Vec<&'a H2QuorumCertificate> {
    let mut found = match message {
        H2Message::Proposal(m) => std::iter::once(&m.justify_qc).chain(&m.prepare_qc).collect(),
        H2Message::Vote(m) | H2Message::CommitVote(m) => m.high_tc.iter().map(|tc| &tc.high_qc).collect(),
        H2Message::PrepareQc(m) => vec![&m.qc],
        H2Message::Decide(m) => vec![&m.commit_qc],
        H2Message::Timeout(m) => std::iter::once(&m.high_qc).chain(m.high_tc.iter().map(|tc| &tc.high_qc)).collect(),
        H2Message::NewView(m) => vec![&m.timeout_certificate.high_qc],
    };
    found.extend(high_tc.map(|tc| &tc.high_qc));
    found
}

/// The quorum certificate in a certificate that a peer answered with.
pub const fn certificate_of_answer(cert: &ViewReportCert) -> Option<&H2QuorumCertificate> {
    match cert {
        ViewReportCert::VoteQc(qc) | ViewReportCert::CommitQc(qc) => Some(qc),
        ViewReportCert::Tc(tc) => Some(&tc.high_qc),
        ViewReportCert::Jc(_) => None,
    }
}

/// The view in the range for which a message, or the TC beside it, is refused.
pub fn void_view_of_wire(range: &VoidViews, message: &H2Message, high_tc: Option<&H2TimeoutCertificate>) -> Option<u64> {
    let own = match message {
        H2Message::Proposal(m) => range
            .of(m.view)
            .or_else(|| range.of(m.justify_qc.view))
            .or_else(|| m.prepare_qc.as_ref().and_then(|qc| range.of(qc.view))),
        H2Message::Vote(m) | H2Message::CommitVote(m) => range.of(m.view),
        H2Message::PrepareQc(m) => range.of(m.view).or_else(|| range.of(m.qc.view)),
        H2Message::Decide(m) => range.of(m.view).or_else(|| range.of(m.commit_qc.view)),
        H2Message::Timeout(m) => range.of(m.high_qc.view),
        H2Message::NewView(m) => range.of(m.timeout_certificate.high_qc.view),
    };
    let beside = match message {
        H2Message::Vote(m) | H2Message::CommitVote(m) => m.high_tc.as_ref(),
        H2Message::Timeout(m) => m.high_tc.as_ref(),
        _ => None,
    };
    own.or_else(|| [beside, high_tc].into_iter().flatten().find_map(|tc| range.of(tc.high_qc.view)))
}

/// The commit certificates on record in `store`, as block and view.
pub fn commits_on_record(store: &ConsensusStore) -> Result<Vec<(B256, u64)>, VoidViewsStartError> {
    let mut commits = Vec::new();
    if let (_, Some(held)) = store.records_at_start()? {
        commits.push((held.last_committed_qc.block_hash, held.last_committed_qc.view));
    }
    if let Ok(Some(marker)) = committed_head_marker::read(&committed_head_marker::marker_path(store.dir()))
        && let Ok(qc) = decode_h2_qc(&marker.qc)
    {
        commits.push((qc.block_hash, qc.view));
    }
    Ok(commits)
}

/// What `store` and the chain hold of the range, named: a certificate or a
/// block. A `Timeout`, a `NewView` and the view entered may be in it. At the
/// `first` taking a vote on record may not, where the record tells it from a
/// Timeout.
pub fn held_in_range(
    range: &VoidViews,
    store: Option<&ConsensusStore>,
    layer: &LayerView,
    anchor: Option<&Anchor>,
    first: bool,
) -> Result<Option<String>, VoidViewsStartError> {
    let mut held: Vec<(String, u64)> = Vec::new();
    let of_header = |what: String, header: &N42Header| void_view_of_header(range, header).map(|view| (what, view));
    if let Some(other) = layer.at_head.as_ref().filter(|header| header.number == range.number && header.hash_slow() != range.hash) {
        held.extend(of_header(format!("block {} of the execution layer's chain", other.number), other));
    }
    for child in layer.child.iter().chain(&layer.above) {
        held.extend(of_header(format!("block {} of the execution layer's chain", child.number), child));
    }
    if let Some(anchor) = anchor {
        held.push(("the bundle's anchor".to_owned(), anchor.qc.view));
        held.extend(anchor.headers.iter().filter_map(|(_, header)| of_header(format!("block {} of the bundle", header.number), header)));
    }
    if let Some(store) = store {
        let (record, checkpoint) = store.records_at_start()?;
        let of_qc = |what: &str, qc: &QuorumCertificate| (what.to_owned(), qc.view);
        held.extend(record.locked_qc.as_ref().map(|qc| of_qc("the lock in the vote log", qc)));
        held.extend(record.entry_certificates().iter().filter_map(|cert| match cert {
            EntryCertificate::Qc(qc) => Some(of_qc("an entry certificate", qc)),
            EntryCertificate::Tc(tc) => Some(of_qc("the high QC of an entry certificate", &tc.high_qc)),
            EntryCertificate::Jc(_) => None,
        }));
        // A Timeout raises both marks to its view, so a vote shows only where
        // its mark is the higher one; a commit vote shows by its lock, looked
        // at above.
        let vote = |what: &str, vote: u64, commit: u64| (vote > commit).then(|| (what.to_owned(), vote));
        if first {
            held.extend(vote("a vote on record", record.last_vote_view, record.last_commit_vote_view));
        }
        if let Some(checkpoint) = &checkpoint {
            held.push(of_qc("the checkpoint's lock", &checkpoint.locked_qc));
            held.push(of_qc("the checkpoint's last commit", &checkpoint.last_committed_qc));
            if first {
                held.extend(vote("a vote in the checkpoint", checkpoint.last_voted_view, checkpoint.last_commit_voted_view));
            }
        }
        let marker_path = committed_head_marker::marker_path(store.dir());
        if let Ok(Some(marker)) = committed_head_marker::read(&marker_path) {
            held.extend(decode_h2_qc(&marker.qc).ok().map(|qc| ("the committed-head marker".to_owned(), qc.view)));
        }
        if let Ok(Some(record)) = first_commit_file::read(&first_commit_file::first_commit_path(&marker_path)) {
            let certificates = std::iter::once(&record.commit).chain(record.locks.iter().map(|(_, qc)| qc));
            held.extend(certificates.filter_map(|qc| decode_h2_qc(qc).ok()).map(|qc| ("the record of the first commit".to_owned(), qc.view)));
        }
        let journal = crate::block_journal::header_views(&store.dir().join(crate::block_journal::JOURNAL_DIR));
        held.extend(journal.headers.iter().filter_map(|(_, header)| of_header(format!("journalled block {}", header.number), header)));
        let blocks = crate::handover::start::handed_headers(store.dir());
        held.extend(blocks.iter().filter_map(|header| of_header(format!("handed block {}", header.number), header)));
    }
    Ok(held.into_iter().find(|(_, view)| range.contains(*view)).map(|(what, view)| holds(range, &what, view)))
}

fn holds(range: &VoidViews, what: &str, view: u64) -> String {
    format!("{what} is of view {view}, inside the void views {} to {}; nothing was changed here", range.after + 1, range.to)
}

/// The same of a handover file.
pub fn handed_in_range(range: &VoidViews, member: &Member, handed: &(Handover, HandoverStart)) -> Result<Option<String>, VoidViewsStartError> {
    let (file, start) = handed;
    let mut held = vec![
        ("the lock of the handover file", start.verified.lock.view),
        ("the certificate given for its lock", start.lock.view),
        ("the commit of the handover file", start.verified.commit.as_ref().map_or(0, |commit| commit.qc.view)),
    ];
    for entry in &start.verified.blocks {
        let block = file.block(member, entry).map_err(|err| VoidViewsStartError::Refused(err.to_string()))?;
        held.push(("a block of the handover file", block.view));
    }
    Ok(held.into_iter().find(|(_, view)| range.contains(*view)).map(|(what, view)| holds(range, what, view)))
}

/// What a start does about the range before the engine exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoidStart {
    /// The range.
    pub range: VoidViews,
    /// Taken for the first time.
    pub first: bool,
    /// What was found of the block before it.
    pub look: HeadLook,
}

impl VoidStart {
    /// Every check of a start but the handover file's. `None` without a range.
    /// Reads only.
    pub async fn check<E: ExecutionLayer>(
        dir: Option<&Path>,
        store: Option<&ConsensusStore>,
        given: Option<VoidViews>,
        floor: Option<u64>,
        head: Option<&FirstStartHead>,
        el: &E,
    ) -> Result<Option<Self>, VoidViewsStartError> {
        let Some((range, first)) = range_of_start(dir, given)? else { return Ok(None) };
        check_command(&range, floor, head)?;
        let layer = LayerView::read(el, &range).await?;
        let anchor = dir.and_then(Anchor::read);
        if let Some(held) = held_in_range(&range, store, &layer, anchor.as_ref(), first)? {
            return Err(VoidViewsStartError::Refused(held));
        }
        let commits = store.map(commits_on_record).transpose()?.unwrap_or_default();
        let look = settle_head(&range, &layer, anchor.as_ref(), &commits, first).map_err(VoidViewsStartError::Refused)?;
        if first && look == HeadLook::NoCertificate {
            return Err(VoidViewsStartError::Refused(format!(
                "no commit certificate on block {} is here, so its view {} cannot be checked",
                range.number, range.after
            )));
        }
        Ok(Some(Self { range, first, look }))
    }
}

#[cfg(test)]
#[path = "void_views_tests.rs"]
mod tests;
