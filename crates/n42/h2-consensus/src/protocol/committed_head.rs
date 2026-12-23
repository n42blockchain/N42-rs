// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The committed-head vote rule (Profile 1): every block-endorsing signature
//! -- the Round-1 vote, the commit vote (the leader's own too), the proposal
//! and the leader's self-vote -- must extend this node's committed head C.
//! The verdict is allow, refuse or wait; a wait never passes.
//!
//! C comes only from commits verified on the commit domain: this engine's
//! own commit (a CommitQC it formed or a Decide it verified) and the
//! sources the service verified and handed over
//! ([`super::ConsensusEngine::note_verified_commit`]). Heights come only
//! from header links whose hash the service checked
//! ([`super::ConsensusEngine::note_header_link`]).
//!
//! Two verified commits on one chain are normal (C is the higher). Two
//! verified commits where neither is an ancestor of the other are a
//! conflict: reported to the service, which enters the safety halt. A
//! relation that cannot be decided (a link missing, the walk bound) is a
//! wait: votes wait and the relation is checked again when a link or a
//! commit arrives. It never halts and never allows.
//!
//! The rule is a further AND before the vote-log write and the signature;
//! signing bytes, the wire and QC formation are unchanged. Timeouts,
//! NewView and view reports are not gated.

use std::collections::{HashMap, VecDeque};

use alloy_primitives::B256;
use n42_h2_primitives::consensus::{PrepareQC, QuorumCertificate, ViewNumber};

/// Steps a vote's ancestry walk takes at most; beyond it the vote waits.
pub const VOTE_WALK_BOUND: u64 = 1280;

/// Header links kept (hash -> height, parent). Also the bound of the walk
/// that relates two verified commits.
pub const MAX_LINKS: usize = 16_384;

/// Verified commits whose place against C is not decided yet; the oldest
/// is dropped past this (the newest decide the head).
pub const MAX_PENDING: usize = 16;

/// This node's committed head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedHead {
    /// No verified source and the store is not empty: every endorsement
    /// waits until a verified commit sets C.
    Unavailable,
    /// A truly empty store on a chain at block 0: only height-1 children of
    /// the genesis block are allowed until the first commit.
    Genesis,
    /// The highest verified commit.
    Known {
        /// The block.
        hash: B256,
        /// Its height, from a hash-checked header link.
        height: u64,
    },
}

/// The rule's answer for one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChVerdict {
    /// The block is C, extends C, or is C's ancestor.
    Allow,
    /// The block provably does not extend C.
    Refuse(&'static str),
    /// Not decidable now (missing link, walk bound, no C yet, a verified
    /// commit not placed yet, the marker write failed).
    Wait(&'static str),
}

/// Two verified commits on different chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChConflict {
    /// The committed head's block and height.
    pub head: (B256, u64),
    /// The QC behind the committed head, when known.
    pub head_qc: Option<QuorumCertificate>,
    /// The other verified commit's block and height.
    pub other: (B256, u64),
    /// Its QC.
    pub other_qc: QuorumCertificate,
}

/// A signature the rule holds back, re-checked on every event, header link
/// and commit; dropped on a view change (one slot).
#[derive(Debug, Clone)]
pub(super) enum ChHold {
    Round1 { view: ViewNumber, block_hash: B256 },
    CommitVote(Box<PrepareQC>),
    LeaderCommitVote { view: ViewNumber, block_hash: B256 },
    OwnBlock { view: ViewNumber, block_hash: B256, tx_root_hash: Option<B256> },
}

impl ChHold {
    pub(super) const fn view(&self) -> ViewNumber {
        match self {
            Self::Round1 { view, .. } | Self::LeaderCommitVote { view, .. } | Self::OwnBlock { view, .. } => *view,
            Self::CommitVote(pqc) => pqc.view,
        }
    }
}

/// How block `a` relates to block `b`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    /// `a` is `b` or a descendant of it.
    Extends,
    /// `a` is a strict ancestor of `b`.
    Ancestor,
    /// Neither: different chains.
    Conflict,
    /// A link is missing or the walk is too long.
    Undecided,
}

/// The rule's state (see the module documentation).
#[derive(Debug)]
pub(super) struct CommittedHeadRule {
    /// On: the service enabled it (Profile 1).
    pub(super) active: bool,
    head: CommittedHead,
    head_qc: Option<QuorumCertificate>,
    pending: VecDeque<(B256, QuorumCertificate)>,
    links: HashMap<B256, (u64, B256)>,
    link_fifo: VecDeque<B256>,
    /// The service could not write the marker of the last commit: every
    /// endorsement waits until a write succeeds (fail closed).
    pub(super) write_blocked: bool,
    conflict: Option<ChConflict>,
    pub(super) hold: Option<ChHold>,
}

impl Default for CommittedHeadRule {
    fn default() -> Self {
        Self {
            active: false,
            head: CommittedHead::Unavailable,
            head_qc: None,
            pending: VecDeque::new(),
            links: HashMap::new(),
            link_fifo: VecDeque::new(),
            write_blocked: false,
            conflict: None,
            hold: None,
        }
    }
}

impl CommittedHeadRule {
    pub(super) const fn head(&self) -> CommittedHead {
        self.head
    }

    pub(super) const fn conflict(&self) -> Option<&ChConflict> {
        self.conflict.as_ref()
    }

    /// The CommitQC that placed C (none at genesis or unavailable).
    pub(super) const fn head_qc(&self) -> Option<&QuorumCertificate> {
        self.head_qc.as_ref()
    }

    /// The pending commits (not yet placed against C): the block and its
    /// height when its header link is known.
    pub(super) fn pending_commits(&self) -> Vec<(B256, Option<u64>)> {
        self.pending.iter().map(|(hash, _)| (*hash, self.links.get(hash).map(|(height, _)| *height))).collect()
    }

    pub(super) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// The empty-store start: C = genesis. Only from `Unavailable` with
    /// nothing pending (a verified source always wins).
    pub(super) fn set_genesis(&mut self) {
        if self.head == CommittedHead::Unavailable && self.pending.is_empty() {
            self.head = CommittedHead::Genesis;
        }
    }

    /// A header link whose hash the caller checked.
    pub(super) fn note_link(&mut self, hash: B256, height: u64, parent: B256) {
        if self.links.insert(hash, (height, parent)).is_none() {
            self.link_fifo.push_back(hash);
            while self.link_fifo.len() > MAX_LINKS {
                if let Some(old) = self.link_fifo.pop_front() {
                    self.links.remove(&old);
                }
            }
        }
        self.resolve();
    }

    /// A verified commit of `hash` (its QC names it or a descendant the
    /// caller hash-linked down to it).
    pub(super) fn note_commit(&mut self, hash: B256, qc: QuorumCertificate) {
        if matches!(self.head, CommittedHead::Known { hash: head, .. } if head == hash) {
            return;
        }
        if self.pending.iter().any(|(pending, _)| *pending == hash) {
            return;
        }
        self.pending.push_back((hash, qc));
        while self.pending.len() > MAX_PENDING {
            if let Some((dropped, _)) = self.pending.pop_front() {
                tracing::warn!(target: "n42::cl::committed_head", %dropped, "too many verified commits not placed against the committed head; dropping the oldest");
            }
        }
        self.resolve();
    }

    /// Places every pending commit whose relation to C is decidable, lowest
    /// first: one that extends C becomes C, one at or below C on its chain
    /// is dropped, one on another chain is a conflict (kept pending: votes
    /// keep waiting, the service halts). Strict: hash-checked links only.
    fn resolve(&mut self) {
        loop {
            let mut placed = false;
            let mut order: Vec<(usize, u64)> = self
                .pending
                .iter()
                .enumerate()
                .filter_map(|(i, (hash, _))| self.links.get(hash).map(|(height, _)| (i, *height)))
                .collect();
            order.sort_by_key(|(_, height)| *height);
            for (index, height) in order {
                let (hash, qc) = self.pending[index].clone();
                match self.head {
                    CommittedHead::Unavailable | CommittedHead::Genesis => {
                        self.head = CommittedHead::Known { hash, height };
                        self.head_qc = Some(qc);
                        self.pending.remove(index);
                        placed = true;
                    }
                    CommittedHead::Known { hash: head, height: head_height } => {
                        match self.relation(hash, height, head, head_height, MAX_LINKS as u64) {
                            Relation::Extends => {
                                if hash != head {
                                    self.head = CommittedHead::Known { hash, height };
                                    self.head_qc = Some(qc);
                                }
                                self.pending.remove(index);
                                placed = true;
                            }
                            Relation::Ancestor => {
                                self.pending.remove(index);
                                placed = true;
                            }
                            Relation::Conflict => {
                                if self.conflict.is_none() {
                                    tracing::error!(target: "n42::cl::committed_head", head = %head, head_height,
                                        other = %hash, other_height = height,
                                        "two verified commits on different chains: no vote extends both");
                                    self.conflict = Some(ChConflict {
                                        head: (head, head_height),
                                        head_qc: self.head_qc.clone(),
                                        other: (hash, height),
                                        other_qc: qc,
                                    });
                                }
                            }
                            Relation::Undecided => {}
                        }
                    }
                }
                if placed {
                    break;
                }
            }
            if !placed {
                return;
            }
        }
    }

    /// The height and parent of `hash`, from its hash-checked link.
    pub(super) fn link(&self, hash: &B256) -> Option<(u64, B256)> {
        self.links.get(hash).copied()
    }

    /// The parent and height of `hash`: its link; with `loose`, else the
    /// parent the import recorded under a linked parent.
    pub(super) fn step(&self, hash: B256, imported_parents: Option<&HashMap<B256, B256>>) -> Option<(u64, B256)> {
        if let Some(link) = self.links.get(&hash) {
            return Some(*link);
        }
        let parent = *imported_parents?.get(&hash)?;
        let (parent_height, _) = self.links.get(&parent)?;
        Some((parent_height + 1, parent))
    }

    /// The block at height `at` on `from`'s chain (`from` at `from_height`),
    /// by links, at most `bound` steps.
    fn ancestor_at(
        &self,
        from: B256,
        from_height: u64,
        at: u64,
        bound: u64,
        imported_parents: Option<&HashMap<B256, B256>>,
    ) -> Option<B256> {
        if at > from_height || from_height - at > bound {
            return None;
        }
        let mut cursor = from;
        let mut height = from_height;
        while height > at {
            let (h, parent) = self.step(cursor, imported_parents)?;
            if h != height {
                return None;
            }
            cursor = parent;
            height -= 1;
        }
        Some(cursor)
    }

    fn relation(&self, a: B256, a_height: u64, b: B256, b_height: u64, bound: u64) -> Relation {
        self.relation_with(a, a_height, b, b_height, bound, None)
    }

    fn relation_with(
        &self,
        a: B256,
        a_height: u64,
        b: B256,
        b_height: u64,
        bound: u64,
        imported_parents: Option<&HashMap<B256, B256>>,
    ) -> Relation {
        if a == b {
            return Relation::Extends;
        }
        if a_height == b_height {
            return Relation::Conflict;
        }
        if a_height > b_height {
            match self.ancestor_at(a, a_height, b_height, bound, imported_parents) {
                Some(found) if found == b => Relation::Extends,
                Some(_) => Relation::Conflict,
                None => Relation::Undecided,
            }
        } else {
            match self.ancestor_at(b, b_height, a_height, bound, imported_parents) {
                Some(found) if found == a => Relation::Ancestor,
                Some(_) => Relation::Conflict,
                None => Relation::Undecided,
            }
        }
    }

    /// Whether `block` is known not to be on the chain that ends in `tip`.
    pub(super) fn is_off_chain(&self, block: B256, tip: B256, imported_parents: &HashMap<B256, B256>) -> bool {
        let (Some((height, _)), Some((tip_height, _))) =
            (self.step(block, Some(imported_parents)), self.step(tip, Some(imported_parents)))
        else {
            return false;
        };
        matches!(
            self.relation_with(tip, tip_height, block, height, VOTE_WALK_BOUND, Some(imported_parents)),
            Relation::Ancestor | Relation::Conflict
        )
    }

    /// The first block whose header link the rule lacks on the way from
    /// `from` down to C's height (or `from` itself when C is not known):
    /// what the service fetches from the execution layer so a wait can end.
    fn missing_below(&self, from: B256, imported_parents: Option<&HashMap<B256, B256>>) -> Option<B256> {
        let floor = match self.head {
            CommittedHead::Known { height, .. } => height,
            _ => u64::MAX,
        };
        let mut cursor = from;
        for _ in 0..=VOTE_WALK_BOUND {
            let (height, parent) = match self.step(cursor, imported_parents) {
                Some(step) => step,
                None => return Some(cursor),
            };
            if height <= floor.saturating_add(1) || floor == u64::MAX {
                return None;
            }
            cursor = parent;
        }
        None
    }

    /// See [`Self::missing_below`]: for every pending commit, then `block`.
    pub(super) fn missing_link(&self, block: Option<B256>, imported_parents: &HashMap<B256, B256>) -> Option<B256> {
        if !self.active {
            return None;
        }
        for (hash, _) in &self.pending {
            if let Some(missing) = self.missing_below(*hash, None) {
                return Some(missing);
            }
        }
        block.and_then(|block| self.missing_below(block, Some(imported_parents)))
    }

    /// The verdict for endorsing `block` (`genesis`: the genesis block's
    /// hash; `imported_parents`: the parents the import recorded).
    pub(super) fn verdict(&self, block: B256, genesis: B256, imported_parents: &HashMap<B256, B256>) -> ChVerdict {
        if !self.active {
            return ChVerdict::Allow;
        }
        if self.write_blocked {
            return ChVerdict::Wait("committed-head marker write failed");
        }
        if !self.pending.is_empty() {
            return ChVerdict::Wait("a verified commit is not placed against the committed head yet");
        }
        let Some((height, parent)) = self.step(block, Some(imported_parents)) else {
            return ChVerdict::Wait("the block's height is not known");
        };
        match self.head {
            CommittedHead::Unavailable => ChVerdict::Wait("no verified committed head"),
            CommittedHead::Genesis => {
                if genesis == B256::ZERO {
                    ChVerdict::Wait("the genesis block is not known")
                } else if height == 1 && parent == genesis {
                    ChVerdict::Allow
                } else if height == 1 {
                    ChVerdict::Refuse("a height-1 block that is not a child of genesis")
                } else {
                    ChVerdict::Wait("no commit yet: only height 1 is allowed")
                }
            }
            CommittedHead::Known { hash, height: head_height } => {
                match self.relation_with(block, height, hash, head_height, VOTE_WALK_BOUND, Some(imported_parents)) {
                    Relation::Extends | Relation::Ancestor => ChVerdict::Allow,
                    Relation::Conflict => ChVerdict::Refuse("the block does not extend the committed head"),
                    Relation::Undecided => ChVerdict::Wait("the block's ancestry to the committed head is not known"),
                }
            }
        }
    }

    /// The verdict for a block still to be built on `parent` (the leader's
    /// reservation before the seal): the child extends C only when the
    /// parent is C or extends it.
    pub(super) fn child_verdict(&self, parent: B256, genesis: B256, imported_parents: &HashMap<B256, B256>) -> ChVerdict {
        if !self.active {
            return ChVerdict::Allow;
        }
        if self.write_blocked {
            return ChVerdict::Wait("committed-head marker write failed");
        }
        if !self.pending.is_empty() {
            return ChVerdict::Wait("a verified commit is not placed against the committed head yet");
        }
        let parent = if parent == B256::ZERO { genesis } else { parent };
        match self.head {
            CommittedHead::Unavailable => ChVerdict::Wait("no verified committed head"),
            CommittedHead::Genesis => {
                if genesis != B256::ZERO && parent == genesis {
                    ChVerdict::Allow
                } else {
                    ChVerdict::Wait("no commit yet: only children of genesis")
                }
            }
            CommittedHead::Known { hash, height: head_height } => {
                if parent == hash {
                    return ChVerdict::Allow;
                }
                let Some((height, _)) = self.step(parent, Some(imported_parents)) else {
                    if parent == genesis {
                        return ChVerdict::Refuse("building on genesis below the committed head");
                    }
                    return ChVerdict::Wait("the parent's height is not known");
                };
                match self.relation_with(parent, height, hash, head_height, VOTE_WALK_BOUND, Some(imported_parents)) {
                    Relation::Extends => ChVerdict::Allow,
                    Relation::Ancestor | Relation::Conflict => {
                        ChVerdict::Refuse("the parent is not the committed head or a descendant")
                    }
                    Relation::Undecided => ChVerdict::Wait("the parent's ancestry to the committed head is not known"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn qc(view: u64, block: B256) -> QuorumCertificate {
        let mut qc = QuorumCertificate::genesis();
        qc.view = view;
        qc.block_hash = block;
        qc
    }

    /// genesis(0x01) <- a1(0x11) <- a2(0x12) <- a3(0x13); b2(0x22) on a1.
    fn chain() -> CommittedHeadRule {
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        rule.note_link(h(0x11), 1, h(0x01));
        rule.note_link(h(0x12), 2, h(0x11));
        rule.note_link(h(0x13), 3, h(0x12));
        rule.note_link(h(0x22), 2, h(0x11));
        rule.note_link(h(0x23), 3, h(0x22));
        rule
    }

    #[test]
    fn different_heights_on_one_chain_take_the_higher_and_never_halt() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        rule.note_commit(h(0x11), qc(3, h(0x11)));
        rule.note_commit(h(0x13), qc(7, h(0x13)));
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x13), height: 3 });
        assert!(rule.conflict().is_none());
    }

    #[test]
    fn two_commits_neither_ancestor_of_the_other_are_a_conflict() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        rule.note_commit(h(0x23), qc(9, h(0x23)));
        let conflict = rule.conflict().expect("conflict");
        assert_eq!(conflict.head, (h(0x12), 2));
        assert_eq!(conflict.other, (h(0x23), 3));
        // Votes keep waiting; the head is not moved onto the other chain.
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x12), height: 2 });
        assert!(matches!(rule.verdict(h(0x13), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
    }

    #[test]
    fn an_undecidable_relation_waits_and_is_rechecked_never_halts_never_allows() {
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        rule.note_link(h(0x11), 1, h(0x01));
        rule.note_commit(h(0x11), qc(3, h(0x11)));
        // A verified commit whose header is not held: wait.
        rule.note_commit(h(0x13), qc(7, h(0x13)));
        assert!(rule.conflict().is_none());
        assert!(matches!(rule.verdict(h(0x11), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        // Its header arrives, the link between is still missing: wait.
        rule.note_link(h(0x13), 3, h(0x12));
        assert!(rule.conflict().is_none());
        assert_eq!(rule.pending_len(), 1);
        assert!(matches!(rule.verdict(h(0x13), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        // The missing link arrives: placed, no halt.
        rule.note_link(h(0x12), 2, h(0x11));
        assert_eq!(rule.head(), CommittedHead::Known { hash: h(0x13), height: 3 });
        assert!(rule.conflict().is_none());
        assert_eq!(rule.verdict(h(0x13), h(0x01), &HashMap::new()), ChVerdict::Allow);
    }

    #[test]
    fn a_walk_past_the_bound_waits() {
        let mut rule = CommittedHeadRule { active: true, ..Default::default() };
        let mut parent = h(0x01);
        let mut hashes = Vec::new();
        for n in 1..=(VOTE_WALK_BOUND + 3) {
            let hash = B256::from(alloy_primitives::U256::from(1_000_000 + n));
            rule.note_link(hash, n, parent);
            hashes.push(hash);
            parent = hash;
        }
        rule.note_commit(hashes[0], qc(2, hashes[0]));
        let far = *hashes.last().expect("chain");
        assert!(matches!(rule.verdict(far, h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        assert_eq!(rule.verdict(hashes[5], h(0x01), &HashMap::new()), ChVerdict::Allow);
    }

    #[test]
    fn a_sibling_above_the_committed_height_is_refused_by_ancestry() {
        // True negative control: b3 (0x23) is ABOVE C's height (2) and is
        // refused because its ancestor at height 2 is b2, not because of
        // its height.
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        assert!(matches!(rule.verdict(h(0x23), h(0x01), &HashMap::new()), ChVerdict::Refuse(_)));
        assert_eq!(rule.verdict(h(0x13), h(0x01), &HashMap::new()), ChVerdict::Allow);
        // At or below C's height: only C's chain.
        assert_eq!(rule.verdict(h(0x11), h(0x01), &HashMap::new()), ChVerdict::Allow);
        assert!(matches!(rule.verdict(h(0x22), h(0x01), &HashMap::new()), ChVerdict::Refuse(_)));
        // The leader's build: on C or above it only.
        assert_eq!(rule.child_verdict(h(0x12), h(0x01), &HashMap::new()), ChVerdict::Allow);
        assert!(matches!(rule.child_verdict(h(0x11), h(0x01), &HashMap::new()), ChVerdict::Refuse(_)));
        assert!(matches!(rule.child_verdict(B256::ZERO, h(0x01), &HashMap::new()), ChVerdict::Refuse(_)));
    }

    #[test]
    fn genesis_allows_height_one_only_and_unavailable_never_allows() {
        let mut rule = chain();
        assert!(matches!(rule.verdict(h(0x11), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        assert!(matches!(rule.child_verdict(B256::ZERO, h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        rule.set_genesis();
        assert_eq!(rule.verdict(h(0x11), h(0x01), &HashMap::new()), ChVerdict::Allow);
        assert!(matches!(rule.verdict(h(0x12), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        assert_eq!(rule.child_verdict(B256::ZERO, h(0x01), &HashMap::new()), ChVerdict::Allow);
        // The first commit moves C off genesis.
        rule.note_commit(h(0x11), qc(1, h(0x11)));
        assert_eq!(rule.verdict(h(0x12), h(0x01), &HashMap::new()), ChVerdict::Allow);
    }

    #[test]
    fn a_failed_marker_write_makes_every_verdict_wait() {
        let mut rule = chain();
        rule.note_commit(h(0x12), qc(5, h(0x12)));
        rule.write_blocked = true;
        assert!(matches!(rule.verdict(h(0x13), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        assert!(matches!(rule.child_verdict(h(0x12), h(0x01), &HashMap::new()), ChVerdict::Wait(_)));
        rule.write_blocked = false;
        assert_eq!(rule.verdict(h(0x13), h(0x01), &HashMap::new()), ChVerdict::Allow);
    }
}
