// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The forkchoice's `safe` and `finalized` hashes under HotStuff-2
//! (`docs/PHASE_D_DEFERRED_EXECUTION.md` section 17).
//!
//! | Tag | Meaning (`split`, the default) |
//! |---|---|
//! | `latest` (head) | committed by consensus |
//! | `safe` | execution certified: the block's execution fields are in a committed child's header (deferred execution), or the block itself was committed by import-gated votes (before the fork) |
//! | `finalized` | certified **and** at or below this node's last persisted block |
//!
//! `finalized` trails `safe`, which trails the head, and neither ever moves
//! backwards. `N42_SETTLEMENT_TAGS=legacy` sends head = safe = finalized =
//! the committed block, as every release before this one did.
//!
//! All of this is node-local Engine API state: nothing here changes what a
//! validator signs, sends or checks.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use alloy_primitives::B256;
use tracing::{debug, warn};

/// The environment variable that picks the [`SettlementTags`] mode.
pub const SETTLEMENT_TAGS_ENV: &str = "N42_SETTLEMENT_TAGS";

/// What the forkchoice's `safe` and `finalized` hashes mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettlementTags {
    /// `safe` = certified, `finalized` = certified and persisted here.
    #[default]
    Split,
    /// head = safe = finalized = the committed block (the behaviour before
    /// the split), for A/B legs.
    Legacy,
}

/// Parses an [`SETTLEMENT_TAGS_ENV`] value; unset or empty is the default.
pub fn parse_settlement_tags(value: Option<&str>) -> Result<SettlementTags, String> {
    match value.map(str::trim) {
        None | Some("") | Some("split") => Ok(SettlementTags::Split),
        Some("legacy") => Ok(SettlementTags::Legacy),
        Some(other) => Err(format!("{SETTLEMENT_TAGS_ENV}={other}: expected split or legacy")),
    }
}

/// [`SETTLEMENT_TAGS_ENV`], read once. A value that does not parse is
/// reported and the default is used.
pub fn settlement_tags() -> SettlementTags {
    static MODE: std::sync::OnceLock<SettlementTags> = std::sync::OnceLock::new();
    *MODE.get_or_init(|| {
        let raw = std::env::var(SETTLEMENT_TAGS_ENV).ok();
        parse_settlement_tags(raw.as_deref()).unwrap_or_else(|err| {
            warn!(target: "n42.h2.el", %err, "using the default settlement tags (split)");
            SettlementTags::Split
        })
    })
}

/// This node's last persisted block, as its execution layer reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistedHeight {
    /// The block number of the last persisted canonical block.
    Known(u64),
    /// Not known right now (no reading yet, or the last one failed):
    /// `finalized` holds where it is.
    Unknown,
    /// The execution layer does not report it at all (an execution layer
    /// without the method): `finalized` follows `safe`, and the node says so
    /// once.
    NotReported,
}

/// Reads [`PersistedHeight`]; called on the consensus loop, so it must not
/// block (the node's is an atomic a poller fills).
pub type PersistedSource = Arc<dyn Fn() -> PersistedHeight + Send + Sync>;

/// A block on the committed chain, by number and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    /// Block number.
    pub number: u64,
    /// Block hash.
    pub hash: B256,
}

/// The safe and finalized blocks an execution layer holds right now (its
/// `eth_getBlockByNumber("safe" / "finalized")`); `None` where it holds none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeldTags {
    /// The safe block.
    pub safe: Option<Tag>,
    /// The finalized block.
    pub finalized: Option<Tag>,
}

/// What the driver knows about a block's place in the chain.
#[derive(Debug, Clone, Copy)]
struct Link {
    number: u64,
    parent: B256,
    timestamp: u64,
}

/// Number, parent and timestamp of the blocks the driver has seen, bounded,
/// so a tag can be checked against a head and walked down to a height
/// without asking the execution layer.
#[derive(Debug)]
struct Lineage {
    links: HashMap<B256, Link>,
    order: VecDeque<B256>,
}

impl Lineage {
    /// Enough for reth's persistence backpressure bound on the fleet
    /// (1024 unpersisted blocks) with room for side blocks.
    const CAP: usize = 4096;

    fn new() -> Self {
        Self { links: HashMap::new(), order: VecDeque::new() }
    }

    fn note(&mut self, hash: B256, link: Link) {
        if self.links.insert(hash, link).is_none() {
            self.order.push_back(hash);
            while self.order.len() > Self::CAP {
                if let Some(oldest) = self.order.pop_front() {
                    self.links.remove(&oldest);
                }
            }
        }
    }

    fn get(&self, hash: &B256) -> Option<Link> {
        self.links.get(hash).copied()
    }

    /// The ancestor of `hash` (or `hash` itself) at `number`, if every link
    /// between them is known.
    fn ancestor_at(&self, hash: B256, number: u64) -> Option<B256> {
        let mut current = hash;
        loop {
            let link = self.get(&current)?;
            if link.number == number {
                return Some(current);
            }
            if link.number < number {
                return None;
            }
            if link.number - 1 == number {
                return Some(link.parent);
            }
            current = link.parent;
        }
    }
}

/// The driver's settlement state: the mode, the two tags, and what they are
/// derived from.
pub(crate) struct Settlement {
    mode: SettlementTags,
    safe: Option<Tag>,
    finalized: Option<Tag>,
    /// The floor this node set explicitly ([`Self::set_floor_at`]): genesis
    /// on a fresh chain, a bundle's pivot on the first start from it. No
    /// forkchoice carries a tag below it, and a tag at height 0 goes out
    /// only when this is the genesis floor.
    floor: Option<Tag>,
    /// The safe and finalized heights the execution layer already held when
    /// this node started ([`Self::set_held`]): what reth persisted from an
    /// earlier run or from the snapshot init. No forkchoice carries a tag
    /// below them; it carries zero ("unchanged") instead.
    held_safe: Option<u64>,
    held_finalized: Option<u64>,
    lineage: Lineage,
    persisted: Option<PersistedSource>,
    said_not_reported: bool,
    /// Profile 1: `finalized` is certified *and persisted here*, so an
    /// execution layer that reports no persisted height holds it rather than
    /// letting it follow `safe`.
    needs_reported_persistence: bool,
}

impl std::fmt::Debug for Settlement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settlement")
            .field("mode", &self.mode)
            .field("safe", &self.safe)
            .field("finalized", &self.finalized)
            .field("floor", &self.floor)
            .field("held", &(self.held_safe, self.held_finalized))
            .field("lineage", &self.lineage.links.len())
            .field("persisted", &self.persisted.is_some())
            .finish()
    }
}

impl Settlement {
    pub(crate) fn new(mode: SettlementTags) -> Self {
        Self {
            mode,
            safe: None,
            finalized: None,
            floor: None,
            held_safe: None,
            held_finalized: None,
            lineage: Lineage::new(),
            persisted: None,
            said_not_reported: false,
            needs_reported_persistence: false,
        }
    }

    /// See the field.
    pub(crate) fn set_needs_reported_persistence(&mut self, on: bool) {
        self.needs_reported_persistence = on;
    }

    pub(crate) const fn mode(&self) -> SettlementTags {
        self.mode
    }

    pub(crate) fn set_mode(&mut self, mode: SettlementTags) {
        self.mode = mode;
    }

    /// The persisted height the installed source reads now.
    pub(crate) fn persisted_height(&self) -> PersistedHeight {
        self.persisted.as_ref().map_or(PersistedHeight::NotReported, |read| read())
    }

    pub(crate) fn set_persisted(&mut self, source: PersistedSource) {
        self.persisted = Some(source);
    }

    /// Both tags start at `genesis` (block 0): a fresh chain, where genesis
    /// is certified and persisted by definition. A restarted node sets no
    /// floor: until the first commit moves them, its forkchoices carry zero
    /// tags, which the engine reads as "unchanged", so the tags it restored
    /// from disk stay as they are rather than being sent back to genesis.
    pub(crate) fn set_floor(&mut self, genesis: B256) {
        self.set_floor_at(Tag { number: 0, hash: genesis });
    }

    /// Both tags start at `floor`, a block that is committed, certified and
    /// persisted here: genesis on a fresh chain, or the pivot of a CP1
    /// snapshot bundle on the node's first start from it. They hold it as a
    /// high-water mark: a commit only moves them above it (a commit of the
    /// pivot's child certifies the pivot itself and keeps it). A tag already
    /// set is left as it is, and so is a floor already set.
    pub(crate) fn set_floor_at(&mut self, floor: Tag) {
        if self.floor.is_none() {
            self.floor = Some(floor);
        }
        if self.safe.is_none() {
            self.safe = Some(floor);
        }
        if self.finalized.is_none() {
            self.finalized = Some(floor);
        }
    }

    /// The safe and finalized heights the execution layer holds at the
    /// start. A forkchoice never names a tag below them (it sends zero, which
    /// leaves the execution layer's tag where it is): a tag the execution
    /// layer accepted is never moved back, whatever this node derives.
    pub(crate) fn set_held(&mut self, safe: Option<u64>, finalized: Option<u64>) {
        self.held_safe = safe;
        self.held_finalized = finalized;
    }

    /// See [`Self::set_floor_at`].
    pub(crate) const fn floor(&self) -> Option<Tag> {
        self.floor
    }

    pub(crate) const fn safe(&self) -> Option<Tag> {
        self.safe
    }

    pub(crate) const fn finalized(&self) -> Option<Tag> {
        self.finalized
    }

    /// Records a block's number, parent and timestamp.
    pub(crate) fn note(&mut self, hash: B256, number: u64, parent: B256, timestamp: u64) {
        self.lineage.note(hash, Link { number, parent, timestamp });
    }

    /// The number of a block whose place in the chain the driver knows.
    pub(crate) fn number_of(&self, hash: &B256) -> Option<u64> {
        self.lineage.get(hash).map(|link| link.number)
    }

    /// Whether the driver already knows `hash`'s place in the chain.
    pub(crate) fn knows(&self, hash: &B256) -> bool {
        self.lineage.links.contains_key(hash)
    }

    /// `committed` was committed by consensus: moves `safe` to the newest
    /// block whose execution that commit certifies and `finalized` to the
    /// newest certified block at or below the persisted height. Both only
    /// move forward; a commit for a block the driver has no lineage for
    /// moves nothing.
    ///
    /// `deferred` says whether a block with this timestamp is under deferred
    /// execution: its header carries its parent's execution fields, so its
    /// commit (a quorum on it, each voter having checked those fields against
    /// its own result) certifies the parent. Before the fork every vote is
    /// import-gated, so a commit certifies the block itself.
    /// Kept for the depth-1 tests; the driver calls [`Self::advance_at_depth`].
    #[cfg(test)]
    pub(crate) fn advance(&mut self, committed: B256, deferred: impl Fn(u64) -> bool) {
        self.advance_at_depth(committed, |timestamp| u64::from(deferred(timestamp)));
    }

    /// `advance` with the chain's deferred-execution depth
    /// (`docs/DEFERRED_DEPTH_2_DESIGN.md` section 4.3): `depth(timestamp)` is
    /// 0 for a block before deferred execution (its commit certifies itself),
    /// else the depth `D`, and a commit of `B` certifies the ancestor of `B`
    /// at distance `D` on `B`'s chain -- the block whose result `B`'s header
    /// carries. At depth 1 that is the parent, exactly as `advance`
    /// always did; at depth 2 the grandparent, found through the lineage (a
    /// commit whose parent link is unknown moves nothing). Blocks `1..=D`
    /// carry the genesis result and certify nothing beyond the floor.
    pub(crate) fn advance_at_depth(&mut self, committed: B256, depth: impl Fn(u64) -> u64) {
        if self.mode == SettlementTags::Legacy {
            return;
        }
        let Some(link) = self.lineage.get(&committed) else {
            debug!(target: "n42.h2.el", block = ?committed, "a commit with no known lineage; settlement tags stay");
            return;
        };
        let certified = match depth(link.timestamp) {
            0 => Some(Tag { number: link.number, hash: committed }),
            1 => link.number.checked_sub(1).map(|number| Tag { number, hash: link.parent }),
            depth => n42_h2_consensus::deferred_depth::certified_number(link.number, depth)
                .and_then(|number| self.lineage.ancestor_at(committed, number).map(|hash| Tag { number, hash })),
        };
        if let Some(certified) = certified
            && self.safe.is_none_or(|safe| certified.number > safe.number)
        {
            self.safe = Some(certified);
        }
        let Some(safe) = self.safe else { return };
        let ceiling = match self.persisted.as_ref().map_or(PersistedHeight::NotReported, |read| read()) {
            PersistedHeight::Known(persisted) => safe.number.min(persisted),
            PersistedHeight::Unknown => return,
            PersistedHeight::NotReported if self.needs_reported_persistence => {
                if !self.said_not_reported {
                    self.said_not_reported = true;
                    warn!(target: "n42.h2.el", "the execution layer does not report its persisted block; finalized holds (profile 1)");
                }
                return;
            }
            PersistedHeight::NotReported => {
                if !self.said_not_reported {
                    self.said_not_reported = true;
                    warn!(target: "n42.h2.el", "the execution layer does not report its persisted block; finalized follows safe");
                }
                safe.number
            }
        };
        if self.finalized.is_some_and(|finalized| ceiling <= finalized.number) {
            return;
        }
        let hash = if ceiling == safe.number {
            Some(safe.hash)
        } else {
            self.lineage.ancestor_at(safe.hash, ceiling).or_else(|| self.lineage.ancestor_at(committed, ceiling))
        };
        if let Some(hash) = hash {
            self.finalized = Some(Tag { number: ceiling, hash });
        }
    }

    /// The `(safe, finalized)` hashes a forkchoice to `head` carries. A tag
    /// that is not provably an ancestor of `head` (or `head` itself) goes as
    /// zero, which the engine reads as "unchanged": a forkchoice whose safe
    /// or finalized block is off the head's chain is refused outright. So
    /// does a tag below the floor this node set or below what the execution
    /// layer held at the start ([`Self::set_held`]), and a tag at height 0
    /// unless the floor is genesis: the engine checks only that a tag is
    /// canonical, so a stale one would move its tag backwards.
    pub(crate) fn tags_for(&self, head: B256) -> (B256, B256) {
        let on_chain = |tag: Option<Tag>, held: Option<u64>| match tag {
            Some(tag) if self.may_send(tag, held) && self.is_ancestor(tag, head) => tag.hash,
            _ => B256::ZERO,
        };
        (on_chain(self.safe, self.held_safe), on_chain(self.finalized, self.held_finalized))
    }

    /// Whether `tag` may go out at all, wherever the head is.
    fn may_send(&self, tag: Tag, held: Option<u64>) -> bool {
        if held.is_some_and(|held| tag.number < held) {
            return false;
        }
        if self.floor.is_some_and(|floor| tag.number < floor.number) {
            return false;
        }
        // Genesis goes out only as the genesis floor of a fresh chain.
        tag.number > 0 || self.floor.is_some_and(|floor| floor.number == 0 && floor.hash == tag.hash)
    }

    fn is_ancestor(&self, tag: Tag, head: B256) -> bool {
        // The genesis floor is beneath every head (`may_send` lets no other
        // height-0 tag through).
        tag.number == 0 || tag.hash == head || self.lineage.ancestor_at(head, tag.number) == Some(tag.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    /// A chain 1..=n on genesis h(0), block i hashed h(i), timestamp i.
    fn chain(settlement: &mut Settlement, n: u8) {
        for i in 1..=n {
            settlement.note(h(i), u64::from(i), h(i - 1), u64::from(i));
        }
    }

    fn persisted(at: u64) -> PersistedSource {
        Arc::new(move || PersistedHeight::Known(at))
    }

    #[test]
    fn the_mode_parses() {
        assert_eq!(parse_settlement_tags(None), Ok(SettlementTags::Split));
        assert_eq!(parse_settlement_tags(Some("")), Ok(SettlementTags::Split));
        assert_eq!(parse_settlement_tags(Some("split")), Ok(SettlementTags::Split));
        assert_eq!(parse_settlement_tags(Some("legacy")), Ok(SettlementTags::Legacy));
        assert!(parse_settlement_tags(Some("finalized")).is_err());
    }

    #[test]
    fn under_deferred_execution_safe_is_the_parent_and_finalized_is_capped_by_persistence() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_floor(h(0));
        s.set_persisted(persisted(3));
        chain(&mut s, 8);
        s.advance(h(8), |_| true);
        assert_eq!(s.safe(), Some(Tag { number: 7, hash: h(7) }));
        assert_eq!(s.finalized(), Some(Tag { number: 3, hash: h(3) }));
        assert_eq!(s.tags_for(h(8)), (h(7), h(3)));
    }

    #[test]
    fn before_the_fork_a_commit_certifies_the_block_itself() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_persisted(persisted(100));
        chain(&mut s, 4);
        s.advance(h(4), |_| false);
        assert_eq!(s.safe(), Some(Tag { number: 4, hash: h(4) }));
        assert_eq!(s.finalized(), Some(Tag { number: 4, hash: h(4) }));
    }

    #[test]
    fn neither_tag_moves_backwards() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_persisted(persisted(100));
        chain(&mut s, 6);
        s.advance(h(6), |_| true);
        s.advance(h(3), |_| true);
        assert_eq!(s.safe().map(|t| t.number), Some(5));
        assert_eq!(s.finalized().map(|t| t.number), Some(5));
    }

    #[test]
    fn an_unknown_persisted_height_holds_finalized_and_an_unreported_one_follows_safe() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_persisted(Arc::new(|| PersistedHeight::Unknown));
        chain(&mut s, 3);
        s.advance(h(3), |_| true);
        assert_eq!(s.safe().map(|t| t.number), Some(2));
        assert_eq!(s.finalized(), None);
        s.set_persisted(Arc::new(|| PersistedHeight::NotReported));
        s.advance(h(3), |_| true);
        assert_eq!(s.finalized(), Some(Tag { number: 2, hash: h(2) }));
    }

    /// Profile 1 (E14, AM19): `finalized` = certified and persisted here, so
    /// an execution layer that reports no persisted height holds it where
    /// today it follows `safe`; a reported one moves it as before.
    #[test]
    fn under_profile1_an_unreported_persisted_height_holds_finalized() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_needs_reported_persistence(true);
        s.set_persisted(Arc::new(|| PersistedHeight::NotReported));
        chain(&mut s, 3);
        s.advance(h(3), |_| true);
        assert_eq!(s.safe().map(|t| t.number), Some(2));
        assert_eq!(s.finalized(), None);
        s.set_persisted(persisted(1));
        s.advance(h(3), |_| true);
        assert_eq!(s.finalized(), Some(Tag { number: 1, hash: h(1) }));
    }

    #[test]
    fn a_commit_without_lineage_moves_nothing_and_legacy_never_moves() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.advance(h(9), |_| true);
        assert_eq!((s.safe(), s.finalized()), (None, None));
        let mut legacy = Settlement::new(SettlementTags::Legacy);
        chain(&mut legacy, 3);
        legacy.advance(h(3), |_| true);
        assert_eq!((legacy.safe(), legacy.finalized()), (None, None));
    }

    /// T7 of docs/DEFERRED_DEPTH_2_DESIGN.md: at depth 2 a commit certifies
    /// the grandparent: safe = committed - 2, finalized capped by persisted;
    /// blocks 1 and 2 certify nothing beyond the floor; a commit whose parent
    /// link is unknown moves nothing; depth 1 is unchanged.
    #[test]
    fn at_depth_two_safe_is_the_grandparent() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_floor(h(0));
        s.set_persisted(persisted(3));
        chain(&mut s, 8);
        s.advance_at_depth(h(2), |_| 2);
        assert_eq!(s.safe(), Some(Tag { number: 0, hash: h(0) }), "block 2 carries the genesis result");
        s.advance_at_depth(h(8), |_| 2);
        assert_eq!(s.safe(), Some(Tag { number: 6, hash: h(6) }));
        assert_eq!(s.finalized(), Some(Tag { number: 3, hash: h(3) }));
        assert_eq!(s.tags_for(h(8)), (h(6), h(3)));
        // A sibling of 8 committed on a 7 the driver never saw: no lineage
        // to the grandparent, nothing moves.
        s.note(h(0x99), 9, h(0x98), 9);
        s.advance_at_depth(h(0x99), |_| 2);
        assert_eq!(s.safe().map(|t| t.number), Some(6));
        // Depth 1 through the same entry point is the old rule.
        let mut one = Settlement::new(SettlementTags::Split);
        one.set_persisted(persisted(100));
        chain(&mut one, 8);
        one.advance_at_depth(h(8), |_| 1);
        assert_eq!(one.safe(), Some(Tag { number: 7, hash: h(7) }));
        let mut before = Settlement::new(SettlementTags::Split);
        before.set_persisted(persisted(100));
        chain(&mut before, 4);
        before.advance_at_depth(h(4), |_| 0);
        assert_eq!(before.safe(), Some(Tag { number: 4, hash: h(4) }));
    }

    #[test]
    fn a_tag_off_the_heads_chain_goes_as_zero() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_persisted(persisted(100));
        chain(&mut s, 5);
        s.advance(h(5), |_| true);
        // A head below the tags, and a head on a branch the driver knows
        // nothing about: neither may carry them.
        assert_eq!(s.tags_for(h(2)), (B256::ZERO, B256::ZERO));
        assert_eq!(s.tags_for(h(0xee)), (B256::ZERO, B256::ZERO));
        // A sibling of block 5 on block 4 carries both.
        s.note(h(0x55), 5, h(4), 5);
        assert_eq!(s.tags_for(h(0x55)), (h(4), h(4)));
        // The genesis floor is beneath every head.
        let mut fresh = Settlement::new(SettlementTags::Split);
        fresh.set_floor(h(0));
        assert_eq!(fresh.tags_for(h(0xee)), (h(0), h(0)));
    }

    /// The cross-client rule after a CP1 bundle start at pivot P: from the
    /// start safe = finalized = P; a commit of P+1 (certifying P) keeps P;
    /// from P+2 on, safe = committed - 1 and finalized = min(safe,
    /// persisted), never below P; no tag ever moves back.
    #[test]
    fn a_bundle_start_holds_the_pivot_until_the_chain_passes_its_child() {
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        const P: u8 = 40;
        let pivot = Tag { number: u64::from(P), hash: h(P) };
        let mut s = Settlement::new(SettlementTags::Split);
        let disk = Arc::new(AtomicU64::new(u64::from(P)));
        let reading = Arc::clone(&disk);
        s.set_persisted(Arc::new(move || PersistedHeight::Known(reading.load(Relaxed))));
        s.set_floor_at(pivot);
        assert_eq!((s.safe(), s.finalized()), (Some(pivot), Some(pivot)));
        assert_eq!(s.tags_for(h(P)), (h(P), h(P)), "the first forkchoice carries the pivot");
        for i in P + 1..=P + 8 {
            s.note(h(i), u64::from(i), h(i - 1), u64::from(i));
        }
        let number = |tag: Option<Tag>| tag.map(|t| t.number).unwrap();
        let mut sent = vec![(u64::from(P), u64::from(P))];
        s.advance(h(P + 1), |_| true);
        assert_eq!((s.safe(), s.finalized()), (Some(pivot), Some(pivot)), "P+1 keeps P");
        assert_eq!(s.tags_for(h(P + 1)), (h(P), h(P)));
        sent.push((number(s.safe()), number(s.finalized())));
        // Persisted still at P: safe moves to P+1, finalized holds P.
        s.advance(h(P + 2), |_| true);
        assert_eq!((number(s.safe()), number(s.finalized())), (u64::from(P) + 1, u64::from(P)));
        assert_eq!(s.tags_for(h(P + 2)), (h(P + 1), h(P)));
        sent.push((number(s.safe()), number(s.finalized())));
        // A persisted reading below P (or a drop) never takes finalized under it.
        disk.store(3, Relaxed);
        s.advance(h(P + 3), |_| true);
        assert_eq!((number(s.safe()), number(s.finalized())), (u64::from(P) + 2, u64::from(P)));
        sent.push((number(s.safe()), number(s.finalized())));
        for (head, persisted) in [(P + 5, P + 4), (P + 6, P + 1), (P + 8, P + 6)] {
            disk.store(u64::from(persisted), Relaxed);
            s.advance(h(head), |_| true);
            let (safe, finalized) = (s.safe().unwrap(), s.finalized().unwrap());
            assert_eq!(safe.number, u64::from(head) - 1, "safe = committed - 1");
            assert_eq!(s.tags_for(h(head)), (safe.hash, finalized.hash), "both on the head's chain");
            sent.push((safe.number, finalized.number));
        }
        assert!(sent.windows(2).all(|w| w[1].0 >= w[0].0 && w[1].1 >= w[0].1), "monotone from the pivot: {sent:?}");
        assert!(sent.iter().all(|&(safe, finalized)| safe >= u64::from(P) && finalized >= u64::from(P)));
        assert_eq!(sent.last(), Some(&(u64::from(P) + 7, u64::from(P) + 6)));
    }

    /// A tag at height 0 goes out only as the genesis floor: a node with no
    /// floor (a restart) or with a pivot floor never sends genesis, which the
    /// engine would accept and persist as a step back.
    #[test]
    fn genesis_goes_out_only_as_the_genesis_floor() {
        // `h(0)` is the zero hash, which reads as "unchanged" anyway: this
        // test's genesis is a real hash.
        const G: u8 = 0xa0;
        let on_genesis = |s: &mut Settlement| {
            s.note(h(1), 1, h(G), 1);
            s.note(h(2), 2, h(1), 2);
            s.note(h(3), 3, h(2), 3);
        };
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_persisted(persisted(100));
        on_genesis(&mut s);
        // A commit of block 1 certifies genesis, but nothing set a floor.
        s.advance(h(1), |_| true);
        assert_eq!(s.safe(), Some(Tag { number: 0, hash: h(G) }));
        assert_eq!(s.tags_for(h(1)), (B256::ZERO, B256::ZERO));
        assert_eq!(s.tags_for(h(0xee)), (B256::ZERO, B256::ZERO));
        // A pivot floor: genesis is below it and never goes out, nor is the
        // genesis floor set after it taken.
        let mut pivot = Settlement::new(SettlementTags::Split);
        pivot.set_floor_at(Tag { number: 2, hash: h(2) });
        pivot.set_floor(h(G));
        assert_eq!(pivot.floor(), Some(Tag { number: 2, hash: h(2) }), "the first floor stays");
        on_genesis(&mut pivot);
        assert_eq!(pivot.tags_for(h(3)), (h(2), h(2)));
        assert_eq!(pivot.tags_for(h(0xee)), (B256::ZERO, B256::ZERO));
        // The genesis floor itself goes out beneath any head.
        let mut fresh = Settlement::new(SettlementTags::Split);
        fresh.set_floor(h(G));
        assert_eq!(fresh.tags_for(h(0xee)), (h(G), h(G)));
    }

    /// What the execution layer held at the start bounds every forkchoice:
    /// a tag below it goes out as zero ("unchanged"), one at or above it as
    /// itself.
    #[test]
    fn a_tag_below_what_the_execution_layer_holds_goes_as_zero() {
        let mut s = Settlement::new(SettlementTags::Split);
        s.set_persisted(persisted(100));
        s.set_held(Some(5), Some(5));
        chain(&mut s, 9);
        s.advance(h(4), |_| true);
        assert_eq!(s.safe().map(|t| t.number), Some(3));
        assert_eq!(s.tags_for(h(4)), (B256::ZERO, B256::ZERO), "3 is below the held 5");
        s.advance(h(6), |_| true);
        assert_eq!(s.tags_for(h(6)), (h(5), h(5)), "at the held height");
        s.advance(h(9), |_| true);
        assert_eq!(s.tags_for(h(9)), (h(8), h(8)));
        // Held safe and finalized apart: each bounds its own tag.
        let mut apart = Settlement::new(SettlementTags::Split);
        apart.set_persisted(persisted(2));
        apart.set_held(Some(1), Some(3));
        chain(&mut apart, 4);
        apart.advance(h(4), |_| true);
        assert_eq!((apart.safe().map(|t| t.number), apart.finalized().map(|t| t.number)), (Some(3), Some(2)));
        assert_eq!(apart.tags_for(h(4)), (h(3), B256::ZERO));
    }
}
