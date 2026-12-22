// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Member-wide equivocation evidence for votes and commit votes
//! (RULING-flood-phase2 section 7 and its amendment 1): every member, not
//! only the view's leader, records two signing roots of one
//! (kind, view, voter).
//!
//! A non-leader verifies no vote signature on the ordinary path. This
//! tracker therefore keeps the first copy of a key UNVERIFIED and pays for
//! signatures only when a second, different copy arrives:
//!
//! - a stored copy that fails its check is dropped and the key stays open:
//!   the next copy takes its place;
//! - a root once verified is never checked again and is never deleted; at
//!   most two verified roots are kept per key (the pair);
//! - a copy whose signature was verified upstream (`verified`, the gossip
//!   guard) needs no check and is never limited.
//!
//! The bound (amendment 1, guard off): one global budget of side
//! verifications per view, [`side_verification_budget`] = 4n + 8 for a
//! committee of n. There is no per-key and no per-peer bound. Past the
//! budget a copy can still fill an empty first slot but triggers no
//! verification, and nothing recorded is deleted. One side verification is
//! one call of the check: for a Round-1 vote that fails as a vote, the
//! check also tries the progress-vote message, so the budget bounds
//! pairings at 2 x (4n + 8) per view.
//!
//! Honest progress votes (a valid signature over the progress message, not
//! a Round-1 vote) are remembered per key once checked, so a re-delivered
//! one costs a lookup, not another unit of budget.
//!
//! STATED LIMIT: a forger who saturates the budget in a view can stop the
//! members that do not lead it from recording evidence in that view. The
//! leader's own path (its trackers, which verify every vote it receives) is
//! unaffected, so this is never worse than before this tracker, when only
//! the leader recorded. With the gossip guard on, copies carry the verified
//! flag, bypass the budget, and a forger cannot stop a genuine pair from
//! being recorded.

use alloy_primitives::B256;
use std::collections::HashMap;

use super::equivocation::{EquivocationKind, SignedValue};

/// The side verifications one view may spend on member-wide evidence, for
/// a committee of `committee` members (amendment 1: of the order 4n + 8).
pub const fn side_verification_budget(committee: usize) -> u32 {
    (committee as u32).saturating_mul(4).saturating_add(8)
}

/// What a signature check said about one stored or arriving copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CopyCheck {
    /// Signed by the voter over the kind's message.
    Valid,
    /// Does not verify.
    Forged,
    /// Not a copy of this kind (a progress vote): dropped.
    Neutral,
}

#[derive(Debug)]
struct Held {
    root: B256,
    signed: SignedValue,
}

#[derive(Debug, Default)]
struct Entry {
    /// The first copy not yet verified, of a root not verified.
    pending: Option<Held>,
    /// Verified copies, distinct roots, at most two; never removed.
    verified: Vec<Held>,
    /// Copies already found to be progress votes (root, signature): not
    /// checked again. At most [`NEUTRAL_PER_KEY`].
    neutral: Vec<(B256, alloy_primitives::Bytes)>,
    /// The pair was emitted.
    reported: bool,
}

/// Progress votes remembered per key: one per root an honest voter
/// imported late; a few cover every honest case.
const NEUTRAL_PER_KEY: usize = 4;

impl Entry {
    fn is_neutral(&self, root: B256, signature: &[u8]) -> bool {
        self.neutral.iter().any(|(r, s)| *r == root && s.as_ref() == signature)
    }

    fn note_neutral(&mut self, held: &Held) {
        if self.neutral.len() < NEUTRAL_PER_KEY && !self.is_neutral(held.root, &held.signed.signature) {
            self.neutral.push((held.root, held.signed.signature.clone()));
        }
    }

    fn has_verified(&self, root: B256) -> bool {
        self.verified.iter().any(|held| held.root == root)
    }

    fn push_verified(&mut self, held: Held) {
        if self.verified.len() < 2 && !self.has_verified(held.root) {
            if self.pending.as_ref().is_some_and(|pending| pending.root == held.root) {
                self.pending = None;
            }
            self.verified.push(held);
        }
    }

    /// The pair, once, when two roots are verified.
    fn take_pair(&mut self) -> Option<(SignedValue, SignedValue)> {
        if self.reported || self.verified.len() < 2 {
            return None;
        }
        self.reported = true;
        Some((self.verified[0].signed.clone(), self.verified[1].signed.clone()))
    }
}

/// One arriving copy, as [`MemberEquivocation::observe`] takes it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Arrival<'a> {
    pub(super) kind: EquivocationKind,
    pub(super) view: u64,
    pub(super) voter: u32,
    /// The signing root the conflict is judged on (the block hash).
    pub(super) root: B256,
    /// The signature bytes as carried (compared before anything is built).
    pub(super) signature: &'a [u8],
    /// Whether the signature was verified upstream (no check, no budget).
    pub(super) verified: bool,
    /// The view's side-verification budget ([`side_verification_budget`]).
    pub(super) budget: u32,
}

/// The member-wide tracker: per (kind, view, voter), see the module docs.
#[derive(Debug, Default)]
pub(super) struct MemberEquivocation {
    entries: HashMap<(EquivocationKind, u64, u32), Entry>,
    /// Side verifications spent per view.
    spent: HashMap<u64, u32>,
    pruned_at: u64,
}

impl MemberEquivocation {
    /// Forgets every view older than `window` views before `current`.
    pub(super) fn prune(&mut self, current: u64, window: u64) {
        if self.pruned_at == current {
            return;
        }
        self.pruned_at = current;
        let oldest = current.saturating_sub(window);
        self.entries.retain(|(_, view, _), _| *view >= oldest);
        self.spent.retain(|view, _| *view >= oldest);
    }

    /// Side verifications spent in `view`.
    pub(super) fn spent(&self, view: u64) -> u32 {
        self.spent.get(&view).copied().unwrap_or(0)
    }

    /// Whether `voter`'s `root` of `kind` in `view` is recorded as verified.
    #[cfg(test)]
    pub(super) fn is_verified(&self, kind: EquivocationKind, view: u64, voter: u32, root: B256) -> bool {
        self.entries.get(&(kind, view, voter)).is_some_and(|entry| entry.has_verified(root))
    }

    /// Takes one copy. `make` builds its signed value; `check` verifies a
    /// signed value of this key and is called only within the view's
    /// budget. Returns the pair, first verified first, exactly once per key.
    pub(super) fn observe(
        &mut self,
        arrival: Arrival<'_>,
        make: impl FnOnce() -> SignedValue,
        mut check: impl FnMut(&SignedValue) -> CopyCheck,
    ) -> Option<(SignedValue, SignedValue)> {
        let Arrival { kind, view, voter, root, signature, verified, budget } = arrival;
        let mut spent = self.spent(view);
        let entry = self.entries.entry((kind, view, voter)).or_default();
        if entry.verified.len() >= 2 || entry.has_verified(root) {
            return None;
        }
        let repeat = entry
            .pending
            .as_ref()
            .is_some_and(|pending| pending.root == root && pending.signed.signature.as_ref() == signature);
        if (repeat || entry.is_neutral(root, signature)) && !verified {
            // The same copy again (multi-path delivery), or a progress vote
            // already checked.
            return None;
        }
        // One side verification, if the view's budget allows it.
        let mut verify = |signed: &SignedValue| {
            if spent >= budget {
                return None;
            }
            spent += 1;
            Some(check(signed))
        };
        let incoming = Held { root, signed: make() };
        if verified {
            // Guard on: no check, no budget. A pending copy of another root
            // is checked now (within the budget) to complete a pair.
            entry.push_verified(incoming);
            // Nothing left to pair once two roots are verified.
            if let Some(pending) = entry.pending.take().filter(|_| entry.verified.len() < 2) {
                match verify(&pending.signed) {
                    Some(CopyCheck::Valid) => entry.push_verified(pending),
                    Some(CopyCheck::Forged) => {}
                    Some(CopyCheck::Neutral) => entry.note_neutral(&pending),
                    // Past the budget: kept, unverified.
                    None => entry.pending = Some(pending),
                }
            }
        } else if entry.pending.is_none() && entry.verified.is_empty() {
            entry.pending = Some(incoming);
        } else {
            // A second copy that differs. The pending first is checked
            // first; past the budget nothing is checked and nothing stored
            // changes, but an empty first slot is filled.
            if let Some(pending) = entry.pending.take() {
                match verify(&pending.signed) {
                    Some(CopyCheck::Valid) => entry.push_verified(pending),
                    // A forged first gives its slot to the next copy.
                    Some(CopyCheck::Forged) => {}
                    Some(CopyCheck::Neutral) => entry.note_neutral(&pending),
                    None => entry.pending = Some(pending),
                }
            }
            if entry.has_verified(root) {
                // Its root is proven by the first.
            } else if entry.verified.is_empty() {
                // No verified root to conflict with: it waits in the slot.
                entry.pending.get_or_insert(incoming);
            } else {
                match verify(&incoming.signed) {
                    Some(CopyCheck::Valid) => entry.push_verified(incoming),
                    Some(CopyCheck::Forged) => {}
                    Some(CopyCheck::Neutral) => entry.note_neutral(&incoming),
                    None => {
                        entry.pending.get_or_insert(incoming);
                    }
                }
            }
        }
        let pair = entry.take_pair();
        self.spent.insert(view, spent);
        pair
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;

    const BUDGET: u32 = 24;

    fn signed(root: B256, sig: u8) -> SignedValue {
        SignedValue { block_hash: root, message: Bytes::from(root.to_vec()), signature: Bytes::from(vec![sig; 96]) }
    }

    /// A check that calls signature byte 0xFF forged and 0xEE a progress vote.
    fn check(s: &SignedValue) -> CopyCheck {
        match s.signature[0] {
            0xFF => CopyCheck::Forged,
            0xEE => CopyCheck::Neutral,
            _ => CopyCheck::Valid,
        }
    }

    fn observe(
        t: &mut MemberEquivocation,
        voter: u32,
        root: u8,
        sig: u8,
        verified: bool,
        checks: &mut u32,
    ) -> Option<(SignedValue, SignedValue)> {
        let root = B256::repeat_byte(root);
        let s = [sig; 96];
        t.observe(
            Arrival { kind: EquivocationKind::Vote, view: 5, voter, root, signature: &s, verified, budget: BUDGET },
            || signed(root, sig),
            |v| {
                *checks += 1;
                check(v)
            },
        )
    }

    fn arrive(t: &mut MemberEquivocation, root: u8, sig: u8, checks: &mut u32) -> Option<(SignedValue, SignedValue)> {
        observe(t, 2, root, sig, false, checks)
    }

    fn arrive_verified(t: &mut MemberEquivocation, root: u8, sig: u8, checks: &mut u32) -> Option<(SignedValue, SignedValue)> {
        observe(t, 2, root, sig, true, checks)
    }

    #[test]
    fn budget_is_four_n_plus_eight() {
        assert_eq!(side_verification_budget(4), 24);
        assert_eq!(side_verification_budget(7), 36);
    }

    #[test]
    fn honest_duplicates_cost_no_check_and_a_real_pair_is_found_once() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        assert!(arrive(&mut t, 1, 1, &mut checks).is_none());
        assert!(arrive(&mut t, 1, 1, &mut checks).is_none());
        assert_eq!(checks, 0);
        let pair = arrive(&mut t, 2, 2, &mut checks).expect("pair");
        assert_eq!((pair.0.block_hash, pair.1.block_hash), (B256::repeat_byte(1), B256::repeat_byte(2)));
        assert_eq!(checks, 2);
        assert!(arrive(&mut t, 3, 3, &mut checks).is_none(), "a third root is ignored");
        assert!(arrive(&mut t, 2, 2, &mut checks).is_none(), "reported once");
        assert_eq!(checks, 2);
        assert_eq!(t.spent(5), 2);
    }

    #[test]
    fn a_forged_first_gives_way_and_the_key_stays_open() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        assert!(arrive(&mut t, 1, 0xFF, &mut checks).is_none());
        assert!(arrive(&mut t, 2, 0xFF, &mut checks).is_none());
        assert!(arrive(&mut t, 1, 1, &mut checks).is_none());
        assert!(arrive(&mut t, 2, 2, &mut checks).is_some());
    }

    #[test]
    fn a_forged_same_root_copy_does_not_shadow_the_genuine_one() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        assert!(arrive(&mut t, 1, 0xFF, &mut checks).is_none());
        assert!(arrive(&mut t, 1, 1, &mut checks).is_none());
        assert!(arrive(&mut t, 2, 2, &mut checks).is_some());
    }

    #[test]
    fn past_the_budget_nothing_is_checked_and_nothing_verified_is_lost() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        // The real first root, then a forged second: root 1 is verified.
        arrive(&mut t, 1, 1, &mut checks);
        arrive(&mut t, 9, 0xFF, &mut checks);
        assert!(t.is_verified(EquivocationKind::Vote, 5, 2, B256::repeat_byte(1)));
        for i in 0..(BUDGET as u8 * 2) {
            arrive(&mut t, 10 + i, 0xFF, &mut checks);
        }
        assert_eq!(checks, BUDGET, "the view's budget caps the checks");
        assert!(t.is_verified(EquivocationKind::Vote, 5, 2, B256::repeat_byte(1)), "the verified root stays");
        // The real second root now costs nothing and proves nothing...
        assert!(arrive(&mut t, 2, 2, &mut checks).is_none());
        assert_eq!(checks, BUDGET);
        // ...unless the guard verified it upstream.
        assert!(arrive_verified(&mut t, 2, 2, &mut checks).is_some());
        assert_eq!(checks, BUDGET);
    }

    #[test]
    fn past_the_budget_a_copy_still_fills_an_empty_first_slot() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        // Spend the view's budget on another voter's key.
        observe(&mut t, 3, 0x77, 1, false, &mut checks);
        for i in 0..(BUDGET as u8 + 4) {
            observe(&mut t, 3, 0x80 + i, 0xFF, false, &mut checks);
        }
        assert_eq!(t.spent(5), BUDGET);
        checks = 0;
        // Voter 2's first copy is kept; it cannot be checked any more...
        assert!(arrive(&mut t, 1, 1, &mut checks).is_none());
        assert!(arrive_verified(&mut t, 2, 2, &mut checks).is_none(), "the first cannot be checked past the budget");
        assert!(t.is_verified(EquivocationKind::Vote, 5, 2, B256::repeat_byte(2)));
        // ...but guard-verified copies pair without any budget.
        assert!(arrive_verified(&mut t, 1, 1, &mut checks).is_some());
        assert_eq!(checks, 0);
    }

    #[test]
    fn verified_copies_pair_without_any_check() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        assert!(arrive_verified(&mut t, 1, 1, &mut checks).is_none());
        assert!(arrive_verified(&mut t, 2, 2, &mut checks).is_some());
        assert_eq!(checks, 0);
        assert_eq!(t.spent(5), 0);
    }

    #[test]
    fn a_checked_progress_vote_is_not_checked_again() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        // A progress vote of root 1 first, then the Round-1 vote of root 1.
        arrive(&mut t, 1, 0xEE, &mut checks);
        arrive(&mut t, 1, 1, &mut checks);
        assert_eq!(checks, 1);
        // The progress vote again, of root 1 and of root 2: free once known.
        arrive(&mut t, 2, 0xEE, &mut checks);
        assert_eq!(checks, 3, "the first sight of the root-2 progress vote is checked (and the pending first)");
        for _ in 0..8 {
            assert!(arrive(&mut t, 1, 0xEE, &mut checks).is_none());
            assert!(arrive(&mut t, 2, 0xEE, &mut checks).is_none());
        }
        assert_eq!(checks, 3, "re-delivered progress votes cost nothing");
        // A real second root still proves the pair; progress votes never do.
        assert!(arrive(&mut t, 2, 2, &mut checks).is_some());
    }

    #[test]
    fn prune_keeps_the_window() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        arrive(&mut t, 1, 1, &mut checks);
        t.prune(13, 8);
        assert_eq!(t.entries.len(), 1);
        t.prune(14, 8);
        assert!(t.entries.is_empty());
    }
}
