// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Member-wide equivocation evidence for votes and commit votes
//! (RULING-flood-phase2 section 7): every member, not only the view's
//! leader, records two signing roots of one (kind, view, voter).
//!
//! A non-leader verifies no vote signature on the ordinary path, so this
//! tracker keeps the first copy of a key UNVERIFIED and pays for the
//! signatures only when a second distinct copy arrives. The rules that keep
//! a forger from hiding a genuine pair:
//!
//! - a stored copy that fails its check is dropped (charged to the peer
//!   that sent it) and the key stays open: the genuine copy that arrives
//!   next takes its place;
//! - a copy of a root already verified is never checked again, and at most
//!   two verified roots are kept per key (the pair; a third is ignored);
//! - failed checks are bounded per SENDING PEER per view, not per key: a
//!   peer past [`FAILURES_PER_PEER_VIEW`] is ignored for evidence in that
//!   view, and every other peer's copies are still checked;
//! - a copy whose signature was already verified upstream needs no check.
//!
//! Cost: an honest duplicate (same root, same signature) is a map lookup;
//! successful checks are bounded by two per key, failed ones by the peer
//! bound.

use alloy_primitives::B256;
use std::collections::HashMap;

use super::equivocation::{EquivocationKind, SignedValue};

/// An opaque key for the peer a copy arrived from (the transport's
/// propagation source, hashed by the caller). `None` stands for "unknown":
/// a buffered future-view replay, or a caller that names no peer. It is a
/// budget bucket of its own.
pub type PeerKey = u64;

/// Failed signature checks charged to one sending peer in one view before
/// that peer's copies are ignored for evidence in that view. An honest
/// peer fails none (a relayed forgery aside); four leave room for a few
/// such relays.
pub const FAILURES_PER_PEER_VIEW: u32 = 4;

/// What a signature check said about one stored or arriving copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CopyCheck {
    /// Signed by the voter over the kind's message.
    Valid,
    /// Does not verify: charged to the peer that sent it.
    Forged,
    /// Not a copy of this kind (a progress vote): dropped, not charged.
    Neutral,
}

#[derive(Debug)]
struct Held {
    root: B256,
    signed: SignedValue,
    peer: Option<PeerKey>,
}

#[derive(Debug, Default)]
struct Entry {
    /// The first copy, unverified. Only while nothing is verified.
    pending: Option<Held>,
    /// Verified copies, distinct roots, at most two.
    verified: Vec<Held>,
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
    /// Whether the signature was verified upstream (no check needed).
    pub(super) verified: bool,
    pub(super) peer: Option<PeerKey>,
}

/// The member-wide tracker: per (kind, view, voter), see the module docs.
#[derive(Debug, Default)]
pub(super) struct MemberEquivocation {
    entries: HashMap<(EquivocationKind, u64, u32), Entry>,
    failures: HashMap<(u64, Option<PeerKey>), u32>,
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
        self.failures.retain(|(view, _), _| *view >= oldest);
    }

    /// Whether `peer` has used up its failed checks in `view`.
    pub(super) fn exhausted(&self, view: u64, peer: Option<PeerKey>) -> bool {
        self.failures.get(&(view, peer)).is_some_and(|n| *n >= FAILURES_PER_PEER_VIEW)
    }

    fn charge(&mut self, view: u64, peer: Option<PeerKey>) {
        *self.failures.entry((view, peer)).or_default() += 1;
    }

    /// Takes one copy. `make` builds its signed value (only when it is kept
    /// or checked); `check` verifies a signed value of this key. Returns the
    /// pair, first-verified first, exactly once per key: when the second
    /// verified root is added.
    pub(super) fn observe(
        &mut self,
        arrival: Arrival<'_>,
        make: impl FnOnce() -> SignedValue,
        mut check: impl FnMut(&SignedValue) -> CopyCheck,
    ) -> Option<(SignedValue, SignedValue)> {
        let Arrival { kind, view, voter, root, signature, verified, peer } = arrival;
        let exhausted = !verified && self.exhausted(view, peer);
        let entry = self.entries.entry((kind, view, voter)).or_default();
        if entry.verified.len() >= 2 || entry.verified.iter().any(|held| held.root == root) {
            return None;
        }
        if let Some(pending) = &entry.pending
            && pending.root == root
            && pending.signed.signature.as_ref() == signature
        {
            // The same copy again (multi-path delivery). Verified upstream
            // this time: the pending copy is proven.
            if verified && let Some(pending) = entry.pending.take() {
                entry.verified.push(pending);
            }
            return None;
        }
        if exhausted {
            return None;
        }
        let incoming = Held { root, signed: make(), peer };
        if entry.pending.is_none() && entry.verified.is_empty() {
            if verified {
                entry.verified.push(incoming);
            } else {
                entry.pending = Some(incoming);
            }
            return None;
        }
        // A second copy that differs: the pending first is checked now (a
        // verified incoming copy of the same root supersedes it unchecked).
        let mut charged = Vec::new();
        if let Some(pending) = entry.pending.take()
            && !(verified && pending.root == root)
        {
            match check(&pending.signed) {
                CopyCheck::Valid => entry.verified.push(pending),
                CopyCheck::Forged => charged.push(pending.peer),
                CopyCheck::Neutral => {}
            }
        }
        let outcome = if entry.verified.iter().any(|held| held.root == root) {
            None
        } else if entry.verified.is_empty() {
            // The first failed: the key stays open, the incoming copy waits
            // unverified in its place.
            if verified {
                entry.verified.push(incoming);
            } else {
                entry.pending = Some(incoming);
            }
            None
        } else {
            let ok = verified
                || match check(&incoming.signed) {
                    CopyCheck::Valid => true,
                    CopyCheck::Forged => {
                        charged.push(peer);
                        false
                    }
                    CopyCheck::Neutral => false,
                };
            if ok {
                entry.verified.push(incoming);
                (entry.verified.len() == 2)
                    .then(|| (entry.verified[0].signed.clone(), entry.verified[1].signed.clone()))
            } else {
                None
            }
        };
        for peer in charged {
            self.charge(view, peer);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;

    fn signed(root: B256, sig: u8) -> SignedValue {
        SignedValue { block_hash: root, message: Bytes::from(root.to_vec()), signature: Bytes::from(vec![sig; 96]) }
    }

    /// A check that calls signature byte 0xFF forged.
    fn check(s: &SignedValue) -> CopyCheck {
        if s.signature[0] == 0xFF { CopyCheck::Forged } else { CopyCheck::Valid }
    }

    fn arrive(
        t: &mut MemberEquivocation,
        root: u8,
        sig: u8,
        peer: u64,
        checks: &mut u32,
    ) -> Option<(SignedValue, SignedValue)> {
        let root = B256::repeat_byte(root);
        let s = [sig; 96];
        t.observe(
            Arrival { kind: EquivocationKind::Vote, view: 5, voter: 2, root, signature: &s, verified: false, peer: Some(peer) },
            || signed(root, sig),
            |v| {
                *checks += 1;
                check(v)
            },
        )
    }

    #[test]
    fn honest_duplicates_cost_no_check_and_a_real_pair_is_found_once() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        assert!(arrive(&mut t, 1, 1, 7, &mut checks).is_none());
        assert!(arrive(&mut t, 1, 1, 8, &mut checks).is_none());
        assert_eq!(checks, 0);
        let pair = arrive(&mut t, 2, 2, 8, &mut checks).expect("pair");
        assert_eq!((pair.0.block_hash, pair.1.block_hash), (B256::repeat_byte(1), B256::repeat_byte(2)));
        assert_eq!(checks, 2);
        assert!(arrive(&mut t, 3, 3, 8, &mut checks).is_none(), "a third root is ignored");
        assert!(arrive(&mut t, 2, 2, 9, &mut checks).is_none(), "reported once");
        assert_eq!(checks, 2);
    }

    #[test]
    fn a_forged_first_gives_way_and_the_key_stays_open() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        // P forges both roots; the genuine copies come from Q.
        assert!(arrive(&mut t, 1, 0xFF, 1, &mut checks).is_none());
        assert!(arrive(&mut t, 2, 0xFF, 1, &mut checks).is_none());
        assert!(arrive(&mut t, 1, 1, 2, &mut checks).is_none());
        assert!(arrive(&mut t, 2, 2, 2, &mut checks).is_some());
    }

    #[test]
    fn a_forged_same_root_copy_does_not_shadow_the_genuine_one() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        assert!(arrive(&mut t, 1, 0xFF, 1, &mut checks).is_none());
        // The genuine root-1 copy differs in its signature: not a repeat.
        assert!(arrive(&mut t, 1, 1, 2, &mut checks).is_none());
        assert!(arrive(&mut t, 2, 2, 2, &mut checks).is_some());
    }

    #[test]
    fn the_failure_bound_is_per_peer() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        arrive(&mut t, 1, 1, 2, &mut checks); // genuine first from Q
        for i in 0..20u8 {
            arrive(&mut t, 10 + i, 0xFF, 1, &mut checks);
        }
        assert!(t.exhausted(5, Some(1)));
        assert!(!t.exhausted(5, Some(2)));
        assert!(checks <= 1 + FAILURES_PER_PEER_VIEW, "{checks}");
        // P is ignored now, Q is still checked.
        let before = checks;
        assert!(arrive(&mut t, 2, 2, 1, &mut checks).is_none());
        assert_eq!(checks, before);
        assert!(arrive(&mut t, 2, 2, 2, &mut checks).is_some());
    }

    #[test]
    fn prune_keeps_the_window() {
        let mut t = MemberEquivocation::default();
        let mut checks = 0;
        arrive(&mut t, 1, 1, 2, &mut checks);
        t.prune(13, 8);
        assert_eq!(t.entries.len(), 1);
        t.prune(14, 8);
        assert!(t.entries.is_empty());
    }
}
