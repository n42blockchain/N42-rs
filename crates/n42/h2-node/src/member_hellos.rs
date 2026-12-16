// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Members of the consensus-gossip flood guard by a verified hello
//! (`n42_h2_net::flood_guard`).
//!
//! A peer id is a member when the static `--peer` list names it (the
//! transport knows those) or when a *member hello* from that very peer
//! verified: a BLS signature by a validator key of the committed head's set
//! over `(the chain's genesis hash, the peer id)`
//! ([`n42_h2_consensus::ConsensusEngine::verify_member_hello`]). The hello
//! travels on the existing `/n42/vote/1` protocol (`VoteRequest::Hello`); the
//! peer id it names is the one Noise authenticated for the connection it
//! arrived on, so a hello signed for one peer id admits no other, and one
//! signed for another chain admits nothing here. A peer never becomes a member
//! by what it relays.
//!
//! One peer id per key: a member rebuilt with a new peer id (R5) gets back in
//! by sending a new hello signed by its validator key; the new id replaces the
//! old one. A validator-set change drops every id whose key left the committed
//! set ([`MemberHellos::retain_keys`]).

use std::collections::HashMap;

use libp2p::PeerId;
use n42_h2_primitives::BlsPublicKey;

/// Member hellos verified per connection at most (each costs a BLS check on
/// the consensus loop).
pub const MAX_MEMBER_HELLOS_PER_PEER: u32 = 4;

/// The peer ids admitted by verified member hellos, one per validator key.
#[derive(Debug, Default)]
pub struct MemberHellos {
    by_key: HashMap<BlsPublicKey, PeerId>,
    tried: HashMap<PeerId, u32>,
}

impl MemberHellos {
    /// Whether a hello from `peer` is worth its BLS check: not when `peer`
    /// is already a hello member, and at most [`MAX_MEMBER_HELLOS_PER_PEER`]
    /// times a connection.
    pub fn worth_verifying(&mut self, peer: PeerId) -> bool {
        if self.by_key.values().any(|p| *p == peer) {
            return false;
        }
        let tried = self.tried.entry(peer).or_insert(0);
        if *tried >= MAX_MEMBER_HELLOS_PER_PEER {
            return false;
        }
        *tried += 1;
        true
    }

    /// Records a verified hello: `key`'s member is at `peer`. Returns the peer
    /// id it replaced, if another.
    pub fn admit(&mut self, key: BlsPublicKey, peer: PeerId) -> Option<PeerId> {
        self.by_key.insert(key, peer).filter(|old| *old != peer)
    }

    /// Keeps only the members whose key `keep` accepts (the committed head's
    /// set); returns the peer ids dropped.
    pub fn retain_keys(&mut self, mut keep: impl FnMut(&BlsPublicKey) -> bool) -> Vec<PeerId> {
        let mut dropped = Vec::new();
        self.by_key.retain(|key, peer| {
            let kept = keep(key);
            if !kept {
                dropped.push(*peer);
            }
            kept
        });
        // A peer id may hold more than one key; it stays while any is kept.
        dropped.retain(|peer| !self.by_key.values().any(|p| p == peer));
        dropped
    }

    /// A connection closed: its hello budget starts again. Membership stays
    /// (the peer id is still the key's).
    pub fn forget_connection(&mut self, peer: &PeerId) {
        self.tried.remove(peer);
    }

    /// The admitted peer ids.
    pub fn peers(&self) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self.by_key.values().copied().collect();
        peers.sort();
        peers.dedup();
        peers
    }

    /// The peer id admitted for `key`, if any.
    pub fn peer_of(&self, key: &BlsPublicKey) -> Option<PeerId> {
        self.by_key.get(key).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n42_h2_primitives::bls::BlsSecretKey;

    fn key() -> BlsPublicKey {
        BlsSecretKey::random().expect("keygen").public_key()
    }

    #[test]
    fn a_new_hello_for_a_key_replaces_its_old_peer_id() {
        let mut hellos = MemberHellos::default();
        let k = key();
        let (old, new) = (PeerId::random(), PeerId::random());
        assert_eq!(hellos.admit(k.clone(), old), None);
        assert_eq!(hellos.peers(), vec![old]);
        assert_eq!(hellos.admit(k.clone(), new), Some(old), "the rebuilt member's new id replaces the old");
        assert_eq!(hellos.peers(), vec![new]);
        assert_eq!(hellos.admit(k, new), None);
    }

    #[test]
    fn a_key_leaving_the_set_drops_its_peer_id() {
        let mut hellos = MemberHellos::default();
        let (stays, leaves) = (key(), key());
        let (a, b) = (PeerId::random(), PeerId::random());
        hellos.admit(stays.clone(), a);
        hellos.admit(leaves.clone(), b);
        let dropped = hellos.retain_keys(|k| *k == stays);
        assert_eq!(dropped, vec![b]);
        assert_eq!(hellos.peers(), vec![a]);
        assert_eq!(hellos.peer_of(&leaves), None);
    }

    #[test]
    fn hellos_are_verified_a_bounded_number_of_times_per_connection() {
        let mut hellos = MemberHellos::default();
        let peer = PeerId::random();
        for _ in 0..MAX_MEMBER_HELLOS_PER_PEER {
            assert!(hellos.worth_verifying(peer));
        }
        assert!(!hellos.worth_verifying(peer));
        hellos.forget_connection(&peer);
        assert!(hellos.worth_verifying(peer));
        hellos.admit(key(), peer);
        assert!(!hellos.worth_verifying(peer), "already a member");
    }
}
