// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sections 2-4 and amendments 2 A-D, 3 at the unit level: real BLS keys,
//! real certificates, both signing profiles the node runs.

use super::*;
use alloy_primitives::Address;
use n42_h2_consensus::ValidatorInfo;
use n42_h2_primitives::bls::{AggregateSignature, BlsSecretKey};
use n42_h2_primitives::consensus::H2V4ChainIdentity;
use n42_h2_wire::h2_wire::{H2Decide, H2NewView, H2PrepareQc, H2Proposal, H2Timeout, H2Vote};

pub(crate) const N: usize = 4;

pub(crate) struct Fleet {
    pub(crate) keys: Vec<BlsSecretKey>,
    pub(crate) set: Arc<ValidatorSet>,
    pub(crate) profile: ConsensusSigningProfile,
}

impl Fleet {
    pub(crate) fn new(profile: ConsensusSigningProfile) -> Self {
        let keys: Vec<BlsSecretKey> = (0..N).map(|i| BlsSecretKey::key_gen(&[i as u8 + 11; 32]).unwrap()).collect();
        let infos: Vec<ValidatorInfo> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| ValidatorInfo {
                address: Address::repeat_byte(i as u8 + 1),
                bls_public_key: k.public_key(),
                p2p_peer_id: None,
            })
            .collect();
        let set = Arc::new(ValidatorSet::try_new(&infos, 1).unwrap());
        Self { keys, set, profile }
    }

    pub(crate) fn verifier(&self) -> GuardVerifier {
        GuardVerifier::new(self.set.clone(), self.profile)
    }

    fn bitmap(signers: &[usize]) -> Vec<u8> {
        let mut out = (N as u16).to_le_bytes().to_vec();
        out.resize(2 + N.div_ceil(8), 0);
        for i in signers {
            out[2 + i / 8] |= 1 << (i % 8);
        }
        out
    }

    fn aggregate(&self, message: &[u8], signers: &[usize]) -> Vec<u8> {
        let sigs: Vec<BlsSignature> = signers.iter().map(|&i| self.profile.sign(&self.keys[i], message)).collect();
        let refs: Vec<&BlsSignature> = sigs.iter().collect();
        AggregateSignature::aggregate(&refs).unwrap().to_bytes().to_vec()
    }

    /// A Vote-domain QC for (view, hash).
    pub(crate) fn qc(&self, view: u64, hash: B256) -> H2QuorumCertificate {
        let signers = [0, 1, 2];
        H2QuorumCertificate {
            view,
            block_hash: hash,
            aggregate_signature: self.aggregate(&self.profile.vote_message(view, hash), &signers),
            signers_bitmap: Self::bitmap(&signers),
        }
    }

    /// A Commit-domain QC (changes hash zero).
    pub(crate) fn commit_qc(&self, view: u64, hash: B256) -> H2QuorumCertificate {
        let signers = [0, 1, 2];
        H2QuorumCertificate {
            view,
            block_hash: hash,
            aggregate_signature: self.aggregate(&self.profile.commit_message(view, hash, B256::ZERO), &signers),
            signers_bitmap: Self::bitmap(&signers),
        }
    }

    pub(crate) fn tc(&self, view: u64, high_qc: H2QuorumCertificate) -> H2TimeoutCertificate {
        let signers = [1, 2, 3];
        H2TimeoutCertificate {
            view,
            aggregate_signature: self.aggregate(&self.profile.timeout_message(view), &signers),
            signers_bitmap: Self::bitmap(&signers),
            high_qc,
        }
    }

    pub(crate) fn vote(&self, view: u64, hash: B256, voter: u32, high_tc: Option<H2TimeoutCertificate>) -> H2Message {
        let signature = self.profile.sign(&self.keys[voter as usize], &self.profile.vote_message(view, hash));
        H2Message::Vote(H2Vote { view, block_hash: hash, voter, signature, high_tc })
    }

    pub(crate) fn forged_vote(&self, view: u64, hash: B256, voter: u32) -> H2Message {
        let other = (voter as usize + 1) % N;
        let signature = self.profile.sign(&self.keys[other], &self.profile.vote_message(view, hash));
        H2Message::Vote(H2Vote { view, block_hash: hash, voter, signature, high_tc: None })
    }

    pub(crate) fn timeout(&self, view: u64, sender: u32, high_qc: H2QuorumCertificate, high_tc: Option<H2TimeoutCertificate>) -> H2Message {
        let signature = self.profile.sign(&self.keys[sender as usize], &self.profile.timeout_message(view));
        H2Message::Timeout(H2Timeout { view, high_qc, sender, signature, high_tc })
    }

    pub(crate) fn proposal(&self, view: u64, hash: B256, justify: H2QuorumCertificate) -> H2Message {
        let proposer = (view % N as u64) as u32;
        let signature =
            self.profile.sign(&self.keys[proposer as usize], &self.profile.proposal_message(view, hash, &None));
        H2Message::Proposal(H2Proposal {
            view,
            block_hash: hash,
            justify_qc: justify,
            proposer,
            signature,
            prepare_qc: None,
            tx_root_hash: B256::ZERO,
        })
    }

    pub(crate) fn decide(&self, view: u64, hash: B256) -> H2Message {
        H2Message::Decide(H2Decide { view, block_hash: hash, commit_qc: self.commit_qc(view, hash) })
    }

    pub(crate) fn prepare(&self, view: u64, hash: B256) -> H2Message {
        H2Message::PrepareQc(H2PrepareQc { view, block_hash: hash, qc: self.qc(view, hash) })
    }
}

fn h(byte: u8) -> B256 {
    B256::repeat_byte(byte)
}

fn profiles() -> [ConsensusSigningProfile; 2] {
    [
        ConsensusSigningProfile::Gov5Legacy,
        ConsensusSigningProfile::H2V4(H2V4ChainIdentity { chain_id: 94, genesis_hash: h(0x5a) }),
    ]
}

// ---- Section 2: signatures and carried certificates ----

#[test]
fn every_signed_kind_verifies_and_a_forgery_does_not() {
    for profile in profiles() {
        let f = Fleet::new(profile);
        let v = f.verifier();
        let tc = f.tc(6, f.qc(5, h(5)));
        let ok = [
            f.vote(7, h(1), 1, None),
            f.vote(7, h(1), 1, Some(tc.clone())),
            f.timeout(7, 2, f.qc(5, h(5)), Some(tc.clone())),
            f.proposal(7, h(1), f.qc(6, h(6))),
            f.decide(7, h(1)),
            f.prepare(7, h(1)),
        ];
        for message in &ok {
            let c = v.check(message, B256::ZERO);
            assert!(c.signature_ok && c.certs_ok, "{profile:?} {message:?}: {}", c.why);
        }
        let forged = v.check(&f.forged_vote(7, h(1), 1), B256::ZERO);
        assert!(!forged.signature_ok);
        assert_eq!(forged.why, "signature does not verify");
        // A voter outside the set never verifies.
        let H2Message::Vote(mut outside) = f.vote(7, h(1), 1, None) else { unreachable!() };
        outside.voter = N as u32;
        assert!(!v.check(&H2Message::Vote(outside), B256::ZERO).signature_ok);
    }
}

#[test]
fn a_valid_signature_with_an_invalid_certificate_is_delivered_not_forwarded() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut bad_tc = f.tc(6, f.qc(5, h(5)));
    bad_tc.view = 9; // signed for view 6
    let checked = v.check(&f.vote(10, h(1), 1, Some(bad_tc)), B256::ZERO);
    assert!(checked.signature_ok && !checked.certs_ok);
    assert_eq!(checked.why, "a carried certificate does not verify");
    let mut state = ForwardState::new();
    let d = state.decide(&checked, false, 0);
    assert_eq!(d, Decision { reason: Reason::CertInvalid, forward: false, deliver: true });
    // It took no root slot: two genuine roots are still forwarded.
    let a = state.decide(&v.check(&f.vote(10, h(2), 1, None), B256::ZERO), false, 0);
    let b = state.decide(&v.check(&f.vote(10, h(3), 1, None), B256::ZERO), false, 0);
    assert_eq!((a.reason, b.reason), (Reason::FirstRoot, Reason::SecondRoot));
}

#[test]
fn a_certificate_is_verified_once_then_cached() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let tc = f.tc(6, f.qc(5, h(5)));
    for voter in 0..N as u32 {
        assert!(v.check(&f.vote(7, h(1), voter, Some(tc.clone())), B256::ZERO).certs_ok);
    }
    // The TC and its high QC: checked once, then three hits each.
    assert_eq!(v.cache_hits.load(Ordering::Relaxed), 6);
}

#[test]
fn a_progress_vote_is_its_own_kind_not_a_second_root() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let progress = f.profile.progress_vote_message(7, h(1));
    let signature = f.profile.sign(&f.keys[1], &progress);
    let message = H2Message::Vote(H2Vote { view: 7, block_hash: h(1), voter: 1, signature, high_tc: None });
    let c = v.check(&message, B256::ZERO);
    assert!(c.signature_ok);
    assert_eq!(c.key.kind, GuardKind::ProgressVote);
    assert_ne!(c.key, v.check(&f.vote(7, h(1), 1, None), B256::ZERO).key);
}

// ---- Amendment 2 A: certificate-only messages ----

#[test]
fn a_certificate_only_message_is_forwarded_only_when_bound_to_view_hash_and_domain() {
    for profile in profiles() {
        let f = Fleet::new(profile);
        let v = f.verifier();
        // Wrong block hash: the QC verifies but is not bound to the message.
        let H2Message::Decide(mut d) = f.decide(8, h(1)) else { unreachable!() };
        d.block_hash = h(2);
        let c = v.check(&H2Message::Decide(d), B256::ZERO);
        assert!(!c.signature_ok);
        assert_eq!(c.why, "certificate not bound to the message");
        // Wrong view.
        let H2Message::PrepareQc(mut p) = f.prepare(8, h(1)) else { unreachable!() };
        p.view = 9;
        assert!(!v.check(&H2Message::PrepareQc(p), B256::ZERO).signature_ok);
        // Wrong domain: a Vote-domain QC in a Decide, a Commit-domain QC in a
        // PrepareQC.
        let vote_domain = H2Message::Decide(H2Decide { view: 8, block_hash: h(1), commit_qc: f.qc(8, h(1)) });
        assert!(!v.check(&vote_domain, B256::ZERO).signature_ok, "{profile:?}");
        let commit_domain =
            H2Message::PrepareQc(H2PrepareQc { view: 8, block_hash: h(1), qc: f.commit_qc(8, h(1)) });
        assert!(!v.check(&commit_domain, B256::ZERO).signature_ok, "{profile:?}");
        // A forged aggregate.
        let H2Message::Decide(mut forged) = f.decide(8, h(1)) else { unreachable!() };
        forged.commit_qc.aggregate_signature = f.qc(8, h(1)).aggregate_signature;
        assert_eq!(v.check(&H2Message::Decide(forged), B256::ZERO).why, "certificate does not verify");
        // The genuine ones.
        assert!(v.check(&f.decide(8, h(1)), B256::ZERO).signature_ok);
        assert!(v.check(&f.prepare(8, h(1)), B256::ZERO).signature_ok);
    }
}

#[test]
fn two_unverified_or_mismatched_certificate_only_copies_do_not_stop_the_genuine_one() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    let H2Message::Decide(mut mismatched) = f.decide(8, h(1)) else { unreachable!() };
    mismatched.block_hash = h(2);
    let H2Message::Decide(mut forged) = f.decide(8, h(3)) else { unreachable!() };
    forged.commit_qc.aggregate_signature = f.qc(8, h(3)).aggregate_signature;
    for bad in [H2Message::Decide(mismatched), H2Message::Decide(forged)] {
        let d = state.decide(&v.check(&bad, B256::ZERO), false, 0);
        assert_eq!(d, Decision { reason: Reason::Unverified, forward: false, deliver: false });
    }
    let genuine = state.decide(&v.check(&f.decide(8, h(1)), B256::ZERO), false, 0);
    assert_eq!(genuine.reason, Reason::FirstRoot);
    assert!(genuine.forward && genuine.deliver);
}

#[test]
fn unverified_copies_never_take_a_root_slot_in_any_kind() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    for i in 0..5 {
        let d = state.decide(&v.check(&f.forged_vote(9, h(i), 2), B256::ZERO), false, 0);
        assert!(!d.forward && !d.deliver);
    }
    assert!(state.is_empty(), "no state for forgeries");
    let first = state.decide(&v.check(&f.vote(9, h(1), 2, None), B256::ZERO), false, 0);
    assert_eq!(first.reason, Reason::FirstRoot);
}

#[test]
fn far_ahead_state_is_bounded_and_freed_with_the_window() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let checked = v.check(&f.vote(10, h(1), 1, None), B256::ZERO);
    let mut state = ForwardState::new();
    let commit = 100;
    for i in 0..FAR_AHEAD_CAP as u64 {
        let mut c = checked.clone();
        c.key.view = commit + AHEAD_WINDOW + 1 + i;
        assert!(state.decide(&c, false, commit).forward);
    }
    assert_eq!(state.len(), FAR_AHEAD_CAP);
    // Full: the next far key takes the signer's own lowest view's place.
    let mut over = checked.clone();
    over.key.view = commit + AHEAD_WINDOW + 1 + FAR_AHEAD_CAP as u64;
    assert_eq!(state.decide(&over, false, commit).reason, Reason::FirstRoot);
    assert_eq!(state.len(), FAR_AHEAD_CAP, "still bounded");
    assert_eq!(state.stats().far_evicted.load(Ordering::Relaxed), 1);
    // A near view is unaffected.
    let mut near = checked.clone();
    near.key.view = commit + 1;
    assert!(state.decide(&near, false, commit).forward);
    // The window moves past them: freed.
    let later = commit + AHEAD_WINDOW + FAR_AHEAD_CAP as u64 + BEHIND_WINDOW + 10;
    let mut now = checked.clone();
    now.key.view = later;
    assert!(state.decide(&now, false, later).forward);
    assert_eq!(state.len(), 1);
    // Below the window: delivered, not forwarded.
    let mut old = checked;
    old.key.view = later - BEHIND_WINDOW - 1;
    assert_eq!(state.decide(&old, false, later), Decision { reason: Reason::Behind, forward: false, deliver: true });
}

/// Review M1: a Byzantine signer holding every far-ahead slot (views far
/// past the commit) cannot keep another signer's far-ahead key out: each
/// new key frees the hog's lowest view, and the hog never holds more than
/// it did.
#[test]
fn a_signer_holding_every_far_ahead_slot_cannot_keep_another_out() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let commit = 100;
    let far = commit + AHEAD_WINDOW + 1;
    let hog = v.check(&f.timeout(10, 1, f.qc(9, h(9)), None), B256::ZERO);
    let mut state = ForwardState::new();
    for i in 0..FAR_AHEAD_CAP as u64 {
        let mut c = hog.clone();
        c.key.view = far + 1_000_000 + i;
        assert!(state.decide(&c, false, commit).forward);
    }
    // A commit stall: genuine timeouts of signers 0, 2 and 3 for the views
    // just past the window, each forwarded.
    for signer in [0u32, 2, 3] {
        let genuine = v.check(&f.timeout(10, signer, f.qc(9, h(9)), None), B256::ZERO);
        for view in far..far + 100 {
            let mut c = genuine.clone();
            c.key.view = view;
            assert_eq!(state.decide(&c, false, commit).reason, Reason::FirstRoot, "signer {signer} view {view}");
        }
    }
    assert_eq!(state.len(), FAR_AHEAD_CAP, "bounded");
    assert_eq!(state.far_keys.get(&1).map(BTreeSet::len), Some(FAR_AHEAD_CAP - 300), "the hog gave up 300");
    // The hog's lowest views went first: its highest is still held.
    let mut top = hog;
    top.key.view = far + 1_000_000 + FAR_AHEAD_CAP as u64 - 1;
    assert_eq!(state.decide(&top, false, commit).reason, Reason::NotHigher, "still held");
}

// ---- Section 3: two roots, re-forwards; amendment 2 B ----

#[test]
fn exactly_two_roots_are_forwarded_and_a_third_is_delivered_only() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    let reasons: Vec<Decision> =
        (1..=4).map(|i| state.decide(&v.check(&f.vote(12, h(i), 3, None), B256::ZERO), false, 0)).collect();
    assert_eq!(reasons.iter().map(|d| d.reason).collect::<Vec<_>>(), [
        Reason::FirstRoot,
        Reason::SecondRoot,
        Reason::ThirdRoot,
        Reason::ThirdRoot
    ]);
    assert!(reasons.iter().all(|d| d.deliver), "section 4: every root reaches the engine");
    let stats = state.stats();
    assert_eq!((stats.get(Reason::FirstRoot), stats.get(Reason::SecondRoot), stats.get(Reason::ThirdRoot)), (1, 1, 2));
}

#[test]
fn a_reforward_needs_a_strictly_higher_certificate_also_from_the_signer() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    let tc = |view| Some(f.tc(view, f.qc(view - 1, h(view as u8))));
    let first = state.decide(&v.check(&f.vote(20, h(1), 1, tc(15)), B256::ZERO), true, 0);
    assert_eq!(first.reason, Reason::FirstRoot);
    // The same certificate again, even from the signer: not re-forwarded.
    let mut same = v.check(&f.vote(20, h(1), 1, tc(15)), B256::ZERO);
    assert_eq!(state.decide(&same, true, 0).reason, Reason::NotHigher);
    // Lower: not re-forwarded.
    same.cert_rank -= 2;
    assert_eq!(state.decide(&same, true, 0).reason, Reason::NotHigher);
    // No certificate at all from the signer: not re-forwarded.
    assert_eq!(state.decide(&v.check(&f.vote(20, h(1), 1, None), B256::ZERO), true, 0).reason, Reason::NotHigher);
}

#[test]
fn at_most_two_reforwards_then_only_the_signers_mapped_peer_is_exempt() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let tc = |view: u64| Some(f.tc(view, f.qc(view - 1, h(view as u8))));
    let mut state = ForwardState::new();
    let at = |state: &mut ForwardState, view, from_signer| {
        state.decide(&v.check(&f.vote(30, h(1), 1, tc(view)), B256::ZERO), from_signer, 0).reason
    };
    assert_eq!(at(&mut state, 21, false), Reason::FirstRoot);
    assert_eq!(at(&mut state, 22, false), Reason::Reforward);
    assert_eq!(at(&mut state, 23, false), Reason::Reforward);
    // The burned re-forward attack: an ally spent both with ever-higher
    // certificates; a relay's higher copy is no longer forwarded...
    assert_eq!(at(&mut state, 24, false), Reason::ReforwardsSpent);
    // ...but the signer's own copy, received from its mapped peer with a
    // certificate strictly higher than any forwarded, still is.
    assert_eq!(at(&mut state, 25, true), Reason::SignerExempt);
    // Still strictly higher only.
    assert_eq!(at(&mut state, 25, true), Reason::NotHigher);
    assert_eq!(at(&mut state, 26, true), Reason::SignerExempt);
    assert_eq!(state.stats().get(Reason::Reforward), 2);
}

#[test]
fn without_a_mapping_there_is_no_exemption() {
    // `from_signer` is false whenever no `--peer <i>=` entry names the
    // sender (the transport computes it from the map only).
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let tc = |view: u64| Some(f.tc(view, f.qc(view - 1, h(view as u8))));
    let mut state = ForwardState::new();
    for view in 31..=33 {
        assert!(state.decide(&v.check(&f.vote(40, h(1), 1, tc(view)), B256::ZERO), false, 0).forward);
    }
    assert_eq!(state.decide(&v.check(&f.vote(40, h(1), 1, tc(39)), B256::ZERO), false, 0).reason, Reason::ReforwardsSpent);
}

#[test]
fn a_timeout_has_one_root_and_reforwards_on_a_higher_high_qc() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    let first = state.decide(&v.check(&f.timeout(50, 2, f.qc(40, h(4)), None), B256::ZERO), false, 0);
    let higher = state.decide(&v.check(&f.timeout(50, 2, f.qc(45, h(4)), None), B256::ZERO), false, 0);
    assert_eq!((first.reason, higher.reason), (Reason::FirstRoot, Reason::Reforward));
    let new_view = H2NewView {
        view: 51,
        timeout_certificate: f.tc(50, f.qc(45, h(4))),
        leader: 3,
        signature: f.profile.sign(&f.keys[3], &f.profile.new_view_message(51)),
    };
    let d = state.decide(&v.check(&H2Message::NewView(new_view), B256::ZERO), false, 0);
    assert_eq!(d.reason, Reason::FirstRoot);
}

// ---- Section 4: local delivery ----

#[test]
fn local_delivery_is_once_per_key_root_and_certificate_and_never_refused_by_the_forward_counters() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let tc = |view: u64| Some(f.tc(view, f.qc(view - 1, h(view as u8))));
    let mut state = ForwardState::new();
    let check = |view| v.check(&f.vote(60, h(1), 1, tc(view)), B256::ZERO);
    assert!(state.decide(&check(51), false, 0).deliver);
    // The same (root, certificate) again: the engine has it.
    let again = state.decide(&check(51), false, 0);
    assert!(!again.deliver && !again.forward);
    // Re-forwards spent; a strictly higher certificate is still delivered
    // (rule b) though not forwarded.
    for view in 52..=53 {
        assert!(state.decide(&check(view), false, 0).forward);
    }
    let late = state.decide(&check(54), false, 0);
    assert_eq!(late, Decision { reason: Reason::ReforwardsSpent, forward: false, deliver: true });
    // The signer's own copy with its own certificate (rule a), at a third
    // root: delivered.
    let third_a = state.decide(&v.check(&f.vote(60, h(2), 1, None), B256::ZERO), true, 0);
    let third_b = state.decide(&v.check(&f.vote(60, h(3), 1, None), B256::ZERO), true, 0);
    assert!(third_a.deliver && third_b.deliver);
    assert_eq!(third_b.reason, Reason::ThirdRoot);
}

/// Review L3: two different certificates of the same view are two
/// deliveries (section 4 a: once per carried certificate), and past the
/// per-key memory (review M3) a copy is still delivered, never refused.
#[test]
fn delivery_is_once_per_carried_certificate_not_per_rank_and_never_refused_past_the_memory() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    let qc_a = f.qc(8, h(8));
    let qc_b = f.qc(8, h(9));
    let a = v.check(&f.timeout(10, 1, qc_a, None), B256::ZERO);
    let b = v.check(&f.timeout(10, 1, qc_b, None), B256::ZERO);
    assert_eq!(a.cert_rank, b.cert_rank, "same rank");
    assert_ne!(a.cert_id, b.cert_id, "different certificates");
    assert!(state.decide(&a, false, 0).deliver);
    assert!(state.decide(&b, false, 0).deliver, "a second certificate of the same view is delivered");
    assert!(!state.decide(&b, false, 0).deliver, "the same one again is not");
    // Past the memory: delivered every time.
    let mut c = a;
    for i in 0..(DELIVERED_PER_KEY as u8 + 4) {
        c.cert_id = h(100 + i);
        assert!(state.decide(&c, false, 0).deliver);
    }
    let mut again = c.clone();
    again.cert_id = h(100 + DELIVERED_PER_KEY as u8 + 3);
    assert!(state.decide(&again, false, 0).deliver, "not remembered: delivered again, never refused");
}

// ---- Amendments 2 C and 3: scoring refuses to start ----

#[test]
fn the_guard_with_a_scoring_penalty_refuses_to_start_naming_the_settings() {
    let zero = GossipScoring {
        consensus_invalid_delivery_weight: 0.0,
        behaviour_penalty_weight: 0.0,
        slow_peer_weight: 0.0,
        ip_colocation_weight: 0.0,
    };
    assert!(check_guard_scoring(true, None).is_ok(), "scoring off (rs's default)");
    assert!(check_guard_scoring(true, Some(&zero)).is_ok(), "the operator set every weight to 0");
    for (scoring, flag) in [
        (GossipScoring { behaviour_penalty_weight: -10.0, ..zero }, FLAG_SCORE_BEHAVIOUR),
        (GossipScoring { consensus_invalid_delivery_weight: -1.0, ..zero }, FLAG_SCORE_INVALID),
        // Review M2: the router defaults a launcher fills in when unset.
        (GossipScoring { slow_peer_weight: -0.2, ..zero }, FLAG_SCORE_SLOW_PEER),
        (GossipScoring { ip_colocation_weight: -5.0, ..zero }, FLAG_SCORE_IP_COLOCATION),
    ] {
        let err = check_guard_scoring(true, Some(&scoring)).unwrap_err();
        assert!(err.contains(FLAG_VBF) && err.contains(flag), "{err}");
        // Guard off: any scoring is the operator's business.
        assert!(check_guard_scoring(false, Some(&scoring)).is_ok());
    }
    // Every weight lands in the router's parameters.
    let set = GossipScoring { slow_peer_weight: -0.5, ip_colocation_weight: -2.0, ..zero };
    let (params, _) = score_params(&set, []);
    assert_eq!((params.slow_peer_weight, params.ip_colocation_factor_weight), (-0.5, -2.0));
}

// ---- R1 and P1/P5: the job queues off the service task ----

fn job(id: usize, source: libp2p::PeerId, message: H2Message) -> GuardJob {
    GuardJob {
        message_id: libp2p::gossipsub::MessageId((id as u64).to_be_bytes().to_vec()),
        source,
        event: crate::transport::TransportEvent::Native {
            from: None,
            message: Box::new(message),
            signature_verified: false,
        },
        no_forward: false,
        queued_at: None,
    }
}

/// Review B1: one queue per peer, served round-robin. A flooding peer's
/// backlog of forged copies waits its turn (P1: none dropped), pauses that
/// peer's inbound gossip stream at the mark and resumes it as it drains;
/// another peer's copy, queued after the whole backlog, is checked within
/// the first round of workers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flooding_peers_backlog_never_delays_another_peers_copy() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let buckets = crate::gossip_budget::Buckets::new(crate::gossip_budget::Rate { per_sec: 1e9, burst: 1e9 });
    let config = VbfConfig::new(f.set.clone(), f.profile);
    let workers = config.workers;
    let mut runtime = GuardRuntime::new(&config, HashMap::new(), Some(buckets.clone()));
    let flooder = libp2p::PeerId::random();
    let honest = libp2p::PeerId::random();
    let total = PEER_BACKLOG_PAUSE + workers + 16;
    for i in 0..total {
        let hash = B256::left_padding_from(&(i as u64).to_be_bytes());
        runtime.submit(job(i, flooder, f.forged_vote(5, hash, 1)));
    }
    assert!(buckets.is_paused(&flooder), "the backlog reached the mark: the sender is paused");
    assert!(!buckets.is_paused(&honest));
    runtime.submit(job(total, honest, f.vote(6, h(9), 2, None)));
    let mut position_of_honest = None;
    let mut seen = 0;
    while seen < total + 1 {
        let done = tokio::time::timeout(std::time::Duration::from_secs(60), runtime.next_done()).await.expect("jobs finish");
        assert!(runtime.in_flight <= workers);
        let decision = runtime.finish(&done, 0);
        if done.job.source == honest {
            position_of_honest = Some(seen);
            assert_eq!(decision.reason, Reason::FirstRoot, "checked, forwarded");
        } else {
            assert_eq!(decision.reason, Reason::Unverified);
        }
        seen += 1;
    }
    assert!(position_of_honest.is_some_and(|p| p <= 2 * workers), "the honest copy did not wait: {position_of_honest:?}");
    assert!(!buckets.is_paused(&flooder), "drained: resumed");
    assert!(runtime.queues.is_empty() && runtime.ring.is_empty() && runtime.waiting == 0);
    assert!(runtime.stats().queued.load(Ordering::Relaxed) > 0);
}

/// Review R2 (a): no-forward copies (over budget, or stale) wait in their
/// peer's queue like any other and count toward its pause; they are
/// checked on the blocking pool, never forwarded, take no forward state,
/// and reach the engine only if their signature verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_forward_copies_count_toward_the_pause_and_only_verified_ones_reach_the_engine() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let buckets = crate::gossip_budget::Buckets::new(crate::gossip_budget::Rate { per_sec: 1e9, burst: 1e9 });
    let mut runtime = GuardRuntime::new(&VbfConfig::new(f.set.clone(), f.profile), HashMap::new(), Some(buckets.clone()));
    let flooder = libp2p::PeerId::random();
    let total = PEER_BACKLOG_PAUSE + 16;
    for i in 0..total {
        let hash = B256::left_padding_from(&(i as u64).to_be_bytes());
        let message = if i == 7 { f.vote(5, hash, 1, None) } else { f.forged_vote(5, hash, 1) };
        runtime.submit(GuardJob { no_forward: true, ..job(i, flooder, message) });
    }
    assert!(buckets.is_paused(&flooder), "over-budget copies count toward the pause");
    let mut delivered = Vec::new();
    for _ in 0..total {
        let done = tokio::time::timeout(std::time::Duration::from_secs(60), runtime.next_done()).await.expect("jobs finish");
        let decision = runtime.finish(&done, 0);
        assert!(!decision.forward, "never forwarded");
        if decision.deliver {
            delivered.push((done.job.message_id.clone(), decision.reason));
        }
    }
    assert!(!buckets.is_paused(&flooder), "drained: resumed");
    assert_eq!(delivered, vec![(libp2p::gossipsub::MessageId((7u64).to_be_bytes().to_vec()), Reason::NoForward)]);
    assert!(runtime.state.is_empty(), "no forward state");
    assert_eq!(runtime.stats().get(Reason::Unverified), total as u64 - 1);
}

/// Review R1 with R2: a peer's relay copy (within budget) is served before
/// its own no-forward backlog, so the backlog the pause allows (1,024) never
/// sits in front of a message the peer relays within budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peers_relay_copy_is_served_before_its_own_over_budget_backlog() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let config = VbfConfig::new(f.set.clone(), f.profile);
    let workers = config.workers;
    let mut runtime = GuardRuntime::new(&config, HashMap::new(), None);
    let flooder = libp2p::PeerId::random();
    let total = 400;
    for i in 0..total {
        let hash = B256::left_padding_from(&(i as u64).to_be_bytes());
        runtime.submit(GuardJob { no_forward: true, ..job(i, flooder, f.forged_vote(5, hash, 1)) });
    }
    runtime.submit(job(total, flooder, f.vote(6, h(9), 2, None)));
    let mut position = None;
    for seen in 0..=total {
        let done = tokio::time::timeout(std::time::Duration::from_secs(60), runtime.next_done()).await.expect("jobs finish");
        let decision = runtime.finish(&done, 0);
        if !done.job.no_forward {
            position = Some(seen);
            assert!(decision.forward);
        }
    }
    assert!(position.is_some_and(|p| p <= 2 * workers), "the relay copy did not wait: {position:?}");
}

/// Review R2 (c) and B1: one message id reaches the engine once, whichever
/// copy was checked first; engine-side checks are counted per peer, and a
/// guard-verified vote or commit vote costs the engine none.
#[test]
fn an_id_reaches_the_engine_once_and_engine_checks_are_counted_per_peer() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let mut runtime = GuardRuntime::new(&VbfConfig::new(f.set.clone(), f.profile), HashMap::new(), None);
    let (a, b) = (libp2p::PeerId::random(), libp2p::PeerId::random());
    let id = libp2p::gossipsub::MessageId(b"m".to_vec());
    let mut local = crate::gossip_budget::LOCAL_ID_PREFIX.to_vec();
    local.extend_from_slice(b"m");
    assert!(runtime.hand_to_engine(&libp2p::gossipsub::MessageId(local), &a, GuardKind::Vote, true));
    assert!(!runtime.hand_to_engine(&id, &b, GuardKind::Vote, true), "the router copy of the same id");
    assert!(runtime.hand_to_engine(&libp2p::gossipsub::MessageId(b"t".to_vec()), &b, GuardKind::Timeout, true));
    assert!(runtime.hand_to_engine(&libp2p::gossipsub::MessageId(b"u".to_vec()), &b, GuardKind::Vote, false));
    let stats = runtime.stats();
    assert_eq!(stats.engine_had_id.load(Ordering::Relaxed), 1);
    assert_eq!((stats.engine_checks_of(&a), stats.engine_checks_of(&b)), (0, 2), "a flagged vote costs the engine nothing");
}

/// Review L1: a check that panics comes back undecided, frees its worker
/// and is delivered, not forwarded.
#[test]
fn a_panicking_check_frees_its_worker_and_is_delivered_not_forwarded() {
    let c = checked_or_undecided(|| panic!("a BLS library panic"));
    assert!(c.undecided && !c.signature_ok);
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let not_consensus = GuardJob {
        message_id: libp2p::gossipsub::MessageId(vec![1]),
        source: libp2p::PeerId::random(),
        event: crate::transport::TransportEvent::Listening("/ip4/127.0.0.1/tcp/1".parse().unwrap()),
        no_forward: false,
        queued_at: None,
    };
    assert!(check_job(&f.verifier(), &not_consensus).undecided, "no job is lost on the `_` arm either");
    let mut runtime = GuardRuntime::new(&VbfConfig::new(f.set.clone(), f.profile), HashMap::new(), None);
    runtime.in_flight = runtime.workers;
    let decision = runtime.finish(&GuardDone { job: not_consensus, checked: c }, 0);
    assert_eq!(decision, Decision { reason: Reason::Undecided, forward: false, deliver: true });
    assert_eq!(runtime.in_flight, runtime.workers - 1, "the worker slot is free again");
}

/// Review, decision 1: a forgery that came straight from the peer mapped to
/// its signer is counted apart (guard/engine divergence).
#[test]
fn an_unverified_copy_from_the_signers_mapped_peer_is_counted() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let v = f.verifier();
    let mut state = ForwardState::new();
    let _ = state.decide(&v.check(&f.forged_vote(80, h(1), 1), B256::ZERO), false, 0);
    assert_eq!(state.stats().unverified_from_signer.load(Ordering::Relaxed), 0);
    let _ = state.decide(&v.check(&f.forged_vote(80, h(2), 1), B256::ZERO), true, 0);
    assert_eq!(state.stats().unverified_from_signer.load(Ordering::Relaxed), 1);
    assert_eq!(state.stats().get(Reason::Unverified), 2);
}

// ---- Coordinator ruling: the three signature cases; layer 1 required ----

/// Row 1: a signature that fails against the known set of its view is
/// neither forwarded nor delivered.
#[test]
fn case_1_a_signature_failing_against_the_known_set_is_dropped() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let c = f.verifier().check(&f.forged_vote(70, h(1), 1), B256::ZERO);
    assert!(!c.undecided && !c.signature_ok);
    let d = ForwardState::new().decide(&c, true, 0);
    assert_eq!(d, Decision { reason: Reason::Unverified, forward: false, deliver: false });
}

/// Row 2: the guard does not know the set of the view: undecided,
/// delivered, not forwarded, nothing recorded; the engine decides.
#[test]
fn case_2_a_copy_the_guard_cannot_decide_is_delivered_not_forwarded() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let known = KnownViews(Arc::new(|view| view < 100));
    let v = f.verifier().with_known_views(Some(known));
    let mut state = ForwardState::new();
    for message in [f.vote(150, h(1), 1, None), f.forged_vote(150, h(2), 1), f.decide(150, h(3))] {
        let c = v.check(&message, B256::ZERO);
        assert!(c.undecided && !c.signature_ok, "{message:?}");
        let d = state.decide(&c, false, 0);
        assert_eq!(d, Decision { reason: Reason::Undecided, forward: false, deliver: true });
    }
    assert!(state.is_empty(), "no root slot, no state");
    assert_eq!(state.stats().get(Reason::Undecided), 3);
    // A known view is judged as before.
    let c = v.check(&f.vote(50, h(1), 1, None), B256::ZERO);
    assert!(!c.undecided && c.signature_ok);
}

/// Row 3: a valid signature with an invalid carried certificate is
/// delivered, not forwarded (section 4), and takes no root slot.
#[test]
fn case_3_a_valid_signature_with_an_invalid_certificate_is_delivered_only() {
    let f = Fleet::new(ConsensusSigningProfile::Gov5Legacy);
    let mut bad = f.tc(6, f.qc(5, h(5)));
    bad.signers_bitmap = Fleet::bitmap(&[0, 1, 2]);
    let c = f.verifier().check(&f.vote(71, h(1), 1, Some(bad)), B256::ZERO);
    assert!(c.signature_ok && !c.certs_ok && !c.undecided);
    let mut state = ForwardState::new();
    assert_eq!(state.decide(&c, true, 0), Decision { reason: Reason::CertInvalid, forward: false, deliver: true });
}

/// The guard does not start without layer 1 or layer 2 (P5, review B2),
/// and the error names the flags.
#[test]
fn the_guard_without_either_layer_refuses_to_start() {
    let err = check_guard_layers(true, false, true).unwrap_err();
    assert!(err.contains(FLAG_VBF) && err.contains(FLAG_BACKPRESSURE), "{err}");
    let err = check_guard_layers(true, true, false).unwrap_err();
    assert!(err.contains(FLAG_VBF) && err.contains(FLAG_MSG_BUDGET), "{err}");
    let err = check_guard_layers(true, false, false).unwrap_err();
    assert!(err.contains(&format!("missing {FLAG_BACKPRESSURE} and {FLAG_MSG_BUDGET}")), "{err}");
    assert!(check_guard_layers(true, true, true).is_ok());
    assert!(check_guard_layers(false, false, false).is_ok(), "guard off: main's path");
}
