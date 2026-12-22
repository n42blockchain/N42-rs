// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One block's receipt intake (`internal/mobileverify/collector.go`):
//! correct block, active committed key, valid signature, window open; one
//! receipt per device index, the first wins; at close each receipts-root
//! bucket is aggregated into a certificate, largest first.
//!
//! gov5 lets a device's latest receipt replace its earlier one. Here the
//! first authenticated receipt stays: a byte-identical resubmission (same
//! signed content) is a no-op, and a second receipt whose signed content
//! differs is refused with [`MobileVerifyError::ConflictingReceipt`],
//! logged, counted in [`METRIC_RECEIPT_CONFLICTS_TOTAL`] and kept as
//! [`ConflictEvidence`] (both signed receipts, verifiable offline) up to
//! [`MAX_CONFLICT_EVIDENCE`] per window. Only receipts whose signature
//! verified against the registered key reach that check. Nothing is
//! penalised; [`Collector::close`] hands the evidence back beside the
//! certificates.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use alloy_primitives::B256;
use parking_lot::Mutex;
use tracing::{debug, warn};

use crate::bls;
use crate::cert::MobileAttestationCert;
use crate::error::MobileVerifyError;
use crate::mask::encode_mask;
use crate::receipt::Receipt;
use crate::registry::{MobileIndex, Registry};

/// Conflict evidence one window keeps; later conflicts are only counted.
pub const MAX_CONFLICT_EVIDENCE: usize = 64;

/// Counter of receipts refused as [`MobileVerifyError::ConflictingReceipt`].
pub const METRIC_RECEIPT_CONFLICTS_TOTAL: &str = "mobileverify_receipt_conflicts_total";

/// Two authenticated receipts from one device for one block with different
/// signed content: the admitted one and the refused one, both whole
/// (signatures and key included) so a third party can check them offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEvidence {
    /// The device's index in the registry that admitted the receipts.
    pub index: MobileIndex,
    /// The receipt admitted first.
    pub first: Receipt,
    /// The conflicting receipt that was refused.
    pub second: Receipt,
}

impl ConflictEvidence {
    /// Checks the evidence on its own: both signatures verify, under the
    /// same key, for the same block, over different messages.
    pub fn verify(&self) -> Result<(), MobileVerifyError> {
        let (a, b) = (&self.first, &self.second);
        if a.verifier_pubkey != b.verifier_pubkey {
            return Err(MobileVerifyError::BadConflictEvidence("different keys"));
        }
        if a.block_hash != b.block_hash || a.block_number != b.block_number {
            return Err(MobileVerifyError::BadConflictEvidence("different blocks"));
        }
        if a.message() == b.message() {
            return Err(MobileVerifyError::BadConflictEvidence("same signed content"));
        }
        a.verify_signature()?;
        b.verify_signature()?;
        Ok(())
    }
}

/// What [`Collector::close`] returns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosedWindow {
    /// One certificate per receipts root, largest cohort first.
    pub certs: Vec<MobileAttestationCert>,
    /// The first [`MAX_CONFLICT_EVIDENCE`] conflicts, in arrival order.
    pub conflicts: Vec<ConflictEvidence>,
    /// Every conflict refused, evidence kept or not.
    pub conflicts_total: u64,
}

#[derive(Debug, Default)]
struct State {
    closed: bool,
    frozen: bool,
    by_index: HashMap<MobileIndex, Receipt>,
    conflicts: Vec<ConflictEvidence>,
    conflicts_total: u64,
}

/// Same signed content and key; `timestamp_ms` is not signed and ignored.
fn same_signed(a: &Receipt, b: &Receipt) -> bool {
    a.verifier_pubkey == b.verifier_pubkey && a.message() == b.message()
}

/// One block's collection window.
#[derive(Debug)]
pub struct Collector {
    block_hash: B256,
    block_number: u64,
    reg: Arc<Registry>,
    state: Mutex<State>,
}

impl Collector {
    /// Opens a window for one block.
    pub fn new(reg: Arc<Registry>, block_hash: B256, block_number: u64) -> Self {
        Self { block_hash, block_number, reg, state: Mutex::new(State::default()) }
    }

    /// Validates and admits one receipt; returns the device's index. A
    /// resubmission of the admitted receipt is a no-op; a different one
    /// from the same device is refused (see the module docs).
    pub fn add(&self, r: &Receipt) -> Result<MobileIndex, MobileVerifyError> {
        self.add_checked(r, false)
    }

    /// [`Self::add`], skipping the signature pairing when the caller has
    /// already verified this receipt's signature against the key the
    /// registry holds for `r.verifier_pubkey` (the conflict check and the
    /// evidence rely on it).
    pub(crate) fn add_checked(&self, r: &Receipt, signature_verified: bool) -> Result<MobileIndex, MobileVerifyError> {
        if r.block_hash != self.block_hash || r.block_number != self.block_number {
            return Err(MobileVerifyError::WrongBlock {
                got_number: r.block_number,
                got_hash8: hex::encode(&r.block_hash[..8]),
                want_number: self.block_number,
                want_hash8: hex::encode(&self.block_hash[..8]),
            });
        }
        let idx = self.reg.lookup(&r.verifier_pubkey).ok_or(MobileVerifyError::NotRegistered)?;
        if !signature_verified {
            r.verify_signature()?;
        }
        let mut st = self.state.lock();
        if st.closed || st.frozen {
            return Err(MobileVerifyError::WindowClosed);
        }
        // After the signature check: only authenticated receipts can
        // conflict or become evidence.
        let Some(first) = st.by_index.get(&idx) else {
            st.by_index.insert(idx, r.clone());
            return Ok(idx);
        };
        if same_signed(first, r) {
            return Ok(idx);
        }
        let first = first.clone();
        st.conflicts_total += 1;
        metrics::counter!(METRIC_RECEIPT_CONFLICTS_TOTAL).increment(1);
        // Logging is bounded with the evidence: one warn per kept entry.
        if st.conflicts.len() < MAX_CONFLICT_EVIDENCE {
            warn!(
                target: "mobileverify",
                index = idx,
                block = self.block_number,
                hash = %self.block_hash,
                first_root = %first.computed_receipts_root,
                second_root = %r.computed_receipts_root,
                "conflicting receipt from one device refused; first kept"
            );
            st.conflicts.push(ConflictEvidence { index: idx, first, second: r.clone() });
        } else {
            debug!(target: "mobileverify", index = idx, block = self.block_number, "conflicting receipt refused; evidence list full");
        }
        Err(MobileVerifyError::ConflictingReceipt { index: idx, block_number: self.block_number })
    }

    /// Seals intake without discarding what was admitted; returns the
    /// admitted indices, ascending.
    pub fn freeze(&self) -> Vec<MobileIndex> {
        let mut st = self.state.lock();
        st.frozen = true;
        let mut out: Vec<_> = st.by_index.keys().copied().collect();
        out.sort_unstable();
        out
    }

    /// Removes devices before close (cross-node reconciliation); returns how
    /// many were removed. No-op once closed.
    pub fn exclude(&self, banned: &[MobileIndex]) -> usize {
        let mut st = self.state.lock();
        if st.closed {
            return 0;
        }
        banned.iter().filter(|i| st.by_index.remove(i).is_some()).count()
    }

    /// Number of devices admitted.
    pub fn size(&self) -> usize {
        self.state.lock().by_index.len()
    }

    /// Ends the window and aggregates each root bucket: indices ascending,
    /// signatures summed in mask order; certificates largest cohort first,
    /// ties by the smaller root. The conflict evidence comes back beside
    /// them. A second close fails.
    pub fn close(&self, now_ms: u64) -> Result<ClosedWindow, MobileVerifyError> {
        let (by_index, conflicts, conflicts_total) = {
            let mut st = self.state.lock();
            if st.closed {
                return Err(MobileVerifyError::WindowClosed);
            }
            st.closed = true;
            (std::mem::take(&mut st.by_index), std::mem::take(&mut st.conflicts), st.conflicts_total)
        };
        let mut cohorts: BTreeMap<B256, Vec<(MobileIndex, blst::min_pk::Signature)>> = BTreeMap::new();
        for (idx, r) in by_index {
            let Ok(sig) = bls::decode_signature(&r.signature) else { continue };
            cohorts.entry(r.computed_receipts_root).or_default().push((idx, sig));
        }
        let mut certs = Vec::with_capacity(cohorts.len());
        let mut sizes = Vec::with_capacity(cohorts.len());
        for (root, mut members) in cohorts {
            members.sort_by_key(|m| m.0);
            let indices: Vec<_> = members.iter().map(|m| m.0).collect();
            let sigs: Vec<_> = members.iter().map(|m| &m.1).collect();
            let Some(agg) = bls::aggregate_signatures(&sigs) else { continue };
            sizes.push(indices.len());
            certs.push(MobileAttestationCert {
                block_hash: self.block_hash,
                block_number: self.block_number,
                receipts_root: root,
                aggregate_sig: agg.compress(),
                signer_mask: encode_mask(&indices)?,
                window_closed_at: now_ms,
            });
        }
        let mut order: Vec<usize> = (0..certs.len()).collect();
        order.sort_by(|a, b| sizes[*b].cmp(&sizes[*a]).then_with(|| certs[*a].receipts_root.cmp(&certs[*b].receipts_root)));
        let certs = order.into_iter().map(|i| certs[i].clone()).collect();
        Ok(ClosedWindow { certs, conflicts, conflicts_total })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKey;

    fn receipt(k: &DeviceKey, hash: B256, n: u64, root: B256) -> Receipt {
        Receipt {
            block_hash: hash,
            block_number: n,
            computed_receipts_root: root,
            verifier_pubkey: k.pubkey(),
            signature: k.sign_receipt(hash, n, root),
            timestamp_ms: 0,
        }
    }

    #[test]
    fn intake_rules_and_close() {
        let reg = Arc::new(Registry::new());
        let keys: Vec<_> = (1..=4u8).map(|i| DeviceKey::from_ikm(&[i; 32]).unwrap()).collect();
        for k in &keys[..3] {
            reg.register(&k.pubkey(), &k.proof_of_possession()).unwrap();
        }
        reg.commit_epoch_at(1);
        let h = B256::repeat_byte(0x11);
        let col = Collector::new(reg.clone(), h, 5);
        let r1 = B256::repeat_byte(1);
        let r2 = B256::repeat_byte(2);

        let err = col.add(&receipt(&keys[0], h, 6, r1)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "mobileverify: receipt is for a different block: got 6/1111111111111111 want 5/1111111111111111"
        );
        assert_eq!(col.add(&receipt(&keys[3], h, 5, r1)).unwrap_err(), MobileVerifyError::NotRegistered);
        let mut forged = receipt(&keys[0], h, 5, r1);
        forged.computed_receipts_root = r2;
        assert_eq!(col.add(&forged).unwrap_err(), MobileVerifyError::BadReceiptSignature);

        col.add(&receipt(&keys[0], h, 5, r1)).unwrap();
        col.add(&receipt(&keys[1], h, 5, r1)).unwrap();
        let idx2 = col.add(&receipt(&keys[2], h, 5, r2)).unwrap();
        // First wins: device 2's second receipt is refused, it stays in r2.
        assert_eq!(
            col.add(&receipt(&keys[2], h, 5, r1)).unwrap_err(),
            MobileVerifyError::ConflictingReceipt { index: idx2, block_number: 5 }
        );
        assert_eq!(col.size(), 3);
        col.freeze();
        assert_eq!(col.add(&receipt(&keys[0], h, 5, r1)).unwrap_err(), MobileVerifyError::WindowClosed);

        let closed = col.close(77).unwrap();
        let certs = &closed.certs;
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].receipts_root, r1);
        assert_eq!(certs[0].verify(&reg).unwrap().len(), 2);
        assert_eq!(certs[1].receipts_root, r2);
        assert_eq!(certs[1].verify(&reg).unwrap().len(), 1);
        assert_eq!(certs[0].window_closed_at, 77);
        assert_eq!(closed.conflicts_total, 1);
        assert_eq!(closed.conflicts.len(), 1);
        assert_eq!(col.close(78).unwrap_err(), MobileVerifyError::WindowClosed);
    }

    fn one_device(ikm: u8) -> (Arc<Registry>, DeviceKey) {
        let reg = Arc::new(Registry::new());
        let k = DeviceKey::from_ikm(&[ikm; 32]).unwrap();
        reg.register(&k.pubkey(), &k.proof_of_possession()).unwrap();
        reg.commit_epoch_at(1);
        (reg, k)
    }

    #[test]
    fn identical_resubmission_is_a_no_op() {
        let (reg, k) = one_device(7);
        let h = B256::repeat_byte(0x33);
        let col = Collector::new(reg, h, 3);
        let first = receipt(&k, h, 3, B256::repeat_byte(1));
        assert_eq!(col.add(&first).unwrap(), 0);
        assert_eq!(col.add(&first).unwrap(), 0);
        // The timestamp is not signed: a resend with a new clock is the same receipt.
        let mut resent = first;
        resent.timestamp_ms = 99;
        assert_eq!(col.add(&resent).unwrap(), 0);
        assert_eq!(col.size(), 1);
        let closed = col.close(0).unwrap();
        assert_eq!(closed.certs.len(), 1);
        assert!(closed.conflicts.is_empty());
        assert_eq!(closed.conflicts_total, 0);
    }

    #[test]
    fn conflict_is_refused_counted_and_evidenced() {
        let (reg, k) = one_device(8);
        let h = B256::repeat_byte(0x44);
        let (r1, r2) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let col = Collector::new(reg, h, 4);
        let first = receipt(&k, h, 4, r1);
        let second = receipt(&k, h, 4, r2);
        col.add(&first).unwrap();
        let err = col.add(&second).unwrap_err();
        assert_eq!(err, MobileVerifyError::ConflictingReceipt { index: 0, block_number: 4 });
        assert_eq!(
            err.to_string(),
            "mobileverify: conflicting receipt: device 0 already attested block 4 with different content"
        );
        // A resend of the admitted receipt is still fine; the refused one is refused again.
        col.add(&first).unwrap();
        assert!(matches!(col.add(&second), Err(MobileVerifyError::ConflictingReceipt { .. })));

        let closed = col.close(5).unwrap();
        // First wins: the only certificate is r1's.
        assert_eq!(closed.certs.len(), 1);
        assert_eq!(closed.certs[0].receipts_root, r1);
        assert_eq!(closed.conflicts_total, 2);
        assert_eq!(closed.conflicts.len(), 2);
        let ev = &closed.conflicts[0];
        assert_eq!((ev.index, &ev.first, &ev.second), (0, &first, &second));
        ev.verify().unwrap();

        // Offline verification refuses evidence that proves nothing.
        let mut same = ev.clone();
        same.second = same.first.clone();
        assert_eq!(same.verify().unwrap_err(), MobileVerifyError::BadConflictEvidence("same signed content"));
        let mut forged = ev.clone();
        forged.second.signature = forged.first.signature;
        assert_eq!(forged.verify().unwrap_err(), MobileVerifyError::BadReceiptSignature);
        let other = DeviceKey::from_ikm(&[9u8; 32]).unwrap();
        let mut keys = ev.clone();
        keys.second = receipt(&other, h, 4, r2);
        assert_eq!(keys.verify().unwrap_err(), MobileVerifyError::BadConflictEvidence("different keys"));
        let mut blocks = ev.clone();
        blocks.second = receipt(&k, h, 5, r2);
        assert_eq!(blocks.verify().unwrap_err(), MobileVerifyError::BadConflictEvidence("different blocks"));
    }

    #[test]
    fn conflicts_are_counted_in_the_metric() {
        use metrics_util::debugging::{DebugValue, DebuggingRecorder};
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let (reg, k) = one_device(12);
        let h = B256::repeat_byte(0x77);
        let col = Collector::new(reg, h, 2);
        metrics::with_local_recorder(&recorder, || {
            col.add(&receipt(&k, h, 2, B256::repeat_byte(1))).unwrap();
            col.add(&receipt(&k, h, 2, B256::repeat_byte(1))).unwrap();
            col.add(&receipt(&k, h, 2, B256::repeat_byte(2))).unwrap_err();
            col.add(&receipt(&k, h, 2, B256::repeat_byte(3))).unwrap_err();
        });
        let total: u64 = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .filter(|(key, ..)| key.key().name() == METRIC_RECEIPT_CONFLICTS_TOTAL)
            .map(|(.., v)| match v {
                DebugValue::Counter(c) => c,
                _ => 0,
            })
            .sum();
        assert_eq!(total, 2);
    }

    #[test]
    fn forged_second_receipt_is_a_bad_signature_not_evidence() {
        let (reg, k) = one_device(10);
        let h = B256::repeat_byte(0x55);
        let (r1, r2) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let col = Collector::new(reg, h, 6);
        col.add(&receipt(&k, h, 6, r1)).unwrap();
        // Same device key, different root, signature from the first message.
        let mut forged = receipt(&k, h, 6, r1);
        forged.computed_receipts_root = r2;
        assert_eq!(col.add(&forged).unwrap_err(), MobileVerifyError::BadReceiptSignature);
        let closed = col.close(0).unwrap();
        assert!(closed.conflicts.is_empty());
        assert_eq!(closed.conflicts_total, 0);
        assert_eq!(closed.certs[0].receipts_root, r1);
    }

    #[test]
    fn evidence_is_capped_and_counting_goes_on() {
        let (reg, k) = one_device(11);
        let h = B256::repeat_byte(0x66);
        let col = Collector::new(reg, h, 8);
        col.add(&receipt(&k, h, 8, B256::ZERO)).unwrap();
        let extra = 5u8;
        for i in 1..=(MAX_CONFLICT_EVIDENCE as u8 + extra) {
            let err = col.add(&receipt(&k, h, 8, B256::repeat_byte(i))).unwrap_err();
            assert!(matches!(err, MobileVerifyError::ConflictingReceipt { index: 0, block_number: 8 }));
        }
        let closed = col.close(0).unwrap();
        assert_eq!(closed.conflicts.len(), MAX_CONFLICT_EVIDENCE);
        assert_eq!(closed.conflicts_total, (MAX_CONFLICT_EVIDENCE + extra as usize) as u64);
        // The kept entries are the first ones, in arrival order.
        for (i, ev) in closed.conflicts.iter().enumerate() {
            assert_eq!(ev.second.computed_receipts_root, B256::repeat_byte(i as u8 + 1));
            ev.verify().unwrap();
        }
    }

    #[test]
    fn close_order_ties_by_smaller_root() {
        let reg = Arc::new(Registry::new());
        let keys: Vec<_> = (1..=2u8).map(|i| DeviceKey::from_ikm(&[i; 32]).unwrap()).collect();
        for k in &keys {
            reg.register(&k.pubkey(), &k.proof_of_possession()).unwrap();
        }
        reg.commit_epoch_at(1);
        let h = B256::repeat_byte(0x22);
        let col = Collector::new(reg, h, 9);
        let (low, high) = (B256::repeat_byte(1), B256::repeat_byte(2));
        col.add(&receipt(&keys[0], h, 9, high)).unwrap();
        col.add(&receipt(&keys[1], h, 9, low)).unwrap();
        let roots: Vec<_> = col.close(0).unwrap().certs.iter().map(|c| c.receipts_root).collect();
        assert_eq!(roots, vec![low, high]);
    }
}
