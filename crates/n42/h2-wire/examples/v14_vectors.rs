// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generator for the test vectors of `docs/V14_SPEC_DRAFT.md` (DRAFT, v1.4).
//!
//! Every byte the draft quotes is produced here by the real codec
//! (`encode_h2_qc`, `decode_h2_qc`, `encode_message`, the H2-v4 signing
//! domains) and blst (gov5's POP ciphersuite, `sign_h2_v4`). The view-report
//! and ProposalV2 encoders, the join-certificate (kind 4) codec with its
//! distinct-message aggregate check, the view-report decoder and the
//! requester's acceptance check below are reference code for the draft, run here so every
//! accept / refuse result in the JSON is computed, not asserted. Nothing in
//! this file is normative: where it disagrees with the draft's text, the text
//! wins and this file has a bug. Regenerate with
//!
//! ```text
//! cargo run -p n42-h2-wire --example v14_vectors
//! ```
//!
//! Output is one JSON object on stdout.

#![recursion_limit = "512"]

use alloy_primitives::{B256, keccak256};
use n42_h2_primitives::{BlsPublicKey, BlsSecretKey, BlsSignature, bls::AggregateSignature};
use n42_h2_wire::{
    H2V4ChainIdentity, commit_signing_message,
    h2_wire::{
        H2Message, H2NewView, H2Proposal, H2QuorumCertificate, H2TimeoutCertificate, decode_h2_qc,
        encode_h2_qc, encode_message,
    },
    proposal_signing_message, timeout_signing_message, vote_signing_message,
};
use serde_json::{Value, json};

const N: usize = 4;
const QUORUM: usize = 3;

/// v1.4 phase bytes, continuing gov5's `h2V4Proposal..h2V4NewView` (1..5).
const PHASE_PROPOSAL_V2: u8 = 6;
const PHASE_VIEW_REPORT: u8 = 7;

/// The view report's tag (renamed from AM43's "N42P1VIEW": the protocol runs on
/// every profile).
const VIEW_REPORT_TAG: &[u8; 10] = b"N42VIEWRPT";

/// Kind byte of the Profile-2 ProposalV2 message (kinds 1-7 are v1.3).
const KIND_PROPOSAL_V2: u8 = 8;

/// Certificate kinds of a view report.
const KIND_QC_VOTE: u8 = 1;
const KIND_QC_COMMIT: u8 = 2;
const KIND_TC: u8 = 3;
/// Join certificate (amendment of 2026-12-01): f+1 Timeout signatures at
/// views >= w, one aggregate; its view is min(view_i) - 1.
const KIND_JC: u8 = 4;

/// Response body: version, member, v_m, kind, changes_hash, cert_len, then the
/// certificate and the signature.
const REPORT_FIXED: usize = 1 + 4 + 8 + 1 + 32 + 4 + 96;

/// Validator cap of the H2 codec (`MAX_VALIDATORS`).
const MAX_VALIDATORS: usize = 4096;

fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity {
        chain_id: 1143,
        genesis_hash: keccak256(b"n42-v14-vector-genesis"),
    }
}

fn keys() -> Vec<BlsSecretKey> {
    (0..N)
        .map(|i| {
            let ikm = keccak256([b"n42-v14-vector-key".as_slice(), &[i as u8]].concat());
            BlsSecretKey::key_gen(&ikm.0).expect("key_gen")
        })
        .collect()
}

/// gov5's `h2V4Base`: prefix, phase, chain id LE, genesis hash, view LE.
fn base(phase: u8, view: u64) -> Vec<u8> {
    let id = identity();
    let mut out = Vec::with_capacity(56);
    out.extend_from_slice(b"N42H2V4");
    out.push(phase);
    out.extend_from_slice(&id.chain_id.to_le_bytes());
    out.extend_from_slice(id.genesis_hash.as_slice());
    out.extend_from_slice(&view.to_le_bytes());
    out
}

/// gov5 bitmap: u16 LE validator count, then LSB-first bits.
fn bitmap_n(n: usize, signers: &[usize]) -> Vec<u8> {
    let mut out = (n as u16).to_le_bytes().to_vec();
    out.resize(2 + n.div_ceil(8), 0);
    for &i in signers {
        out[2 + i / 8] |= 1 << (i % 8);
    }
    out
}

fn bitmap(signers: &[usize]) -> Vec<u8> {
    bitmap_n(N, signers)
}

fn signers_of(bitmap: &[u8]) -> Option<Vec<usize>> {
    if bitmap.len() != 2 + N.div_ceil(8) || u16::from_le_bytes([bitmap[0], bitmap[1]]) as usize != N
    {
        return None;
    }
    Some(
        (0..N)
            .filter(|i| bitmap[2 + i / 8] & (1 << (i % 8)) != 0)
            .collect(),
    )
}

/// The domain a QC's aggregate is over.
#[derive(Clone, Copy)]
enum Domain {
    Vote,
    Commit(B256),
}

fn qc_message(domain: Domain, view: u64, hash: B256) -> Vec<u8> {
    match domain {
        Domain::Vote => vote_signing_message(identity(), view, hash).to_vec(),
        Domain::Commit(changes) => commit_signing_message(identity(), view, hash, changes).to_vec(),
    }
}

/// A QC on `(view, hash)` signed by `signers` in `domain`; the aggregate is
/// over `signed_hash`, which differs from `hash` for a forged QC.
fn qc_in(
    keys: &[BlsSecretKey],
    domain: Domain,
    view: u64,
    hash: B256,
    signed_hash: B256,
    signers: &[usize],
) -> H2QuorumCertificate {
    let msg = qc_message(domain, view, signed_hash);
    let sigs: Vec<BlsSignature> = signers.iter().map(|&i| keys[i].sign_h2_v4(&msg)).collect();
    let refs: Vec<&BlsSignature> = sigs.iter().collect();
    let agg = AggregateSignature::aggregate(&refs).expect("aggregate");
    H2QuorumCertificate {
        view,
        block_hash: hash,
        aggregate_signature: agg.to_bytes().to_vec(),
        signers_bitmap: bitmap(signers),
    }
}

fn qc(
    keys: &[BlsSecretKey],
    view: u64,
    hash: B256,
    signed_hash: B256,
    signers: &[usize],
) -> H2QuorumCertificate {
    qc_in(keys, Domain::Vote, view, hash, signed_hash, signers)
}

/// The canonical genesis QC on the wire: view 0, zero block hash, empty
/// aggregate and empty bitmap (n42-rs `wire_bridge::is_genesis_qc`).
fn genesis_qc() -> H2QuorumCertificate {
    H2QuorumCertificate {
        view: 0,
        block_hash: B256::ZERO,
        aggregate_signature: Vec::new(),
        signers_bitmap: Vec::new(),
    }
}

fn is_genesis_qc(qc: &H2QuorumCertificate) -> bool {
    *qc == genesis_qc()
}

/// One aggregate check in one domain (the BLS cost item 3 caches).
fn aggregate_ok(keys: &[BlsSecretKey], msg: &[u8], aggregate: &[u8], bitmap: &[u8]) -> bool {
    let Some(signers) = signers_of(bitmap) else {
        return false;
    };
    if signers.len() < QUORUM {
        return false;
    }
    let pks: Vec<BlsPublicKey> = signers.iter().map(|&i| keys[i].public_key()).collect();
    let refs: Vec<&BlsPublicKey> = pks.iter().collect();
    let Ok(bytes) = <[u8; 96]>::try_from(aggregate) else {
        return false;
    };
    let Ok(sig) = BlsSignature::from_bytes(&bytes) else {
        return false;
    };
    AggregateSignature::verify_h2_v4_aggregate(msg, &sig, &refs).is_ok()
}

/// A QC in the Vote domain only (a Round-1 QC).
fn verify_qc(keys: &[BlsSecretKey], qc: &H2QuorumCertificate) -> bool {
    aggregate_ok(
        keys,
        &qc_message(Domain::Vote, qc.view, qc.block_hash),
        &qc.aggregate_signature,
        &qc.signers_bitmap,
    )
}

/// An embedded QC (HighQC, justify): genesis, else Vote, else Commit with the
/// explicitly carried changes_hash; refused only after every domain failed.
fn verify_embedded_qc(keys: &[BlsSecretKey], qc: &H2QuorumCertificate, changes_hash: B256) -> bool {
    if qc.view == 0 {
        return is_genesis_qc(qc);
    }
    verify_qc(keys, qc)
        || aggregate_ok(
            keys,
            &qc_message(Domain::Commit(changes_hash), qc.view, qc.block_hash),
            &qc.aggregate_signature,
            &qc.signers_bitmap,
        )
}

/// A TC on `view` signed by `signers` over `base(4, view)`, carrying `high_qc`.
fn tc(
    keys: &[BlsSecretKey],
    view: u64,
    signers: &[usize],
    high_qc: H2QuorumCertificate,
) -> H2TimeoutCertificate {
    let msg = timeout_signing_message(identity(), view);
    let sigs: Vec<BlsSignature> = signers.iter().map(|&i| keys[i].sign_h2_v4(&msg)).collect();
    let refs: Vec<&BlsSignature> = sigs.iter().collect();
    let agg = AggregateSignature::aggregate(&refs).expect("aggregate");
    H2TimeoutCertificate {
        view,
        aggregate_signature: agg.to_bytes().to_vec(),
        signers_bitmap: bitmap(signers),
        high_qc,
    }
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_le_bytes());
    out.extend_from_slice(field);
}

/// The TC codec of `NewView.timeout_certificate` (h2_wire.rs `encode_tc`, which
/// is private): view LE, then u32-LE-prefixed aggregate, bitmap and HighQC. The
/// result is checked against the real codec by locating it inside an encoded
/// NewView.
fn tc_ssz(keys: &[BlsSecretKey], t: &H2TimeoutCertificate) -> Vec<u8> {
    let mut out = t.view.to_le_bytes().to_vec();
    put(&mut out, &t.aggregate_signature);
    put(&mut out, &t.signers_bitmap);
    put(&mut out, &encode_h2_qc(&t.high_qc).expect("qc"));
    let new_view = H2Message::NewView(H2NewView {
        view: t.view + 1,
        timeout_certificate: t.clone(),
        leader: 0,
        signature: keys[0].sign_h2_v4(b"placeholder"),
    });
    let wire = encode_message(&new_view).expect("encode");
    let mut framed = (out.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(&out);
    assert!(
        wire.windows(framed.len()).any(|w| w == framed.as_slice()),
        "TC bytes match the codec"
    );
    out
}

/// Reads one u32-LE-prefixed field.
fn take<'a>(data: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let len = u32::from_le_bytes(data.get(*at..*at + 4)?.try_into().ok()?) as usize;
    let field = data.get(*at + 4..*at + 4 + len)?;
    *at += 4 + len;
    Some(field)
}

/// Decodes a TC and re-encodes it through the real codec (canonical check).
fn decode_tc(keys: &[BlsSecretKey], data: &[u8]) -> Result<H2TimeoutCertificate, String> {
    let view = u64::from_le_bytes(data.get(..8).ok_or("truncated TC")?.try_into().expect("8"));
    let mut at = 8;
    let aggregate_signature = take(data, &mut at).ok_or("truncated TC")?.to_vec();
    let signers_bitmap = take(data, &mut at).ok_or("truncated TC")?.to_vec();
    let high_qc =
        decode_h2_qc(take(data, &mut at).ok_or("truncated TC")?).map_err(|e| e.to_string())?;
    if at != data.len() {
        return Err("trailing bytes in TC".into());
    }
    // The codec refuses a non-canonical bitmap; check it through a QC encode.
    encode_h2_qc(&H2QuorumCertificate {
        view,
        block_hash: B256::ZERO,
        aggregate_signature: Vec::new(),
        signers_bitmap: signers_bitmap.clone(),
    })
    .map_err(|e| format!("TC bitmap: {e}"))?;
    let t = H2TimeoutCertificate {
        view,
        aggregate_signature,
        signers_bitmap,
        high_qc,
    };
    if tc_ssz(keys, &t) != data {
        return Err("non-canonical TC".into());
    }
    Ok(t)
}

fn verify_single(keys: &[BlsSecretKey], signer: usize, msg: &[u8], sig: &BlsSignature) -> bool {
    keys[signer]
        .public_key()
        .verify_h2_v4_prevalidated(msg, sig)
        .is_ok()
}

/// f of a set of `n` members.
const fn fault_tolerance(n: usize) -> usize {
    (n - 1) / 3
}

// ------------------------------------------------- ViewAfterTimeout --

/// The chain's view-change rules (Profile 1: rotate-on-timeout active from
/// view 0, A22): `hotstuff.leaderTenure` and `hotstuff.epochLength`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rules {
    tenure: u64,
    epoch_length: u64,
}

/// Tenure 1: `VAT(t) = t + 1` whatever the epoch length. The rules of every
/// vector written before the tenure amendment (schemas 0-3).
const TENURE_1: Rules = Rules { tenure: 1, epoch_length: 0 };

/// The replay genesis's rules (tenure 8, epoch 200).
const TENURE_8: Rules = Rules { tenure: 8, epoch_length: 200 };

/// ViewAfterTimeout (sync standard section 10.4; gov5 `ViewAfterTimeout`,
/// n42-rs `LeaderSelector::view_after_timeout`, n42-26 `view_after_tc`):
/// the view a TC of view `t` enters. Defined for `1 <= t < 2^64 - 1` (a TC
/// of view 0 or of the last view is refused); the last view saturates.
const fn vat(t: u64, rules: Rules, rotate: bool) -> u64 {
    if t == u64::MAX {
        return u64::MAX;
    }
    let next = t + 1;
    let tenure = rules.tenure;
    if !rotate || tenure <= 1 {
        return next;
    }
    let window = t / tenure + 1;
    let Some(target) = window.checked_mul(tenure) else {
        return next;
    };
    if target < next {
        return next;
    }
    if rules.epoch_length > 0 && t >= 1 {
        if let Some(boundary) = ((t - 1) / rules.epoch_length + 1).checked_mul(rules.epoch_length) {
            if let Some(boundary) = boundary.checked_add(1) {
                if boundary > t && boundary < target {
                    return boundary;
                }
            }
        }
    }
    target
}

/// `enter(cert)` (n42-58, tenure amendment): the view a certificate lets its
/// holder enter. QC of view c (the genesis QC included): c + 1. TC of view
/// t >= 1: VAT(t). JC: min(view_i) = JC.view + 1.
const fn enter(kind: u8, cert_view: u64, rules: Rules) -> u64 {
    match kind {
        KIND_TC => vat(cert_view, rules, true),
        _ => cert_view + 1,
    }
}

/// The kind order on an enter() and view tie: QC, then TC, then JC.
const fn kind_rank(kind: u8) -> u8 {
    match kind {
        KIND_QC_VOTE | KIND_QC_COMMIT => 0,
        KIND_TC => 1,
        _ => 2,
    }
}

/// The responder's choice among held certificates `(kind, view)`: the
/// maximal enter(), then the higher view, then QC > TC > JC.
fn choose_report(held: &[(u8, u64)], rules: Rules) -> (u8, u64) {
    *held
        .iter()
        .max_by(|a, b| {
            enter(a.0, a.1, rules)
                .cmp(&enter(b.0, b.1, rules))
                .then(a.1.cmp(&b.1))
                .then(kind_rank(b.0).cmp(&kind_rank(a.0)))
        })
        .expect("a held certificate")
}

/// The H2-v4 DST (gov5's POP ciphersuite), for the distinct-message check.
const H2_V4_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

// ------------------------------------------------------------- V14-1 JC --

/// A JC as groups `(view, signers)` in the order given; refusal vectors pass
/// them out of order on purpose. The one encoding (n42-58, 2026-12-01):
/// u16 group count, then per group view u64, u16 count, the u16 signers, then
/// the 96-byte aggregate.
fn encode_jc_groups(groups: &[(u64, &[u16])], aggregate: &[u8; 96]) -> Vec<u8> {
    let mut out = (groups.len() as u16).to_le_bytes().to_vec();
    for (view, signers) in groups {
        out.extend_from_slice(&view.to_le_bytes());
        out.extend_from_slice(&(signers.len() as u16).to_le_bytes());
        for signer in *signers {
            out.extend_from_slice(&signer.to_le_bytes());
        }
    }
    out.extend_from_slice(aggregate);
    out
}

/// The canonical encoding of a set of entries: groups by ascending view,
/// signers ascending in each.
fn encode_jc(entries: &[(u16, u64)], aggregate: &[u8; 96]) -> Vec<u8> {
    let mut views: Vec<u64> = entries.iter().map(|e| e.1).collect();
    views.sort_unstable();
    views.dedup();
    let groups: Vec<(u64, Vec<u16>)> = views
        .into_iter()
        .map(|view| {
            let mut signers: Vec<u16> = entries
                .iter()
                .filter(|e| e.1 == view)
                .map(|e| e.0)
                .collect();
            signers.sort_unstable();
            (view, signers)
        })
        .collect();
    let refs: Vec<(u64, &[u16])> = groups.iter().map(|(v, s)| (*v, s.as_slice())).collect();
    encode_jc_groups(&refs, aggregate)
}

/// Each signer's Timeout signature at its view, aggregated.
fn jc_aggregate(keys: &[BlsSecretKey], entries: &[(u16, u64)]) -> [u8; 96] {
    let sigs: Vec<BlsSignature> = entries
        .iter()
        .map(|&(s, v)| keys[s as usize].sign_h2_v4(&timeout_signing_message(identity(), v)))
        .collect();
    let refs: Vec<&BlsSignature> = sigs.iter().collect();
    AggregateSignature::aggregate(&refs)
        .expect("aggregate")
        .to_bytes()
}

fn read_u16(data: &[u8], at: &mut usize) -> Option<u16> {
    let v = u16::from_le_bytes(data.get(*at..*at + 2)?.try_into().ok()?);
    *at += 2;
    Some(v)
}

fn read_u64(data: &[u8], at: &mut usize) -> Option<u64> {
    let v = u64::from_le_bytes(data.get(*at..*at + 8)?.try_into().ok()?);
    *at += 8;
    Some(v)
}

/// Appends a signer, refusing a repeat or a descent.
fn push_signer(seen: &mut Vec<u16>, last: &mut Option<u16>, signer: u16) -> Result<(), String> {
    if seen.contains(&signer) {
        return Err("JC: duplicate signer".into());
    }
    if last.is_some_and(|l| signer < l) {
        return Err("JC: signers not ascending".into());
    }
    *last = Some(signer);
    seen.push(signer);
    Ok(())
}

/// A decoded JC: the (signer, view) entries by signer, and the aggregate.
type DecodedJc = (Vec<(u16, u64)>, [u8; 96]);

/// Decodes a JC against a set of `n` members: structure, f+1 entries,
/// members, views >= 1. Returns the entries (by signer)
/// and the aggregate.
fn decode_jc(data: &[u8], n: usize) -> Result<DecodedJc, String> {
    let truncated = || "JC: truncated".to_string();
    let mut at = 0;
    let mut entries = Vec::new();
    let mut seen = Vec::new();
    let groups = read_u16(data, &mut at).ok_or_else(truncated)?;
    if groups == 0 {
        return Err("JC: no group".into());
    }
    let mut last_view: Option<u64> = None;
    for _ in 0..groups {
        let view = read_u64(data, &mut at).ok_or_else(truncated)?;
        if last_view.is_some_and(|l| view <= l) {
            return Err("JC: views not ascending".into());
        }
        last_view = Some(view);
        let count = read_u16(data, &mut at).ok_or_else(truncated)?;
        if count == 0 {
            return Err("JC: empty group".into());
        }
        let mut last = None;
        for _ in 0..count {
            let signer = read_u16(data, &mut at).ok_or_else(truncated)?;
            push_signer(&mut seen, &mut last, signer)?;
            entries.push((signer, view));
        }
    }
    entries.sort_unstable();
    let aggregate: [u8; 96] = data
        .get(at..at + 96)
        .ok_or_else(truncated)?
        .try_into()
        .expect("96");
    if at + 96 != data.len() {
        return Err("JC: trailing bytes".into());
    }
    let need = fault_tolerance(n) + 1;
    if entries.len() != need {
        return Err(format!("JC: {} entries, needs f+1 = {need}", entries.len()));
    }
    if entries.iter().any(|&(s, _)| s as usize >= n) {
        return Err("JC: signer not a member".into());
    }
    if entries.iter().any(|&(_, v)| v == 0) {
        return Err("JC: view 0".into());
    }
    Ok((entries, aggregate))
}

/// BLS AggregateVerify over the distinct per-view messages `base(4, view)`:
/// the keys of one view are summed, then one pairing per distinct view.
fn jc_aggregate_ok(keys: &[BlsSecretKey], entries: &[(u16, u64)], aggregate: &[u8; 96]) -> bool {
    let Ok(sig) = blst::min_pk::Signature::sig_validate(aggregate, true) else {
        return false;
    };
    let mut views: Vec<u64> = entries.iter().map(|e| e.1).collect();
    views.sort_unstable();
    views.dedup();
    let mut msgs = Vec::new();
    let mut apks = Vec::new();
    for &view in &views {
        let pks: Vec<blst::min_pk::PublicKey> = entries
            .iter()
            .filter(|e| e.1 == view)
            .map(|&(s, _)| {
                blst::min_pk::PublicKey::from_bytes(&keys[s as usize].public_key().to_bytes())
                    .expect("pk")
            })
            .collect();
        let refs: Vec<&blst::min_pk::PublicKey> = pks.iter().collect();
        let Ok(apk) = blst::min_pk::AggregatePublicKey::aggregate(&refs, true) else {
            return false;
        };
        apks.push(apk.to_public_key());
        msgs.push(timeout_signing_message(identity(), view).to_vec());
    }
    let msg_refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
    let pk_refs: Vec<&blst::min_pk::PublicKey> = apks.iter().collect();
    sig.aggregate_verify(false, &msg_refs, H2_V4_DST, &pk_refs, false)
        == blst::BLST_ERROR::BLST_SUCCESS
}

fn hx(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

// ------------------------------------------------------------- V14-1 --

/// The signed preimage (130 bytes).
fn view_report_preimage(
    nonce: B256,
    v_m: u64,
    kind: u8,
    changes_hash: B256,
    cert: &[u8],
) -> Vec<u8> {
    let mut digest_input = vec![kind];
    digest_input.extend_from_slice(changes_hash.as_slice());
    digest_input.extend_from_slice(cert);
    let mut out = base(PHASE_VIEW_REPORT, v_m);
    out.extend_from_slice(VIEW_REPORT_TAG);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(keccak256(&digest_input).as_slice());
    out
}

struct Report {
    version: u8,
    member: u32,
    v_m: u64,
    kind: u8,
    changes_hash: B256,
    cert: Vec<u8>,
    signature: [u8; 96],
}

impl Report {
    fn signed(
        keys: &[BlsSecretKey],
        signer: usize,
        nonce: B256,
        member: u32,
        v_m: u64,
        kind: u8,
        changes_hash: B256,
        cert: Vec<u8>,
    ) -> Self {
        let sig =
            keys[signer].sign_h2_v4(&view_report_preimage(nonce, v_m, kind, changes_hash, &cert));
        Self {
            version: 1,
            member,
            v_m,
            kind,
            changes_hash,
            cert,
            signature: sig.to_bytes(),
        }
    }

    /// Response body, before the ssz_snappy framing.
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.version];
        out.extend_from_slice(&self.member.to_le_bytes());
        out.extend_from_slice(&self.v_m.to_le_bytes());
        out.push(self.kind);
        out.extend_from_slice(self.changes_hash.as_slice());
        put(&mut out, &self.cert);
        out.extend_from_slice(&self.signature);
        out
    }

    fn decode(body: &[u8], cap: usize) -> Result<Self, String> {
        if body.len() > cap {
            return Err(format!("body {} bytes above the cap {cap}", body.len()));
        }
        if body.len() < REPORT_FIXED {
            return Err("truncated".into());
        }
        let version = body[0];
        if version != 1 {
            return Err(format!("version {version}"));
        }
        let member = u32::from_le_bytes(body[1..5].try_into().expect("4"));
        let v_m = u64::from_le_bytes(body[5..13].try_into().expect("8"));
        let kind = body[13];
        let changes_hash = B256::from_slice(&body[14..46]);
        let mut at = 46;
        let cert = take(body, &mut at).ok_or("truncated")?.to_vec();
        let signature: [u8; 96] = body
            .get(at..at + 96)
            .ok_or("truncated")?
            .try_into()
            .expect("96");
        if at + 96 != body.len() {
            return Err("trailing bytes".into());
        }
        Ok(Self {
            version,
            member,
            v_m,
            kind,
            changes_hash,
            cert,
            signature,
        })
    }
}

/// The requester's acceptance check under the chain's `rules`. Ok((cert view,
/// enter(cert))) when the reply counts.
fn check_report(
    keys: &[BlsSecretKey],
    body: &[u8],
    nonce: B256,
    cap: usize,
    rules: Rules,
) -> Result<(u64, u64), String> {
    let r = Report::decode(body, cap)?;
    let m = r.member as usize;
    if m >= N {
        return Err("not a member".into());
    }
    let sig = BlsSignature::from_bytes(&r.signature).map_err(|_| "bad signature encoding")?;
    if !verify_single(
        keys,
        m,
        &view_report_preimage(nonce, r.v_m, r.kind, r.changes_hash, &r.cert),
        &sig,
    ) {
        return Err("signature".into());
    }
    let cert_view = match r.kind {
        KIND_QC_VOTE | KIND_QC_COMMIT => {
            let q = decode_h2_qc(&r.cert).map_err(|e| format!("cert: {e}"))?;
            if encode_h2_qc(&q).map_err(|e| e.to_string())? != r.cert {
                return Err("non-canonical cert".into());
            }
            if r.kind == KIND_QC_VOTE && r.changes_hash != B256::ZERO {
                return Err("changes_hash must be zero for kind 1".into());
            }
            let ok = if q.view == 0 {
                r.kind == KIND_QC_VOTE && is_genesis_qc(&q)
            } else if r.kind == KIND_QC_VOTE {
                verify_qc(keys, &q)
            } else {
                aggregate_ok(
                    keys,
                    &qc_message(Domain::Commit(r.changes_hash), q.view, q.block_hash),
                    &q.aggregate_signature,
                    &q.signers_bitmap,
                )
            };
            if !ok {
                return Err("certificate does not verify".into());
            }
            q.view
        }
        KIND_TC => {
            let t = decode_tc(keys, &r.cert)?;
            if !aggregate_ok(
                keys,
                &timeout_signing_message(identity(), t.view),
                &t.aggregate_signature,
                &t.signers_bitmap,
            ) {
                return Err("TC aggregate".into());
            }
            if t.high_qc.view >= t.view || !verify_embedded_qc(keys, &t.high_qc, r.changes_hash) {
                return Err("TC HighQC".into());
            }
            t.view
        }
        KIND_JC => {
            if r.changes_hash != B256::ZERO {
                return Err("changes_hash must be zero for kind 4".into());
            }
            let (entries, aggregate) = decode_jc(&r.cert, N)?;
            if !jc_aggregate_ok(keys, &entries, &aggregate) {
                return Err("JC aggregate".into());
            }
            // view_i >= 1 is checked at decode.
            entries.iter().map(|e| e.1).min().expect("f+1 >= 1 entries") - 1
        }
        other => return Err(format!("cert_kind {other}")),
    };
    // Check 5: enter(cert) >= v_m. Where enter(cert) = cert.view + 1 (a QC,
    // a JC, any TC at tenure 1) the reason keeps the schema-3 text.
    let entered = enter(r.kind, cert_view, rules);
    if entered < r.v_m {
        if entered == cert_view + 1 {
            return Err(format!("bound: {cert_view} + 1 < {}", r.v_m));
        }
        return Err(format!("bound: enter {entered} < {}", r.v_m));
    }
    Ok((cert_view, entered))
}

/// The result object. Under [`TENURE_1`] it is the schema-3 shape (no
/// `enter`), so every earlier entry stays byte-identical.
fn result_json(outcome: Result<(u64, u64), String>, rules: Rules) -> Value {
    match outcome {
        Ok((view, _)) if rules == TENURE_1 => json!({"accept": true, "cert_view": view}),
        Ok((view, entered)) => json!({"accept": true, "cert_view": view, "enter": entered}),
        Err(reason) => json!({"accept": false, "reason": reason}),
    }
}

fn report_json(keys: &[BlsSecretKey], r: &Report, nonce: B256, cap: usize) -> Value {
    report_json_under(keys, r, nonce, cap, TENURE_1)
}

fn report_json_under(
    keys: &[BlsSecretKey],
    r: &Report,
    nonce: B256,
    cap: usize,
    rules: Rules,
) -> Value {
    let body = r.encode();
    json!({
        "member": r.member,
        "v_m": r.v_m,
        "cert_kind": r.kind,
        "changes_hash": hx(r.changes_hash),
        "cert": hx(&r.cert),
        "preimage": hx(view_report_preimage(nonce, r.v_m, r.kind, r.changes_hash, &r.cert)),
        "signature": hx(r.signature),
        "response_body": hx(&body),
        "result": result_json(check_report(keys, &body, nonce, cap, rules), rules),
    })
}

fn raw_json(keys: &[BlsSecretKey], body: &[u8], nonce: B256, cap: usize) -> Value {
    json!({
        "response_body": hx(body),
        "result": result_json(check_report(keys, body, nonce, cap, TENURE_1), TENURE_1),
    })
}

// ------------------------------------------------------------- V14-2 --

/// ProposalV2 preimage (296 bytes).
fn proposal_v2_preimage(
    p: &H2Proposal,
    epoch: u64,
    changes_hash: B256,
    justify_changes_hash: B256,
) -> Vec<u8> {
    let justify = encode_h2_qc(&p.justify_qc).expect("qc");
    let prepare = p.prepare_qc.as_ref().map(|q| encode_h2_qc(q).expect("qc"));
    let mut out = base(PHASE_PROPOSAL_V2, p.view);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(p.block_hash.as_slice());
    out.extend_from_slice(changes_hash.as_slice());
    out.extend_from_slice(&p.justify_qc.view.to_le_bytes());
    out.extend_from_slice(p.justify_qc.block_hash.as_slice());
    out.extend_from_slice(justify_changes_hash.as_slice());
    out.extend_from_slice(keccak256(&justify).as_slice());
    out.extend_from_slice(prepare.map(keccak256).unwrap_or(B256::ZERO).as_slice());
    out.extend_from_slice(p.tx_root_hash.as_slice());
    out
}

/// Kind-8 message: the kind-1 payload from the real codec, then the
/// u32-LE-prefixed justify_changes_hash, in the H2 envelope (kind u8, u32 LE
/// payload length).
fn proposal_v2_wire(p: &H2Proposal, justify_changes_hash: B256) -> Vec<u8> {
    let kind1 = encode_message(&H2Message::Proposal(p.clone())).expect("encode");
    assert_eq!(kind1[0], 1);
    assert_eq!(
        u32::from_le_bytes(kind1[1..5].try_into().expect("4")) as usize,
        kind1.len() - 5
    );
    let mut payload = kind1[5..].to_vec();
    put(&mut payload, justify_changes_hash.as_slice());
    let mut out = vec![KIND_PROPOSAL_V2];
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

// ------------------------------------------------------------- V14-3 --

/// The failed-check cache key (informative).
fn cache_key(set_id: B256, msg: &[u8], aggregate: &[u8], bitmap: &[u8]) -> B256 {
    let mut input = b"N42V14QCFAIL".to_vec();
    input.extend_from_slice(set_id.as_slice());
    input.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    input.extend_from_slice(msg);
    input.extend_from_slice(aggregate);
    input.extend_from_slice(bitmap);
    keccak256(input)
}

fn main() {
    let keys = keys();
    let id = identity();
    let pubkeys: Vec<String> = keys.iter().map(|k| hx(k.public_key().to_bytes())).collect();
    let mut set_bytes = Vec::new();
    for k in &keys {
        set_bytes.extend_from_slice(&k.public_key().to_bytes());
    }
    let set_id = keccak256(&set_bytes);

    // ---------------- size caps at 4096 validators ----------------
    let max_bitmap = bitmap_n(MAX_VALIDATORS, &(0..MAX_VALIDATORS).collect::<Vec<_>>());
    let max_qc = encode_h2_qc(&H2QuorumCertificate {
        view: u64::MAX,
        block_hash: B256::repeat_byte(0xff),
        aggregate_signature: vec![0xff; 96],
        signers_bitmap: max_bitmap.clone(),
    })
    .expect("max qc");
    let mut max_tc = u64::MAX.to_le_bytes().to_vec();
    put(&mut max_tc, &[0xff; 96]);
    put(&mut max_tc, &max_bitmap);
    put(&mut max_tc, &max_qc);
    // The largest JC: f+1 entries at 4,096 members, all views distinct (one
    // group per signer).
    let max_jc_entries: Vec<(u16, u64)> = (0..=fault_tolerance(MAX_VALIDATORS))
        .map(|i| (i as u16, u64::MAX - i as u64))
        .collect();
    let max_jc = encode_jc(&max_jc_entries, &[0xff; 96]);
    let cert_cap = max_qc.len().max(max_tc.len()).max(max_jc.len());
    let body_cap = REPORT_FIXED + cert_cap;

    // ---------------- V14-1: view reports ----------------
    let nonce = keccak256(b"n42-v14-vector-nonce");
    let wrong_nonce = keccak256(b"n42-v14-vector-other-nonce");
    let v_m = 41u64;
    let h40 = keccak256(b"n42-v14-vector-block-40");
    let h39 = keccak256(b"n42-v14-vector-block-39");
    let h38 = keccak256(b"n42-v14-vector-block-38");
    let qc40 = encode_h2_qc(&qc(&keys, 40, h40, h40, &[0, 1, 2])).expect("qc");
    let qc39 = qc(&keys, 39, h39, h39, &[0, 1, 3]);
    let qc39_ssz = encode_h2_qc(&qc39).expect("qc");

    let accept_qc = Report::signed(
        &keys,
        2,
        nonce,
        2,
        v_m,
        KIND_QC_VOTE,
        B256::ZERO,
        qc40.clone(),
    );
    let other_member = Report::signed(
        &keys,
        1,
        nonce,
        2,
        v_m,
        KIND_QC_VOTE,
        B256::ZERO,
        qc40.clone(),
    );
    let swapped = Report {
        cert: qc39_ssz.clone(),
        ..Report::signed(
            &keys,
            2,
            nonce,
            2,
            v_m,
            KIND_QC_VOTE,
            B256::ZERO,
            qc40.clone(),
        )
    };
    let low_qc = Report::signed(
        &keys,
        2,
        nonce,
        2,
        v_m,
        KIND_QC_VOTE,
        B256::ZERO,
        qc39_ssz.clone(),
    );

    let tc40 = tc(&keys, 40, &[0, 2, 3], qc39.clone());
    let tc40_ssz = tc_ssz(&keys, &tc40);
    let accept_tc = Report::signed(
        &keys,
        1,
        nonce,
        1,
        v_m,
        KIND_TC,
        B256::ZERO,
        tc40_ssz.clone(),
    );
    let tc_relabelled = Report {
        kind: KIND_QC_VOTE,
        ..Report::signed(
            &keys,
            1,
            nonce,
            1,
            v_m,
            KIND_TC,
            B256::ZERO,
            tc40_ssz.clone(),
        )
    };
    let tc39 = tc(&keys, 39, &[0, 2, 3], qc(&keys, 38, h38, h38, &[0, 1, 2]));
    let low_tc = Report::signed(
        &keys,
        1,
        nonce,
        1,
        v_m,
        KIND_TC,
        B256::ZERO,
        tc_ssz(&keys, &tc39),
    );

    // Genesis: the canonical genesis QC is a certificate (n42-58 ruling 1).
    let genesis_ssz = encode_h2_qc(&genesis_qc()).expect("genesis qc");
    let genesis_reply = Report::signed(
        &keys,
        0,
        nonce,
        0,
        0,
        KIND_QC_VOTE,
        B256::ZERO,
        genesis_ssz.clone(),
    );
    let genesis_v2 = Report::signed(
        &keys,
        0,
        nonce,
        0,
        2,
        KIND_QC_VOTE,
        B256::ZERO,
        genesis_ssz.clone(),
    );
    let tc3_genesis = tc(&keys, 3, &[1, 2, 3], genesis_qc());
    let tc_genesis_high = Report::signed(
        &keys,
        3,
        nonce,
        3,
        4,
        KIND_TC,
        B256::ZERO,
        tc_ssz(&keys, &tc3_genesis),
    );

    // Kind 2: a CommitQC with a non-zero changes_hash (the Profile-2 case).
    let changes = keccak256(b"n42-v14-vector-changes-40");
    let commit40 = encode_h2_qc(&qc_in(
        &keys,
        Domain::Commit(changes),
        40,
        h40,
        h40,
        &[0, 1, 2],
    ))
    .expect("qc");
    let accept_commit = Report::signed(
        &keys,
        3,
        nonce,
        3,
        v_m,
        KIND_QC_COMMIT,
        changes,
        commit40.clone(),
    );
    let wrong_changes = Report::signed(
        &keys,
        3,
        nonce,
        3,
        v_m,
        KIND_QC_COMMIT,
        keccak256(b"n42-v14-vector-other-changes"),
        commit40.clone(),
    );
    let kind1_nonzero =
        Report::signed(&keys, 2, nonce, 2, v_m, KIND_QC_VOTE, changes, qc40.clone());

    // Negative decode vectors, from the accepted QC reply.
    let good = accept_qc.encode();
    let version2 = {
        let mut b = good.clone();
        b[0] = 2;
        b
    };
    let truncated = good[..good.len() - 1].to_vec();
    let trailing = {
        let mut b = good.clone();
        b.push(0);
        b
    };
    let over_cap = {
        // A syntactically complete reply whose cert field is padded past the cap.
        let mut cert = qc40.clone();
        cert.resize(cert_cap + 1, 0);
        Report::signed(&keys, 2, nonce, 2, v_m, KIND_QC_VOTE, B256::ZERO, cert).encode()
    };
    let padding_bit = {
        // The QC with bit 7 of its bitmap byte set (count 4: bits 4-7 are padding).
        let mut q = qc(&keys, 40, h40, h40, &[0, 1, 2]);
        q.signers_bitmap[2] |= 0x80;
        let mut cert = 40u64.to_le_bytes().to_vec();
        put(&mut cert, h40.as_slice());
        put(&mut cert, &q.aggregate_signature);
        put(&mut cert, &q.signers_bitmap);
        Report::signed(&keys, 2, nonce, 2, v_m, KIND_QC_VOTE, B256::ZERO, cert).encode()
    };
    // Since the JC amendment kind 4 is the JC: this entry (unchanged bytes)
    // is now refused at the JC decode. Kind 5 is the unknown kind.
    let unknown_kind = Report::signed(&keys, 2, nonce, 2, v_m, 4, B256::ZERO, qc40.clone());
    let unknown_kind_5 = Report::signed(&keys, 2, nonce, 2, v_m, 5, B256::ZERO, qc40.clone());

    // Kind 4: join certificates (m = 2, v_m 41). f+1 = 2 at n = 4.
    let jc_report =
        |cert: Vec<u8>| Report::signed(&keys, 2, nonce, 2, v_m, KIND_JC, B256::ZERO, cert);
    let mixed = [(1u16, 41u64), (3, 43)];
    let jc_mixed = jc_report(encode_jc(&mixed, &jc_aggregate(&keys, &mixed)));
    let one_view = [(0u16, 41u64), (3, 41)];
    let one_view_agg = jc_aggregate(&keys, &one_view);
    let jc_one_view = jc_report(encode_jc(&one_view, &one_view_agg));
    let one = [(1u16, 41u64)];
    let jc_f_signers = jc_report(encode_jc(&one, &jc_aggregate(&keys, &one)));
    let dup = [(1u16, 41u64), (1, 43)];
    let jc_duplicate = jc_report(encode_jc_groups(
        &[(41, &[1]), (43, &[1])],
        &jc_aggregate(&keys, &dup),
    ));
    let both_41 = [(1u16, 41u64), (3, 41)];
    let both_41_agg = jc_aggregate(&keys, &both_41);
    let jc_descending = jc_report(encode_jc_groups(&[(41, &[3, 1])], &both_41_agg));
    let low = [(1u16, 40u64), (3, 42)];
    let jc_low = jc_report(encode_jc(&low, &jc_aggregate(&keys, &low)));
    let jc_bad_agg = jc_report(encode_jc(&mixed, &jc_aggregate(&keys, &[(1, 41), (3, 42)])));
    let jc_views_descending = jc_report(encode_jc_groups(
        &[(43, &[3]), (41, &[1])],
        &jc_aggregate(&keys, &mixed),
    ));
    let jc_empty_group = jc_report(encode_jc_groups(&[(41, &[1, 3]), (43, &[])], &both_41_agg));
    // gov5's two structural refusals (its `TestJCCodec`), with the aggregate
    // of the one-view JC: a group at view 0, and signer 4 of a 4-member set.
    let jc_view_0 = jc_report(encode_jc_groups(&[(0, &[0, 3])], &one_view_agg));
    let jc_non_member = jc_report(encode_jc_groups(&[(41, &[0, 4])], &one_view_agg));

    // ---------------- V14-1 at tenure 8, epoch 200 ----------------
    let t8 = TENURE_8;
    let t8_report = |member: usize, v_m: u64, kind: u8, cert: Vec<u8>| {
        Report::signed(&keys, member, nonce, member as u32, v_m, kind, B256::ZERO, cert)
    };
    let h41 = keccak256(b"n42-v14-vector-block-41");
    let h47 = keccak256(b"n42-v14-vector-block-47");
    let h199 = keccak256(b"n42-v14-vector-block-199");
    let qc41_ssz = encode_h2_qc(&qc(&keys, 41, h41, h41, &[0, 1, 2])).expect("qc");
    let qc47_ssz = encode_h2_qc(&qc(&keys, 47, h47, h47, &[1, 2, 3])).expect("qc");
    let tc200 = tc(&keys, 200, &[0, 2, 3], qc(&keys, 199, h199, h199, &[0, 1, 2]));
    let tc200_ssz = tc_ssz(&keys, &tc200);
    // TC(40) enters VAT(40) = 48: v_m 48 counts only under the tenure.
    let t8_accept_tc = t8_report(1, 48, KIND_TC, tc40_ssz.clone());
    let t8_refuse_tc = t8_report(1, 49, KIND_TC, tc40_ssz.clone());
    // A QC is never rotated: QC(40) enters 41.
    let t8_refuse_qc = t8_report(2, 48, KIND_QC_VOTE, qc40.clone());
    // The epoch clamp: TC(200) enters 201, not the window start 208.
    let t8_accept_clamp = t8_report(3, 201, KIND_TC, tc200_ssz.clone());
    let t8_refuse_clamp = t8_report(3, 202, KIND_TC, tc200_ssz.clone());
    // A JC whose min(view_i) is mid-window (window 40-47): it enters 43, as
    // written, with no rounding to a window start.
    let mid = [(1u16, 43u64), (3, 45)];
    let mid_cert = encode_jc(&mid, &jc_aggregate(&keys, &mid));
    let t8_accept_jc_mid = t8_report(2, 43, KIND_JC, mid_cert.clone());
    let t8_refuse_jc_mid = t8_report(2, 44, KIND_JC, mid_cert.clone());

    // Responder: the certificate with the maximal enter(), not the highest
    // view. Each case: the held (kind, view, cert bytes), the current view.
    let responder = |name: &str, member: usize, held: &[(u8, u64, &Vec<u8>)], current: u64| {
        let pairs: Vec<(u8, u64)> = held.iter().map(|h| (h.0, h.1)).collect();
        let (kind, view) = choose_report(&pairs, t8);
        let by_view = *pairs
            .iter()
            .max_by(|a, b| a.1.cmp(&b.1).then(kind_rank(b.0).cmp(&kind_rank(a.0))))
            .expect("held");
        let cert = held
            .iter()
            .find(|h| h.0 == kind && h.1 == view)
            .expect("chosen")
            .2
            .clone();
        let entered = enter(kind, view, t8);
        let v_m = current.min(entered);
        let report = t8_report(member, v_m, kind, cert);
        json!({
            "case": name,
            "held": held
                .iter()
                .map(|h| json!({"cert_kind": h.0, "view": h.1, "enter": enter(h.0, h.1, t8)}))
                .collect::<Vec<_>>(),
            "current_view": current,
            "chosen": {"cert_kind": kind, "view": view, "enter": entered},
            "v_m": v_m,
            "floor_if_highest": vat(entered, t8, true),
            "highest_view_choice": {
                "cert_kind": by_view.0,
                "view": by_view.1,
                "enter": enter(by_view.0, by_view.1, t8),
                "floor_if_highest": vat(enter(by_view.0, by_view.1, t8), t8, true),
            },
            "report": report_json_under(&keys, &report, nonce, body_cap, t8),
        })
    };
    let tc40_bytes = tc40_ssz.clone();
    let responder_vectors = vec![
        responder(
            "max_enter_is_not_max_view",
            1,
            &[(KIND_TC, 40, &tc40_bytes), (KIND_QC_VOTE, 41, &qc41_ssz)],
            48,
        ),
        responder(
            "same_view_qc_and_tc",
            1,
            &[(KIND_QC_VOTE, 40, &qc40), (KIND_TC, 40, &tc40_bytes)],
            48,
        ),
        responder(
            "enter_tie_goes_to_the_higher_view",
            1,
            &[(KIND_TC, 40, &tc40_bytes), (KIND_QC_VOTE, 47, &qc47_ssz)],
            48,
        ),
    ];

    // ViewAfterTimeout tables.
    let standard_10_4: [(u64, u64, u64, bool, u64); 16] = [
        (8, 8, 0, false, 9),
        (8, 8, 0, true, 16),
        (9, 8, 0, true, 16),
        (15, 8, 0, true, 16),
        (16, 8, 0, true, 24),
        (7, 8, 0, true, 8),
        (0, 8, 0, true, 8),
        (5, 1, 0, true, 6),
        (5, 0, 0, true, 6),
        (8, 8, 10, true, 11),
        (10, 8, 10, true, 11),
        (11, 8, 10, true, 16),
        (17, 8, 10, true, 21),
        (100, 32, 0, true, 128),
        (u64::MAX - 1, 8, 0, true, u64::MAX),
        (u64::MAX - 3, 8, 0, true, u64::MAX - 2),
    ];
    for &(t, tenure, epoch_length, rotate, want) in &standard_10_4 {
        assert_eq!(vat(t, Rules { tenure, epoch_length }, rotate), want, "10.4 tuple {t}");
    }
    let table = |rules: Rules, views: &mut dyn Iterator<Item = u64>| {
        views.map(|t| json!([t, vat(t, rules, true)])).collect::<Vec<_>>()
    };
    let t8_views: Vec<u64> = (1..=17).chain(38..=49).chain(190..=210).collect();

    // ---------------- V14-2: ProposalV2 ----------------
    let view = 12u64;
    let block = keccak256(b"n42-v14-vector-block-12");
    let parent = keccak256(b"n42-v14-vector-block-11");
    let justify_a = qc(&keys, 11, parent, parent, &[0, 1, 2]);
    let justify_b = qc(&keys, 11, parent, parent, &[1, 2, 3]);
    let leader = 3usize;
    let proposal = H2Proposal {
        view,
        block_hash: block,
        justify_qc: justify_a.clone(),
        proposer: leader as u32,
        signature: keys[leader].sign_h2_v4(&[]), // replaced below
        prepare_qc: None,
        tx_root_hash: keccak256(b"n42-v14-vector-txroot-12"),
    };
    let v2_pre = proposal_v2_preimage(&proposal, 0, B256::ZERO, B256::ZERO);
    let v2_sig = keys[leader].sign_h2_v4(&v2_pre);
    let signed = H2Proposal {
        signature: v2_sig.clone(),
        ..proposal.clone()
    };
    let wire_v2 = proposal_v2_wire(&signed, B256::ZERO);
    let swapped_p = H2Proposal {
        justify_qc: justify_b.clone(),
        ..signed.clone()
    };
    let swapped_pre = proposal_v2_preimage(&swapped_p, 0, B256::ZERO, B256::ZERO);
    // v1.3: the leader signs the original; a verifier rebuilds the v1.3
    // preimage from the swapped proposal's own fields.
    let v13_pre = proposal_signing_message(id, view, block, B256::ZERO);
    let v13_sig = keys[leader].sign_h2_v4(&v13_pre);
    let v13_swapped_pre =
        proposal_signing_message(id, swapped_p.view, swapped_p.block_hash, B256::ZERO);
    // A Profile-2 proposal whose justify is a Commit-domain QC.
    let parent_changes = keccak256(b"n42-v14-vector-changes-11");
    let justify_c = qc_in(
        &keys,
        Domain::Commit(parent_changes),
        11,
        parent,
        parent,
        &[0, 2, 3],
    );
    let p2 = H2Proposal {
        justify_qc: justify_c.clone(),
        ..proposal.clone()
    };
    let p2_changes = keccak256(b"n42-v14-vector-changes-12");
    let p2_pre = proposal_v2_preimage(&p2, 1, p2_changes, parent_changes);
    let p2_sig = keys[leader].sign_h2_v4(&p2_pre);
    let p2_signed = H2Proposal {
        signature: p2_sig.clone(),
        ..p2.clone()
    };

    // ---------------- V14-3: failed aggregate cache ----------------
    let qview = 20u64;
    let qhash = keccak256(b"n42-v14-vector-block-20");
    let junk_hash = keccak256(b"n42-v14-vector-junk");
    let bad = qc(&keys, qview, qhash, junk_hash, &[0, 1, 2]);
    let good_other_bitmap = qc(&keys, qview, qhash, qhash, &[1, 2, 3]);
    let good_same_bitmap = qc(&keys, qview, qhash, qhash, &[0, 1, 2]);
    let qc_json = |q: &H2QuorumCertificate| {
        let msg = qc_message(Domain::Vote, q.view, q.block_hash);
        json!({
            "view": q.view,
            "block_hash": hx(q.block_hash),
            "aggregate_signature": hx(&q.aggregate_signature),
            "signers_bitmap": hx(&q.signers_bitmap),
            "ssz": hx(encode_h2_qc(q).expect("qc")),
            "aggregate_ok": verify_qc(&keys, q),
            "cache_key": hx(cache_key(set_id, &msg, &q.aggregate_signature, &q.signers_bitmap)),
        })
    };

    let out: Value = json!({
        "schema": "n42-v14-draft-vectors-4",
        "generator": "cargo run -p n42-h2-wire --example v14_vectors",
        "chain_id": id.chain_id,
        "genesis_hash": hx(id.genesis_hash),
        "key_derivation": "BLS KeyGen(ikm = keccak256(\"n42-v14-vector-key\" || u8 i)), i = 0..3; POP ciphersuite",
        "pubkeys": pubkeys,
        "set_id": hx(set_id),
        "size_caps_4096_validators": {
            "qc_bytes": max_qc.len(),
            "tc_bytes": max_tc.len(),
            "jc_bytes": max_jc.len(),
            "cert_cap": cert_cap,
            "response_body_cap": body_cap,
            "request_body": 32,
        },
        "item1_view_report": {
            "nonce": hx(nonce),
            "wrong_nonce": hx(wrong_nonce),
            "accept_qc": report_json(&keys, &accept_qc, nonce, body_cap),
            "refuse_wrong_nonce": {
                "response_body": hx(accept_qc.encode()),
                "checked_against_nonce": hx(wrong_nonce),
                "result": result_json(
                    check_report(&keys, &accept_qc.encode(), wrong_nonce, body_cap, TENURE_1),
                    TENURE_1,
                ),
            },
            "refuse_other_member": report_json(&keys, &other_member, nonce, body_cap),
            "refuse_swapped_cert": report_json(&keys, &swapped, nonce, body_cap),
            "refuse_low_qc": report_json(&keys, &low_qc, nonce, body_cap),
            "accept_tc": report_json(&keys, &accept_tc, nonce, body_cap),
            "refuse_tc_relabelled_as_qc": report_json(&keys, &tc_relabelled, nonce, body_cap),
            "refuse_low_tc": report_json(&keys, &low_tc, nonce, body_cap),
            "accept_genesis_qc": report_json(&keys, &genesis_reply, nonce, body_cap),
            "refuse_genesis_qc_v_m_2": report_json(&keys, &genesis_v2, nonce, body_cap),
            "accept_tc_with_genesis_high_qc": report_json(&keys, &tc_genesis_high, nonce, body_cap),
            "accept_commit_qc_with_changes_hash": report_json(&keys, &accept_commit, nonce, body_cap),
            "refuse_commit_qc_wrong_changes_hash": report_json(&keys, &wrong_changes, nonce, body_cap),
            "refuse_kind1_nonzero_changes_hash": report_json(&keys, &kind1_nonzero, nonce, body_cap),
            "refuse_unknown_kind": report_json(&keys, &unknown_kind, nonce, body_cap),
            "refuse_unknown_kind_5": report_json(&keys, &unknown_kind_5, nonce, body_cap),
            "accept_jc_mixed_views": report_json(&keys, &jc_mixed, nonce, body_cap),
            "accept_jc_one_view": report_json(&keys, &jc_one_view, nonce, body_cap),
            "refuse_jc_f_signers": report_json(&keys, &jc_f_signers, nonce, body_cap),
            "refuse_jc_duplicate_signer": report_json(&keys, &jc_duplicate, nonce, body_cap),
            "refuse_jc_non_ascending_signers": report_json(&keys, &jc_descending, nonce, body_cap),
            "refuse_jc_bound": report_json(&keys, &jc_low, nonce, body_cap),
            "refuse_jc_bad_aggregate": report_json(&keys, &jc_bad_agg, nonce, body_cap),
            "refuse_jc_views_not_ascending": report_json(&keys, &jc_views_descending, nonce, body_cap),
            "refuse_jc_empty_group": report_json(&keys, &jc_empty_group, nonce, body_cap),
            "refuse_jc_view_0": report_json(&keys, &jc_view_0, nonce, body_cap),
            "refuse_jc_signer_not_a_member": report_json(&keys, &jc_non_member, nonce, body_cap),
            "refuse_version_2": raw_json(&keys, &version2, nonce, body_cap),
            "refuse_truncated": raw_json(&keys, &truncated, nonce, body_cap),
            "refuse_trailing_byte": raw_json(&keys, &trailing, nonce, body_cap),
            "refuse_over_cap": raw_json(&keys, &over_cap, nonce, body_cap),
            "refuse_bitmap_padding_bit": raw_json(&keys, &padding_bit, nonce, body_cap),
        },
        "item1_view_report_tenure8": {
            "leader_tenure": t8.tenure,
            "epoch_length": t8.epoch_length,
            "rotate_on_timeout_view": 0,
            "nonce": hx(nonce),
            "accept_tc_rotated": report_json_under(&keys, &t8_accept_tc, nonce, body_cap, t8),
            "refuse_tc_rotated_bound": report_json_under(&keys, &t8_refuse_tc, nonce, body_cap, t8),
            "refuse_qc_not_rotated": report_json_under(&keys, &t8_refuse_qc, nonce, body_cap, t8),
            "accept_tc_epoch_clamp": report_json_under(&keys, &t8_accept_clamp, nonce, body_cap, t8),
            "refuse_tc_epoch_clamp_bound": report_json_under(&keys, &t8_refuse_clamp, nonce, body_cap, t8),
            "accept_jc_mid_window": report_json_under(&keys, &t8_accept_jc_mid, nonce, body_cap, t8),
            "refuse_jc_mid_window_bound": report_json_under(&keys, &t8_refuse_jc_mid, nonce, body_cap, t8),
            "responder": responder_vectors,
        },
        "view_after_timeout": {
            "rule": "sync standard 10.4: t + 1 when rotation is off or tenure <= 1; else the next tenure window start ((t / T) + 1) * T, clamped to the first epoch boundary b > t ((b - 1) % E == 0) when E > 0, t >= 1 and b is below the window start; an overflowing window start gives t + 1; defined for 1 <= t < 2^64 - 1 (VAT(2^64 - 1) = 2^64 - 1)",
            "fields": ["tc_view", "tenure", "epoch_length", "rotate", "view_after_timeout"],
            "standard_10_4": standard_10_4
                .iter()
                .map(|v| json!([v.0, v.1, v.2, v.3, v.4]))
                .collect::<Vec<_>>(),
            "tenure8_epoch200": table(t8, &mut t8_views.iter().copied()),
            "tenure1": table(TENURE_1, &mut (1..=10)),
        },
        "item2_proposal_v2": {
            "view": view,
            "block_hash": hx(block),
            "leader": leader,
            "epoch": 0,
            "changes_hash": hx(B256::ZERO),
            "justify_changes_hash": hx(B256::ZERO),
            "justify_a": qc_json(&justify_a),
            "justify_b": qc_json(&justify_b),
            "v2_preimage": hx(&v2_pre),
            "v2_signature": hx(v2_sig.to_bytes()),
            "proposal_v2_wire_kind8": hx(&wire_v2),
            "swapped_v2_preimage": hx(&swapped_pre),
            "both_justify_qcs_valid": verify_qc(&keys, &justify_a) && verify_qc(&keys, &justify_b),
            "v2_accept": verify_single(&keys, leader, &v2_pre, &v2_sig),
            "v2_refuse_swapped_justify": !verify_single(&keys, leader, &swapped_pre, &v2_sig),
            "v13_preimage": hx(v13_pre),
            "v13_signature": hx(v13_sig.to_bytes()),
            "v13_preimage_rebuilt_from_swapped_proposal": hx(v13_swapped_pre),
            "v13_signature_verifies_on_swapped_proposal": verify_single(&keys, leader, &v13_swapped_pre, &v13_sig),
            "v13_signature_refused_under_v2": !verify_single(&keys, leader, &v2_pre, &v13_sig),
            "profile2_commit_justify": {
                "epoch": 1,
                "changes_hash": hx(p2_changes),
                "justify_changes_hash": hx(parent_changes),
                "justify": qc_json(&justify_c),
                "justify_vote_domain_ok": verify_qc(&keys, &justify_c),
                "justify_commit_domain_ok": verify_embedded_qc(&keys, &justify_c, parent_changes),
                "justify_commit_domain_wrong_changes_ok": verify_embedded_qc(&keys, &justify_c, B256::ZERO),
                "v2_preimage": hx(&p2_pre),
                "v2_signature": hx(p2_sig.to_bytes()),
                "proposal_v2_wire_kind8": hx(proposal_v2_wire(&p2_signed, parent_changes)),
                "v2_accept": verify_single(&keys, leader, &p2_pre, &p2_sig),
                "v2_refuse_other_justify_changes_hash": !verify_single(
                    &keys,
                    leader,
                    &proposal_v2_preimage(&p2, 1, p2_changes, B256::ZERO),
                    &p2_sig,
                ),
            },
        },
        "item3_failed_aggregate_cache": {
            "bad": qc_json(&bad),
            "good_other_bitmap": qc_json(&good_other_bitmap),
            "good_same_bitmap": qc_json(&good_same_bitmap),
        },
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
