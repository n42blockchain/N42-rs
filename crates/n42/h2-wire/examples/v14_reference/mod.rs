// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reference code for `docs/V14_SPEC_DRAFT.md` (DRAFT, v1.4), shared by the
//! vector generator (`examples/v14_vectors.rs`) and n42-rs's vector test
//! (`tests/v14_vectors.rs`): the H2 helpers, ViewAfterTimeout, the JC codec,
//! the view-report codec and the requester's acceptance check. Nothing here is
//! normative: where it disagrees with the draft's text, the text wins.

use std::collections::BTreeSet;

pub use alloy_primitives::{B256, keccak256};
pub use n42_h2_primitives::{BlsPublicKey, BlsSecretKey, BlsSignature, bls::AggregateSignature};
pub use n42_h2_wire::{
    H2V4ChainIdentity, commit_signing_message,
    h2_wire::{
        H2Message, H2NewView, H2Proposal, H2QuorumCertificate, H2TimeoutCertificate, decode_h2_qc,
        encode_h2_qc, encode_message,
    },
    proposal_signing_message, timeout_signing_message, vote_signing_message,
};
pub use serde_json::{Value, json};

pub const N: usize = 4;
pub const QUORUM: usize = 3;

/// v1.4 phase bytes, continuing gov5's `h2V4Proposal..h2V4NewView` (1..5).
pub const PHASE_PROPOSAL_V2: u8 = 6;
pub const PHASE_VIEW_REPORT: u8 = 7;

/// The view report's tag (renamed from AM43's "N42P1VIEW": the protocol runs on
/// every profile).
pub const VIEW_REPORT_TAG: &[u8; 10] = b"N42VIEWRPT";

/// Kind byte of the Profile-2 ProposalV2 message (kinds 1-7 are v1.3).
pub const KIND_PROPOSAL_V2: u8 = 8;

/// Certificate kinds of a view report.
pub const KIND_QC_VOTE: u8 = 1;
pub const KIND_QC_COMMIT: u8 = 2;
pub const KIND_TC: u8 = 3;
/// Join certificate (amendment of 2026-12-01): f+1 Timeout signatures at
/// views >= w, one aggregate; its view is min(view_i) - 1.
pub const KIND_JC: u8 = 4;

/// Response body: version, member, v_m, kind, changes_hash, cert_len, then the
/// certificate and the signature.
pub const REPORT_FIXED: usize = 1 + 4 + 8 + 1 + 32 + 4 + 96;

/// Validator cap of the H2 codec (`MAX_VALIDATORS`).
pub const MAX_VALIDATORS: usize = 4096;

pub fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity {
        chain_id: 1143,
        genesis_hash: keccak256(b"n42-v14-vector-genesis"),
    }
}

pub fn keys() -> Vec<BlsSecretKey> {
    (0..N)
        .map(|i| {
            let ikm = keccak256([b"n42-v14-vector-key".as_slice(), &[i as u8]].concat());
            BlsSecretKey::key_gen(&ikm.0).expect("key_gen")
        })
        .collect()
}

/// gov5's `h2V4Base`: prefix, phase, chain id LE, genesis hash, view LE.
pub fn base(phase: u8, view: u64) -> Vec<u8> {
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
pub fn bitmap_n(n: usize, signers: &[usize]) -> Vec<u8> {
    let mut out = (n as u16).to_le_bytes().to_vec();
    out.resize(2 + n.div_ceil(8), 0);
    for &i in signers {
        out[2 + i / 8] |= 1 << (i % 8);
    }
    out
}

pub fn bitmap(signers: &[usize]) -> Vec<u8> {
    bitmap_n(N, signers)
}

pub fn signers_of(bitmap: &[u8]) -> Option<Vec<usize>> {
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
pub enum Domain {
    Vote,
    Commit(B256),
}

pub fn qc_message(domain: Domain, view: u64, hash: B256) -> Vec<u8> {
    match domain {
        Domain::Vote => vote_signing_message(identity(), view, hash).to_vec(),
        Domain::Commit(changes) => commit_signing_message(identity(), view, hash, changes).to_vec(),
    }
}

/// A QC on `(view, hash)` signed by `signers` in `domain`; the aggregate is
/// over `signed_hash`, which differs from `hash` for a forged QC.
pub fn qc_in(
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

pub fn qc(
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
pub fn genesis_qc() -> H2QuorumCertificate {
    H2QuorumCertificate {
        view: 0,
        block_hash: B256::ZERO,
        aggregate_signature: Vec::new(),
        signers_bitmap: Vec::new(),
    }
}

pub fn is_genesis_qc(qc: &H2QuorumCertificate) -> bool {
    *qc == genesis_qc()
}

/// One aggregate check in one domain (the BLS cost item 3 caches).
pub fn aggregate_ok(keys: &[BlsSecretKey], msg: &[u8], aggregate: &[u8], bitmap: &[u8]) -> bool {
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
pub fn verify_qc(keys: &[BlsSecretKey], qc: &H2QuorumCertificate) -> bool {
    aggregate_ok(
        keys,
        &qc_message(Domain::Vote, qc.view, qc.block_hash),
        &qc.aggregate_signature,
        &qc.signers_bitmap,
    )
}

/// An embedded QC (HighQC, justify): genesis, else Vote, else Commit with the
/// explicitly carried changes_hash; refused only after every domain failed.
pub fn verify_embedded_qc(
    keys: &[BlsSecretKey],
    qc: &H2QuorumCertificate,
    changes_hash: B256,
) -> bool {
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
pub fn tc(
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

pub fn put(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_le_bytes());
    out.extend_from_slice(field);
}

/// The TC codec of `NewView.timeout_certificate` (h2_wire.rs `encode_tc`, which
/// is private): view LE, then u32-LE-prefixed aggregate, bitmap and HighQC. The
/// result is checked against the real codec by locating it inside an encoded
/// NewView.
pub fn tc_ssz(keys: &[BlsSecretKey], t: &H2TimeoutCertificate) -> Vec<u8> {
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
pub fn take<'a>(data: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let len = u32::from_le_bytes(data.get(*at..*at + 4)?.try_into().ok()?) as usize;
    let field = data.get(*at + 4..*at + 4 + len)?;
    *at += 4 + len;
    Some(field)
}

/// Decodes a TC and re-encodes it through the real codec (canonical check).
pub fn decode_tc(keys: &[BlsSecretKey], data: &[u8]) -> Result<H2TimeoutCertificate, String> {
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

pub fn verify_single(keys: &[BlsSecretKey], signer: usize, msg: &[u8], sig: &BlsSignature) -> bool {
    keys[signer]
        .public_key()
        .verify_h2_v4_prevalidated(msg, sig)
        .is_ok()
}

/// f of a set of `n` members.
pub const fn fault_tolerance(n: usize) -> usize {
    (n - 1) / 3
}

// ------------------------------------------------- ViewAfterTimeout --

/// The chain's view-change rules (Profile 1: rotate-on-timeout active from
/// view 0, A22): `hotstuff.leaderTenure` and `hotstuff.epochLength`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub tenure: u64,
    pub epoch_length: u64,
}

/// Tenure 1: `VAT(t) = t + 1` whatever the epoch length. The rules of every
/// vector written before the tenure amendment (schemas 0-3).
pub const TENURE_1: Rules = Rules {
    tenure: 1,
    epoch_length: 0,
};

/// The replay genesis's rules (tenure 8, epoch 200).
pub const TENURE_8: Rules = Rules {
    tenure: 8,
    epoch_length: 200,
};

/// ViewAfterTimeout (sync standard section 10.4; gov5 `ViewAfterTimeout`,
/// n42-rs `LeaderSelector::view_after_timeout`, n42-26 `view_after_tc`):
/// the view a TC of view `t` enters. Defined for `1 <= t < 2^64 - 1` (a TC
/// of view 0 or of the last view is refused); the last view saturates.
pub const fn vat(t: u64, rules: Rules, rotate: bool) -> u64 {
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
    if rules.epoch_length > 0
        && t >= 1
        && let Some(boundary) = ((t - 1) / rules.epoch_length + 1).checked_mul(rules.epoch_length)
        && let Some(boundary) = boundary.checked_add(1)
        && boundary > t
        && boundary < target
    {
        return boundary;
    }
    target
}

/// `enter(cert)` (n42-58, tenure amendment): the view a certificate lets its
/// holder enter. QC of view c (the genesis QC included): c + 1. TC of view
/// t >= 1: VAT(t), for a HighQC below it; see [`enter_tc`] for any other. JC:
/// min(view_i) = JC.view + 1.
pub const fn enter(kind: u8, cert_view: u64, rules: Rules) -> u64 {
    match kind {
        KIND_TC => vat(cert_view, rules, true),
        _ => cert_view + 1,
    }
}

/// `enter` of a TC with its HighQC (ruling 57): `max(VAT(t), high_qc.view + 1)`.
pub const fn enter_tc(view: u64, high_qc_view: u64, rules: Rules) -> u64 {
    let (rotated, after_qc) = (vat(view, rules, true), high_qc_view.saturating_add(1));
    if after_qc > rotated { after_qc } else { rotated }
}

/// The kind order on an enter() and view tie: QC, then TC, then JC.
pub const fn kind_rank(kind: u8) -> u8 {
    match kind {
        KIND_QC_VOTE | KIND_QC_COMMIT => 0,
        KIND_TC => 1,
        _ => 2,
    }
}

/// The responder's choice among held certificates `(kind, view)`: the
/// maximal enter(), then the higher view, then QC > TC > JC.
pub fn choose_report(held: &[(u8, u64)], rules: Rules) -> (u8, u64) {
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
pub const H2_V4_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

// ------------------------------------------------------------- V14-1 JC --

/// A JC as groups `(view, signers)` in the order given; refusal vectors pass
/// them out of order on purpose. The one encoding (n42-58, 2026-12-01):
/// u16 group count, then per group view u64, u16 count, the u16 signers, then
/// the 96-byte aggregate.
pub fn encode_jc_groups(groups: &[(u64, &[u16])], aggregate: &[u8; 96]) -> Vec<u8> {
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
pub fn encode_jc(entries: &[(u16, u64)], aggregate: &[u8; 96]) -> Vec<u8> {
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
pub fn jc_aggregate(keys: &[BlsSecretKey], entries: &[(u16, u64)]) -> [u8; 96] {
    let sigs: Vec<BlsSignature> = entries
        .iter()
        .map(|&(s, v)| keys[s as usize].sign_h2_v4(&timeout_signing_message(identity(), v)))
        .collect();
    let refs: Vec<&BlsSignature> = sigs.iter().collect();
    AggregateSignature::aggregate(&refs)
        .expect("aggregate")
        .to_bytes()
}

pub fn read_u16(data: &[u8], at: &mut usize) -> Option<u16> {
    let v = u16::from_le_bytes(data.get(*at..*at + 2)?.try_into().ok()?);
    *at += 2;
    Some(v)
}

pub fn read_u64(data: &[u8], at: &mut usize) -> Option<u64> {
    let v = u64::from_le_bytes(data.get(*at..*at + 8)?.try_into().ok()?);
    *at += 8;
    Some(v)
}

/// Why a JC fails its decode against the set (the `jc_*` check ids of the
/// draft's table, except `jc_aggregate`, which is [`Refusal::JcAggregate`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JcError {
    /// The bytes end inside the layout (`jc_length`).
    Truncated,
    /// Bytes after the aggregate (`jc_length`).
    TrailingBytes,
    /// g = 0 (`jc_no_group`).
    NoGroup,
    /// A group with count 0 (`jc_empty_group`).
    EmptyGroup,
    /// Group views not strictly ascending (`jc_view_order`).
    ViewsNotAscending,
    /// Signers not strictly ascending within a group (`jc_signer_order`).
    SignersNotAscending,
    /// A signer seen before (`jc_duplicate`).
    DuplicateSigner,
    /// Not exactly f + 1 entries (`jc_count`).
    Count { entries: usize, need: usize },
    /// A signer index >= n (`jc_non_member`).
    SignerNotAMember,
    /// A group at view 0 (`jc_view_zero`).
    ViewZero,
}

impl JcError {
    /// The draft's check id.
    pub const fn check(&self) -> &'static str {
        match self {
            Self::Truncated | Self::TrailingBytes => "jc_length",
            Self::NoGroup => "jc_no_group",
            Self::EmptyGroup => "jc_empty_group",
            Self::ViewsNotAscending => "jc_view_order",
            Self::SignersNotAscending => "jc_signer_order",
            Self::DuplicateSigner => "jc_duplicate",
            Self::Count { .. } => "jc_count",
            Self::SignerNotAMember => "jc_non_member",
            Self::ViewZero => "jc_view_zero",
        }
    }
}

impl std::fmt::Display for JcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("JC: truncated"),
            Self::TrailingBytes => f.write_str("JC: trailing bytes"),
            Self::NoGroup => f.write_str("JC: no group"),
            Self::EmptyGroup => f.write_str("JC: empty group"),
            Self::ViewsNotAscending => f.write_str("JC: views not ascending"),
            Self::SignersNotAscending => f.write_str("JC: signers not ascending"),
            Self::DuplicateSigner => f.write_str("JC: duplicate signer"),
            Self::Count { entries, need } => write!(f, "JC: {entries} entries, needs f+1 = {need}"),
            Self::SignerNotAMember => f.write_str("JC: signer not a member"),
            Self::ViewZero => f.write_str("JC: view 0"),
        }
    }
}

/// Appends a signer, refusing a repeat or a descent.
pub fn push_signer(
    seen: &mut Vec<u16>,
    last: &mut Option<u16>,
    signer: u16,
) -> Result<(), JcError> {
    if seen.contains(&signer) {
        return Err(JcError::DuplicateSigner);
    }
    if last.is_some_and(|l| signer < l) {
        return Err(JcError::SignersNotAscending);
    }
    *last = Some(signer);
    seen.push(signer);
    Ok(())
}

/// A decoded JC: the (signer, view) entries by signer, and the aggregate.
pub type DecodedJc = (Vec<(u16, u64)>, [u8; 96]);

/// Decodes a JC against a set of `n` members: structure, f+1 entries,
/// members, views >= 1. Returns the entries (by signer)
/// and the aggregate.
pub fn decode_jc(data: &[u8], n: usize) -> Result<DecodedJc, JcError> {
    let truncated = || JcError::Truncated;
    let mut at = 0;
    let mut entries = Vec::new();
    let mut seen = Vec::new();
    let groups = read_u16(data, &mut at).ok_or_else(truncated)?;
    if groups == 0 {
        return Err(JcError::NoGroup);
    }
    let mut last_view: Option<u64> = None;
    for _ in 0..groups {
        let view = read_u64(data, &mut at).ok_or_else(truncated)?;
        if last_view.is_some_and(|l| view <= l) {
            return Err(JcError::ViewsNotAscending);
        }
        last_view = Some(view);
        let count = read_u16(data, &mut at).ok_or_else(truncated)?;
        if count == 0 {
            return Err(JcError::EmptyGroup);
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
        return Err(JcError::TrailingBytes);
    }
    let need = fault_tolerance(n) + 1;
    if entries.len() != need {
        return Err(JcError::Count {
            entries: entries.len(),
            need,
        });
    }
    if entries.iter().any(|&(s, _)| s as usize >= n) {
        return Err(JcError::SignerNotAMember);
    }
    if entries.iter().any(|&(_, v)| v == 0) {
        return Err(JcError::ViewZero);
    }
    Ok((entries, aggregate))
}

/// BLS AggregateVerify over the distinct per-view messages `base(4, view)`:
/// the keys of one view are summed, then one pairing per distinct view.
pub fn jc_aggregate_ok(
    keys: &[BlsSecretKey],
    entries: &[(u16, u64)],
    aggregate: &[u8; 96],
) -> bool {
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

pub fn hx(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

// ------------------------------------------------------------- V14-1 --

/// Why the requester refuses a view report: one variant per cause, each
/// mapped to exactly one check id of the draft's table ([`Refusal::check`]).
/// `Display` is the informative `reason` text of the vectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The body is longer than the response cap (`over_cap`).
    OverCap { len: usize, cap: usize },
    /// The body ends inside its layout (`body_length`).
    Truncated,
    /// Bytes after the signature (`body_length`).
    TrailingBytes,
    /// Version other than 1 (`version`).
    Version(u8),
    /// m is not a member of the set (`non_member`).
    NotAMember,
    /// The signature bytes are not a valid G2 point (`signature`).
    SignatureEncoding,
    /// m's signature does not verify over the preimage (`signature`).
    Signature,
    /// cert_kind outside 1-4 (`unknown_kind`).
    UnknownKind(u8),
    /// Kind 1 with a non-zero changes_hash (`changes_hash`).
    Kind1ChangesHash,
    /// Kind 4 with a non-zero changes_hash (`changes_hash`).
    Kind4ChangesHash,
    /// H2-v4: kind 2 or 3 with a non-zero changes_hash (`changes_hash`;
    /// n42-b2's ruling, option A, 2026-12-05): v4 signs the Commit domain
    /// over zero only. Refused before any pairing.
    V4ChangesHash(u8),
    /// A QC or TC that fails the strict decode or the re-encode compare
    /// (`cert_encoding`); the text is the codec's.
    CertEncoding(String),
    /// A QC (kinds 1-2) that is neither the genesis QC nor verifies in its
    /// kind's domain (`qc_aggregate`).
    QcAggregate,
    /// A TC whose aggregate does not verify over base(4, view) (`tc_aggregate`).
    TcAggregate,
    /// A TC of view 0, or whose HighQC is not admissible (`tc_high_qc`).
    TcHighQc,
    /// A JC that fails its decode against the set (the `jc_*` ids).
    Jc(JcError),
    /// A JC whose aggregate does not verify (`jc_aggregate`).
    JcAggregate,
    /// Check 5: enter(cert) < v_m (`bound`).
    Bound {
        cert_view: u64,
        enter: u64,
        v_m: u64,
    },
}

impl Refusal {
    /// The draft's check id for this refusal.
    pub const fn check(&self) -> &'static str {
        match self {
            Self::OverCap { .. } => "over_cap",
            Self::Truncated | Self::TrailingBytes => "body_length",
            Self::Version(_) => "version",
            Self::NotAMember => "non_member",
            Self::SignatureEncoding | Self::Signature => "signature",
            Self::UnknownKind(_) => "unknown_kind",
            Self::Kind1ChangesHash | Self::Kind4ChangesHash | Self::V4ChangesHash(_) => "changes_hash",
            Self::CertEncoding(_) => "cert_encoding",
            Self::QcAggregate => "qc_aggregate",
            Self::TcAggregate => "tc_aggregate",
            Self::TcHighQc => "tc_high_qc",
            Self::Jc(e) => e.check(),
            Self::JcAggregate => "jc_aggregate",
            Self::Bound { .. } => "bound",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OverCap { len, cap } => write!(f, "body {len} bytes above the cap {cap}"),
            Self::Truncated => f.write_str("truncated"),
            Self::TrailingBytes => f.write_str("trailing bytes"),
            Self::Version(v) => write!(f, "version {v}"),
            Self::NotAMember => f.write_str("not a member"),
            Self::SignatureEncoding => f.write_str("bad signature encoding"),
            Self::Signature => f.write_str("signature"),
            Self::UnknownKind(k) => write!(f, "cert_kind {k}"),
            Self::Kind1ChangesHash => f.write_str("changes_hash must be zero for kind 1"),
            Self::Kind4ChangesHash => f.write_str("changes_hash must be zero for kind 4"),
            Self::V4ChangesHash(kind) => write!(f, "changes_hash must be zero for kind {kind} on H2-v4"),
            Self::CertEncoding(text) => f.write_str(text),
            Self::QcAggregate => f.write_str("certificate does not verify"),
            Self::TcAggregate => f.write_str("TC aggregate"),
            Self::TcHighQc => f.write_str("TC HighQC"),
            Self::Jc(e) => e.fmt(f),
            Self::JcAggregate => f.write_str("JC aggregate"),
            // Where enter(cert) = cert.view + 1 (a QC, a JC, any TC at
            // tenure 1) the text is the schema-3 one.
            Self::Bound {
                cert_view,
                enter,
                v_m,
            } if *enter == cert_view + 1 => {
                write!(f, "bound: {cert_view} + 1 < {v_m}")
            }
            Self::Bound { enter, v_m, .. } => write!(f, "bound: enter {enter} < {v_m}"),
        }
    }
}

/// The signed preimage (130 bytes).
pub fn view_report_preimage(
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

pub struct Report {
    pub version: u8,
    pub member: u32,
    pub v_m: u64,
    pub kind: u8,
    pub changes_hash: B256,
    pub cert: Vec<u8>,
    pub signature: [u8; 96],
}

impl Report {
    // A vector helper mirroring the report's fields one to one.
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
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
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.version];
        out.extend_from_slice(&self.member.to_le_bytes());
        out.extend_from_slice(&self.v_m.to_le_bytes());
        out.push(self.kind);
        out.extend_from_slice(self.changes_hash.as_slice());
        put(&mut out, &self.cert);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(body: &[u8], cap: usize) -> Result<Self, Refusal> {
        if body.len() > cap {
            return Err(Refusal::OverCap {
                len: body.len(),
                cap,
            });
        }
        if body.len() < REPORT_FIXED {
            return Err(Refusal::Truncated);
        }
        let version = body[0];
        if version != 1 {
            return Err(Refusal::Version(version));
        }
        let member = u32::from_le_bytes(body[1..5].try_into().expect("4"));
        let v_m = u64::from_le_bytes(body[5..13].try_into().expect("8"));
        let kind = body[13];
        let changes_hash = B256::from_slice(&body[14..46]);
        let mut at = 46;
        let cert = take(body, &mut at).ok_or(Refusal::Truncated)?.to_vec();
        let signature: [u8; 96] = body
            .get(at..at + 96)
            .ok_or(Refusal::Truncated)?
            .try_into()
            .expect("96");
        if at + 96 != body.len() {
            return Err(Refusal::TrailingBytes);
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

/// Decodes a kind-1/2 certificate strictly and compares its re-encoding.
fn decode_qc_cert(cert: &[u8]) -> Result<H2QuorumCertificate, Refusal> {
    let q = decode_h2_qc(cert).map_err(|e| Refusal::CertEncoding(format!("cert: {e}")))?;
    if encode_h2_qc(&q).map_err(|e| Refusal::CertEncoding(e.to_string()))? != cert {
        return Err(Refusal::CertEncoding("non-canonical cert".into()));
    }
    Ok(q)
}

/// Kinds 1-2: the genesis QC (kind 1 only), else the aggregate in the kind's
/// domain.
fn qc_cert_verifies(
    keys: &[BlsSecretKey],
    kind: u8,
    changes_hash: B256,
    q: &H2QuorumCertificate,
) -> bool {
    if q.view == 0 {
        kind == KIND_QC_VOTE && is_genesis_qc(q)
    } else if kind == KIND_QC_VOTE {
        verify_qc(keys, q)
    } else {
        aggregate_ok(
            keys,
            &qc_message(Domain::Commit(changes_hash), q.view, q.block_hash),
            &q.aggregate_signature,
            &q.signers_bitmap,
        )
    }
}

fn tc_aggregate_ok(keys: &[BlsSecretKey], t: &H2TimeoutCertificate) -> bool {
    aggregate_ok(
        keys,
        &timeout_signing_message(identity(), t.view),
        &t.aggregate_signature,
        &t.signers_bitmap,
    )
}

/// Ruling 57: the HighQC's view has no relation to the TC's; a TC of view 0 is
/// refused by itself.
fn tc_high_qc_ok(keys: &[BlsSecretKey], t: &H2TimeoutCertificate, changes_hash: B256) -> bool {
    t.view > 0 && verify_embedded_qc(keys, &t.high_qc, changes_hash)
}

fn signature_ok(keys: &[BlsSecretKey], r: &Report, nonce: B256) -> Result<(), Refusal> {
    let sig = BlsSignature::from_bytes(&r.signature).map_err(|_| Refusal::SignatureEncoding)?;
    if !verify_single(
        keys,
        r.member as usize,
        &view_report_preimage(nonce, r.v_m, r.kind, r.changes_hash, &r.cert),
        &sig,
    ) {
        return Err(Refusal::Signature);
    }
    Ok(())
}

/// The requester's acceptance check under the chain's `rules`, in the
/// reference order (decode, member, signature, certificate, bound). Ok((cert
/// view, enter(cert))) when the reply counts, else the first refusal.
pub fn check_report(
    keys: &[BlsSecretKey],
    body: &[u8],
    nonce: B256,
    cap: usize,
    rules: Rules,
) -> Result<(u64, u64), Refusal> {
    let r = Report::decode(body, cap)?;
    if r.member as usize >= N {
        return Err(Refusal::NotAMember);
    }
    signature_ok(keys, &r, nonce)?;
    let (cert_view, entered) = match r.kind {
        KIND_QC_VOTE | KIND_QC_COMMIT => {
            let q = decode_qc_cert(&r.cert)?;
            if r.kind == KIND_QC_VOTE && r.changes_hash != B256::ZERO {
                return Err(Refusal::Kind1ChangesHash);
            }
            if r.kind == KIND_QC_COMMIT && r.changes_hash != B256::ZERO {
                return Err(Refusal::V4ChangesHash(KIND_QC_COMMIT));
            }
            if !qc_cert_verifies(keys, r.kind, r.changes_hash, &q) {
                return Err(Refusal::QcAggregate);
            }
            (q.view, enter(r.kind, q.view, rules))
        }
        KIND_TC => {
            let t = decode_tc(keys, &r.cert).map_err(Refusal::CertEncoding)?;
            if r.changes_hash != B256::ZERO {
                return Err(Refusal::V4ChangesHash(KIND_TC));
            }
            if !tc_aggregate_ok(keys, &t) {
                return Err(Refusal::TcAggregate);
            }
            if !tc_high_qc_ok(keys, &t, r.changes_hash) {
                return Err(Refusal::TcHighQc);
            }
            (t.view, enter_tc(t.view, t.high_qc.view, rules))
        }
        KIND_JC => {
            if r.changes_hash != B256::ZERO {
                return Err(Refusal::Kind4ChangesHash);
            }
            let (entries, aggregate) = decode_jc(&r.cert, N).map_err(Refusal::Jc)?;
            if !jc_aggregate_ok(keys, &entries, &aggregate) {
                return Err(Refusal::JcAggregate);
            }
            // view_i >= 1 is checked at decode.
            let view = entries.iter().map(|e| e.1).min().expect("f+1 >= 1 entries") - 1;
            (view, enter(r.kind, view, rules))
        }
        other => return Err(Refusal::UnknownKind(other)),
    };
    // Check 5: enter(cert) >= v_m.
    if entered < r.v_m {
        return Err(Refusal::Bound {
            cert_view,
            enter: entered,
            v_m: r.v_m,
        });
    }
    Ok((cert_view, entered))
}

/// Every JC rule the bytes break, read leniently (no rule stops the parse;
/// only running out of bytes does). Returns the ids and, when the layout is
/// complete, the entries and the aggregate.
fn jc_failing(data: &[u8], n: usize, ids: &mut BTreeSet<&'static str>) -> Option<DecodedJc> {
    let mut at = 0;
    let Some(groups) = read_u16(data, &mut at) else {
        ids.insert("jc_length");
        return None;
    };
    if groups == 0 {
        ids.insert("jc_no_group");
    }
    let mut entries = Vec::new();
    let mut seen: Vec<u16> = Vec::new();
    let mut last_view: Option<u64> = None;
    for _ in 0..groups {
        let Some(view) = read_u64(data, &mut at) else {
            ids.insert("jc_length");
            return None;
        };
        if last_view.is_some_and(|l| view <= l) {
            ids.insert("jc_view_order");
        }
        if view == 0 {
            ids.insert("jc_view_zero");
        }
        last_view = Some(view);
        let Some(count) = read_u16(data, &mut at) else {
            ids.insert("jc_length");
            return None;
        };
        if count == 0 {
            ids.insert("jc_empty_group");
        }
        let mut last: Option<u16> = None;
        for _ in 0..count {
            let Some(signer) = read_u16(data, &mut at) else {
                ids.insert("jc_length");
                return None;
            };
            if seen.contains(&signer) {
                ids.insert("jc_duplicate");
            }
            if last.is_some_and(|l| signer <= l) {
                ids.insert("jc_signer_order");
            }
            if signer as usize >= n {
                ids.insert("jc_non_member");
            }
            last = Some(signer);
            seen.push(signer);
            entries.push((signer, view));
        }
    }
    let Some(aggregate) = data.get(at..at + 96) else {
        ids.insert("jc_length");
        return None;
    };
    if at + 96 != data.len() {
        ids.insert("jc_length");
    }
    if entries.len() != fault_tolerance(n) + 1 {
        ids.insert("jc_count");
    }
    entries.sort_unstable();
    Some((entries, aggregate.try_into().expect("96")))
}

/// Every check of the draft that this reply fails, each evaluated on its own
/// wherever the bytes allow it (no check order assumed), except that the cap
/// is checked before anything is read and a body that does not fill its
/// layout exposes no field. An entry whose set has one id can be refused for
/// one reason only; the generator emits the set otherwise.
pub fn failing_checks(
    keys: &[BlsSecretKey],
    body: &[u8],
    nonce: B256,
    cap: usize,
    rules: Rules,
) -> BTreeSet<&'static str> {
    let mut ids = BTreeSet::new();
    if body.len() > cap {
        ids.insert("over_cap");
        return ids;
    }
    if body.first().is_some_and(|&v| v != 1) {
        ids.insert("version");
    }
    // Decode as version 1 whatever the byte says, to see what else fails.
    let mut v1 = body.to_vec();
    if let Some(v) = v1.first_mut() {
        *v = 1;
    }
    let r = match Report::decode(&v1, cap) {
        Ok(r) => r,
        Err(e) => {
            ids.insert(e.check());
            return ids;
        }
    };
    if r.member as usize >= N {
        ids.insert("non_member");
    } else if let Err(e) = signature_ok(keys, &r, nonce) {
        ids.insert(e.check());
    }
    // The view the certificate enters, when it can be read.
    let entered: Option<u64> = match r.kind {
        KIND_QC_VOTE | KIND_QC_COMMIT => {
            if r.kind == KIND_QC_VOTE && r.changes_hash != B256::ZERO {
                ids.insert("changes_hash");
            }
            // H2-v4: a kind 2 with a non-zero changes_hash is refused before
            // any pairing, so its aggregate is never checked.
            let v4_refused = r.kind == KIND_QC_COMMIT && r.changes_hash != B256::ZERO;
            if v4_refused {
                ids.insert("changes_hash");
            }
            match decode_qc_cert(&r.cert) {
                Ok(q) => {
                    if !v4_refused && !qc_cert_verifies(keys, r.kind, r.changes_hash, &q) {
                        ids.insert("qc_aggregate");
                    }
                    Some(enter(r.kind, q.view, rules))
                }
                Err(e) => {
                    ids.insert(e.check());
                    None
                }
            }
        }
        KIND_TC => match decode_tc(keys, &r.cert) {
            Ok(t) => {
                // H2-v4: a non-zero changes_hash is refused before any pairing.
                if r.changes_hash != B256::ZERO {
                    ids.insert("changes_hash");
                } else {
                    if !tc_aggregate_ok(keys, &t) {
                        ids.insert("tc_aggregate");
                    }
                    if !tc_high_qc_ok(keys, &t, r.changes_hash) {
                        ids.insert("tc_high_qc");
                    }
                }
                Some(enter_tc(t.view, t.high_qc.view, rules))
            }
            Err(_) => {
                ids.insert("cert_encoding");
                None
            }
        },
        KIND_JC => {
            if r.changes_hash != B256::ZERO {
                ids.insert("changes_hash");
            }
            match jc_failing(&r.cert, N, &mut ids) {
                Some((entries, aggregate)) if !entries.is_empty() => {
                    // The aggregate needs every signer's key.
                    if entries.iter().all(|&(s, _)| (s as usize) < N)
                        && !jc_aggregate_ok(keys, &entries, &aggregate)
                    {
                        ids.insert("jc_aggregate");
                    }
                    entries.iter().map(|e| e.1).min()
                }
                _ => None,
            }
        }
        _ => {
            ids.insert("unknown_kind");
            None
        }
    };
    if entered.is_some_and(|e| e < r.v_m) {
        ids.insert("bound");
    }
    ids
}

/// The `check` value of a refusal: the id when the input fails one check
/// only, else the sorted array of every id it fails (the reference's own id
/// among them).
pub fn check_json(refusal: &Refusal, ids: &BTreeSet<&'static str>) -> Value {
    assert!(
        ids.contains(refusal.check()),
        "the reference refuses with {} ({refusal}), outside the failing set {ids:?}",
        refusal.check()
    );
    if ids.len() == 1 {
        json!(refusal.check())
    } else {
        json!(ids.iter().collect::<Vec<_>>())
    }
}
