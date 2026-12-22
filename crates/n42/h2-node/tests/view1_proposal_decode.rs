// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! rs's decoder over the cross-client view-1 proposal vectors (gov5, n42-26,
//! and rs's own when present): each is decoded from the gossip (snappy) and
//! the raw envelope, translated to the engine, its signature checked with
//! the vector's public key, and fed to a profile-1 engine whose validator 1
//! holds that key. `N42_VECTORS_JSON` names the vectors file;
//! `N42_DECODE_OUT` collects the verdicts.

use alloy_primitives::{keccak256, B256};
use n42_h2_consensus::wire_bridge::to_engine;
use n42_h2_consensus::{ConsensusEngine, ConsensusEvent, ValidatorInfo, ValidatorSet, VoteRules};
use n42_h2_primitives::bls::{BlsPublicKey, BlsSecretKey, BlsSignature};
use n42_h2_primitives::consensus::{h2_v4_proposal_signing_message, ConsensusMessage, H2V4ChainIdentity, QuorumCertificate};
use n42_h2_wire::{decode_envelope, decode_gossip, encode_envelope};

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.trim().trim_start_matches("0x")).expect("hex")
}

fn verdict(identity: H2V4ChainIdentity, public_key: &[u8], gossip: &[u8], envelope_bytes: &[u8]) -> String {
    let mut out = Vec::new();
    let envelope = match decode_gossip(gossip, identity) {
        Ok(envelope) => envelope,
        Err(err) => return format!("gossip decode REFUSED: {err}"),
    };
    out.push("gossip decodes".to_owned());
    match decode_envelope(envelope_bytes, identity) {
        Ok(raw) if raw == envelope => out.push("envelope decodes, equal to the gossip's".to_owned()),
        Ok(_) => out.push("envelope decodes but DIFFERS from the gossip's".to_owned()),
        Err(err) => out.push(format!("envelope decode REFUSED: {err}")),
    }
    if encode_envelope(&envelope).ok().as_deref() == Some(envelope_bytes) {
        out.push("re-encodes byte for byte".to_owned());
    } else {
        out.push("re-encoding DIFFERS".to_owned());
    }
    let message = match to_engine(&envelope, 4) {
        Ok(message) => message,
        Err(err) => {
            out.push(format!("to_engine REFUSED: {err}"));
            return out.join("; ");
        }
    };
    let ConsensusMessage::Proposal(proposal) = &message else {
        out.push("not a proposal".to_owned());
        return out.join("; ");
    };
    out.push(format!(
        "proposal view {} proposer {} justify genesis: {}",
        proposal.view,
        proposal.proposer,
        proposal.justify_qc == QuorumCertificate::genesis()
    ));
    let key = BlsPublicKey::from_bytes(public_key.try_into().expect("48 bytes")).expect("a public key");
    let preimage = h2_v4_proposal_signing_message(identity, proposal.view, proposal.block_hash, B256::ZERO);
    let signature: &BlsSignature = &proposal.signature;
    match key.verify_h2_v4_prevalidated(&preimage, signature) {
        Ok(()) => out.push("signature verifies".to_owned()),
        Err(err) => out.push(format!("signature REFUSED: {err:?}")),
    }

    // A profile-1 engine whose validator 1 is the vector's key; this node is 2.
    let secrets: Vec<BlsSecretKey> =
        (0..4u8).map(|i| BlsSecretKey::key_gen(&keccak256([b'v', i]).0).expect("a key")).collect();
    let infos: Vec<ValidatorInfo> = (0..4usize)
        .map(|i| ValidatorInfo {
            address: alloy_primitives::Address::with_last_byte(i as u8),
            bls_public_key: if i == 1 { key.clone() } else { secrets[i].public_key() },
            p2p_peer_id: None,
        })
        .collect();
    let (tx, _rx) = tokio::sync::mpsc::channel(1024);
    let mut engine = ConsensusEngine::new(2, secrets[2].clone(), ValidatorSet::new(&infos, 1), 60_000, 120_000, tx);
    engine.enable_h2_v4_signing(identity);
    engine.set_vote_rules(VoteRules::PROFILE1);
    engine.set_genesis_block(identity.genesis_hash);
    out.push(format!("engine view {} leader {}", engine.current_view(), engine.current_leader_index()));
    match engine.process_event(ConsensusEvent::Message(message.clone())) {
        Ok(()) => out.push(format!(
            "engine ACCEPTED (standing proposal {:?}, lock view {})",
            engine.standing_proposal_block(),
            engine.locked_qc().view
        )),
        Err(err) => out.push(format!("engine REFUSED: {err}")),
    }
    out.join("; ")
}

#[test]
fn rs_decodes_the_view1_proposal_vectors() {
    let path = std::env::var("N42_VECTORS_JSON")
        .unwrap_or_else(|_| "/data/n42-build/audit-notes/p1hdr-20261222/view1_proposal_genesis_qc_v1.json".to_owned());
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("no vectors at {path}; skipped");
        return;
    };
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    let identity = H2V4ChainIdentity {
        chain_id: json["chainId"].as_u64().expect("chainId"),
        genesis_hash: json["genesisHash"].as_str().expect("genesisHash").parse().expect("a hash"),
    };
    let mut lines = vec![format!("# rs decoder ({}) over {path}", env!("CARGO_PKG_NAME"))];
    let mut vectors: Vec<(String, String, String, String)> = json["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .map(|v| {
            (
                v["client"].as_str().unwrap_or("?").to_owned(),
                v["publicKey"].as_str().expect("publicKey").to_owned(),
                v["gossipSnappy"].as_str().expect("gossipSnappy").to_owned(),
                v["h2v4Envelope"].as_str().expect("h2v4Envelope").to_owned(),
            )
        })
        .collect();
    if let Ok(own) = std::env::var("N42_RS_VECTOR")
        && let Ok(text) = std::fs::read_to_string(&own)
    {
        let field = |name: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{name} ")).map(str::to_owned))
                .expect("a field")
        };
        vectors.push(("rs".to_owned(), field("signerPublicKey"), field("gossipSnappy"), field("h2v4Envelope")));
    }
    for (client, key, gossip, envelope) in vectors {
        let line = format!("{client}: {}", verdict(identity, &unhex(&key), &unhex(&gossip), &unhex(&envelope)));
        eprintln!("{line}");
        lines.push(line);
    }
    if let Ok(out) = std::env::var("N42_DECODE_OUT") {
        std::fs::write(out, lines.join("\n") + "\n").expect("written");
    }
}
