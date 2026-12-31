// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `N42_PERF_VOTER_BODIES`: a commit vote goes out only for a block whose
//! every byte this member received, checked and synced itself.

use super::*;
use alloy_primitives::Bytes;
use n42_h2_primitives::consensus::{ConsensusMessage as Msg, PrepareQC};
use n42_tx_types::FrameLayout;

const PROFILE: HeaderProfile = HeaderProfile::Ethereum;

struct Framed {
    hash: B256,
    header: Header,
    body: Bytes,
    description: Bytes,
}

/// A block of five transactions in frames of three and two, committed root.
/// `sent` are the transactions of the body on the wire.
fn framed(sent: &[&'static [u8]]) -> Framed {
    let txs: [&'static [u8]; 5] = [b"\x02one", b"\x02two", b"\x02three", b"\x02four", b"\x02five"];
    let hashes: Vec<B256> = txs.iter().map(keccak256).collect();
    let (_, mut header, _) = block(1, ID.genesis_hash);
    header.transactions_root = FrameLayout::from_sizes([3, 2]).expect("layout").root_over(&hashes).expect("root");
    let sent: Vec<Bytes> = sent.iter().map(|tx| Bytes::from_static(tx)).collect();
    let body = Bytes::from(n42_h2_net::encode_block_rlp_raw(&header, &sent, &[], None));
    let frames = [(B256::repeat_byte(1), 3), (B256::repeat_byte(2), 2)];
    let description = n42_h2_consensus::encode_compact_frame_body(&body, &frames, PROFILE).expect("description");
    Framed { hash: header.hash_slow(), header, body, description: Bytes::from(description) }
}

const WHOLE: [&[u8]; 5] = [b"\x02one", b"\x02two", b"\x02three", b"\x02four", b"\x02five"];

/// A follower of view 1 with voter bodies on, and the journal's directory.
async fn voter(name: &str) -> (Rig, std::path::PathBuf) {
    let dir = journal_dir(name);
    let mut rig = node(4, 0, None).await;
    if rig.svc.engine.is_current_leader() {
        rig = node(4, 1, None).await;
    }
    rig.svc = rig.svc.with_voter_bodies(crate::block_journal::BlockJournal::open(&dir).expect("journal"));
    (rig, dir)
}

/// Delivers view 1's `PrepareQC` for `hash` and serves what the engine asks.
async fn certify(rig: &mut Rig, hash: B256) {
    let wire = net_tests::prepare_qc(&rig.svc, &rig.keys, &[0, 1, 2], 1, hash);
    let decoded = n42_h2_wire::h2_wire::decode_h2_qc(&wire).expect("a QC");
    let qc = wire_bridge::qc_to_engine(&decoded, 4, "test").expect("an engine QC");
    let message = Msg::PrepareQC(PrepareQC { view: 1, block_hash: hash, qc });
    rig.svc.engine.process_event(ConsensusEvent::Message(message)).expect("the PrepareQC");
    while let Ok(output) = rig.svc.outputs.try_recv() {
        if let EngineOutput::DurabilityWanted(wanted) = output {
            rig.svc.make_durable(wanted).await;
        }
    }
}

/// The outcome of the check that runs off the loop, handed to the service.
async fn settle(rig: &mut Rig) {
    let served = within(rig.svc.served_txns.1.recv()).await.expect("the sender lives on the service");
    rig.svc.respond_served(served);
}

/// The heart of it. The execution layer the members share holds the block
/// and calls it persisted, and even the store peers are served from has the
/// body: none of that is this voter's copy, so it does not vote. It votes
/// once its own two parts arrived, and only after the record is on disk.
#[tokio::test]
async fn a_body_only_the_shared_layer_holds_gives_no_commit_vote() {
    let (mut rig, dir) = voter("bodies-shared").await;
    let b = framed(&WHOLE);
    let transactions = WHOLE.iter().map(|tx| Bytes::from_static(tx)).collect();
    rig.el.hold_block(n42_h2_execution::ChainBlock { header: b.header.clone(), transactions, withdrawals: None });
    rig.svc.driver.set_persisted_height(Arc::new(|| n42_h2_execution::PersistedHeight::Known(1)));
    rig.svc.remember_block(b.hash, &b.header);
    rig.svc.remember_body(b.hash, b.body.clone());

    certify(&mut rig, b.hash).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "no own copy, no commit vote");

    // The frame description alone is not the block.
    rig.svc.accept_compact_body(b.description.clone(), None).expect("the description");
    assert!(rig.svc.served_txns.1.try_recv().is_err());
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0);

    rig.svc.accept_body_once(b.body.clone()).expect("the body");
    let served = within(rig.svc.served_txns.1.recv()).await.expect("the check's outcome");
    let on_disk = crate::block_journal::BlockJournal::open(&dir).expect("journal").entries().expect("entries");
    assert_eq!(on_disk.len(), 1, "synced before the service hears of it");
    assert_eq!(on_disk[0].body, Bytes::from([&b.body[..], &b.description[..]].concat()));
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "the vote waits for the report");
    rig.svc.respond_served(served);
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1, "the held commit vote went out");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A body that does not give the header's root -- a transaction changed, one
/// missing, or another cut into frames -- is refused: nothing is written and
/// no commit vote leaves.
#[tokio::test]
async fn a_body_with_a_wrong_root_or_a_missing_frame_gives_no_commit_vote() {
    let changed: [&'static [u8]; 5] = [b"\x02one", b"\x02two", b"\x02three", b"\x02four", b"\x02FIVE"];
    let good = framed(&WHOLE);
    let recut = n42_h2_consensus::encode_compact_frame_body(&good.body, &[(B256::repeat_byte(1), 2), (B256::repeat_byte(2), 3)], PROFILE)
        .expect("description");
    for (name, body, description) in [
        ("changed", framed(&changed).body, good.description.clone()),
        ("missing-frame", framed(&WHOLE[..3]).body, good.description.clone()),
        ("other-frames", good.body.clone(), Bytes::from(recut)),
    ] {
        let (mut rig, dir) = voter(&format!("bodies-{name}")).await;
        rig.svc.accept_compact_body(description, None).expect("the description");
        rig.svc.accept_body_once(body).expect("the header is the block's");
        settle(&mut rig).await;
        certify(&mut rig, good.hash).await;
        assert_eq!(rig.svc.engine.last_commit_voted_view(), 0, "{name}");
        assert!(crate::block_journal::BlockJournal::open(&dir).expect("journal").is_empty(), "{name}: nothing written");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The order of the parts and of the `PrepareQC` does not matter: a body held
/// before the certificate lets the commit vote go at once.
#[tokio::test]
async fn a_body_synced_before_the_certificate_does_not_hold_the_vote() {
    let (mut rig, dir) = voter("bodies-early").await;
    let b = framed(&WHOLE);
    rig.svc.accept_body_once(b.body.clone()).expect("the body");
    rig.svc.accept_compact_body(b.description.clone(), None).expect("the description");
    settle(&mut rig).await;
    certify(&mut rig, b.hash).await;
    assert_eq!(rig.svc.engine.last_commit_voted_view(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
