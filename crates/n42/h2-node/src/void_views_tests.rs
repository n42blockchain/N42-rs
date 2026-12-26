// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::Path;

use alloy_primitives::Bytes;
use n42_h2_consensus::committed_head_marker::Marker;
use n42_h2_consensus::VoteLogWriter as _;
use n42_h2_execution::{ChainBlock, MockExecutionLayer};
use n42_h2_primitives::bls::BlsSecretKey;
use n42_h2_wire::h2_wire::{encode_h2_qc, H2Decide, H2NewView, H2PrepareQc, H2Proposal, H2Timeout, H2Vote};
use serde_json::Value;

use super::*;

const H: u64 = 3;
const L: u64 = 5;
const F: u64 = 10;

fn wire_qc(view: u64, block_hash: B256) -> H2QuorumCertificate {
    H2QuorumCertificate { view, block_hash, aggregate_signature: vec![1; 96], signers_bitmap: vec![4, 0, 0x0f] }
}

/// A header of `view` with the certificate of view `qc.0` on `qc.1`.
fn header(number: u64, parent: B256, view: u64, qc: Option<(u64, B256)>) -> N42Header {
    let mut header = N42Header::from(MockExecutionLayer::built_block_on(number, parent).execution_data.into_block_raw().expect("raw").header);
    let qc = qc.map_or(Vec::new(), |(view, block)| encode_h2_qc(&wire_qc(view, block)).expect("encodes"));
    header.extra_data = HeaderExtra { view, qc, seal: Some([0; n42_h2_consensus::EXTRA_SEAL_LEN]) }.encode();
    header
}

fn filler(number: u64) -> N42Header {
    N42Header::from(alloy_consensus::Header { number, ..Default::default() })
}

/// The last block before the range, and the range.
fn head() -> (N42Header, VoidViews) {
    let block = header(H, B256::repeat_byte(2), L, None);
    let range = VoidViews::new(H, block.hash_slow(), L, F).expect("a range");
    (block, range)
}

fn store(dir: &Path) -> ConsensusStore {
    ConsensusStore::open(dir).expect("a store")
}

fn on_chain(blocks: &[N42Header]) -> MockExecutionLayer {
    let el = MockExecutionLayer::new();
    for header in blocks {
        el.hold_block(ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
    }
    el
}

async fn check(dir: &Path, given: Option<VoidViews>, el: &MockExecutionLayer) -> Result<Option<VoidStart>, String> {
    VoidStart::check(Some(dir), Some(&store(dir)), given, None, None, el).await.map_err(|err| err.to_string())
}

/// Every message of the shared vectors, on the wire's form; the last two kinds
/// of a TC beside a vote as well.
#[test]
fn the_shared_message_vectors_hold() {
    let v: Value = serde_json::from_str(include_str!("../../h2-consensus/testdata/void_views_vectors.json")).expect("json");
    let range: VoidViews = v["setting"]["good"][0].as_str().expect("a text").parse().expect("a range");
    let block = B256::repeat_byte(9);
    let signature = BlsSecretKey::key_gen(&[7; 32]).expect("key").sign(b"not looked at");
    let cases = v["messages"].as_array().expect("a list");
    assert_eq!(cases.len(), 44);
    for case in cases {
        let number = |name: &str| case[name].as_u64();
        let of = |name: &str| wire_qc(number(name).expect("a view"), block);
        let view = number("view").expect("a view");
        let tc = number("tc").map(|view| H2TimeoutCertificate {
            view,
            aggregate_signature: Vec::new(),
            signers_bitmap: Vec::new(),
            high_qc: of("tc_high_qc"),
        });
        let vote = || H2Vote { view, block_hash: block, voter: 1, signature: signature.clone(), high_tc: tc.clone() };
        let message = match case["kind"].as_str().expect("a kind") {
            "proposal" => H2Message::Proposal(H2Proposal {
                view,
                block_hash: block,
                justify_qc: of("justify"),
                proposer: 1,
                signature: signature.clone(),
                prepare_qc: None,
                tx_root_hash: B256::ZERO,
            }),
            "vote" => H2Message::Vote(vote()),
            "commit_vote" => H2Message::CommitVote(vote()),
            "decide" => H2Message::Decide(H2Decide { view, block_hash: block, commit_qc: of("qc") }),
            "prepare_qc" => H2Message::PrepareQc(H2PrepareQc { view, block_hash: block, qc: of("qc") }),
            "timeout" => H2Message::Timeout(H2Timeout { view, high_qc: of("high_qc"), sender: 1, signature: signature.clone(), high_tc: tc.clone() }),
            "new_view" => H2Message::NewView(H2NewView { view, timeout_certificate: tc.clone().expect("a TC"), leader: 1, signature: signature.clone() }),
            other => panic!("{other}"),
        };
        let refused = case["refused"] == true;
        assert_eq!(void_view_of_wire(&range, &message, None).is_some(), refused, "{}", case["name"]);
        // The TC taken off the message, as the node does before its checks.
        if let (H2Message::Vote(vote), Some(tc)) = (&message, &tc) {
            let bare = H2Message::Vote(H2Vote { high_tc: None, ..vote.clone() });
            assert_eq!(void_view_of_wire(&range, &bare, Some(tc)).is_some(), refused, "{}", case["name"]);
        }
    }
}

#[test]
fn the_value_is_kept_and_no_other_is_taken() {
    let dir = tempfile::tempdir().expect("a dir");
    let (_, range) = head();
    let other = VoidViews { to: F + 1, ..range };
    assert!(range_of_start(Some(dir.path()), None).expect("reads").is_none());
    assert_eq!(range_of_start(Some(dir.path()), Some(range)).expect("taken"), Some((range, true)));
    write_range(dir.path(), &range).expect("written");
    write_range(dir.path(), &range).expect("the same again");
    // Without the flag, and with it.
    for given in [None, Some(range)] {
        assert_eq!(range_of_start(Some(dir.path()), given).expect("holds"), Some((range, false)));
    }
    let err = range_of_start(Some(dir.path()), Some(other)).expect_err("another value").to_string();
    assert!(err.contains(&range.to_string()) && err.contains(&other.to_string()), "{err}");
    assert!(matches!(write_range(dir.path(), &other), Err(VoidViewsStartError::Other { .. })));

    // Any damage is an error, never "no range".
    let path = dir.path().join(VOID_VIEWS_FILE);
    let whole = std::fs::read(&path).expect("bytes");
    for at in 0..whole.len() {
        let mut bytes = whole.clone();
        bytes[at] ^= 1;
        std::fs::write(&path, &bytes).expect("write");
        assert!(matches!(read_range(dir.path()), Err(VoidViewsStartError::Damaged(_))), "byte {at}");
        std::fs::write(&path, &whole[..at]).expect("write");
        assert!(matches!(read_range(dir.path()), Err(VoidViewsStartError::Damaged(_))), "cut at {at}");
    }
}

#[test]
fn the_other_words_of_the_command_have_to_fit() {
    let (_, range) = head();
    let first = |number, hash| FirstStartHead { number, hash };
    for (floor, word, fits) in [
        (None, None, true),
        (Some(F - 1), None, false),
        (Some(F), None, true),
        (Some(F + 1), Some(first(H + 1, B256::repeat_byte(1))), true),
        (Some(F), Some(first(H, range.hash)), true),
        (Some(F), Some(first(H, B256::repeat_byte(1))), false),
        (Some(F), Some(first(H - 1, range.hash)), false),
    ] {
        assert_eq!(check_command(&range, floor, word.as_ref()).is_ok(), fits, "{floor:?} {word:?}");
    }
}

#[tokio::test]
async fn the_block_before_the_range_is_looked_for_at_the_first_start() {
    let (block, range) = head();
    let after = |view, qc| header(H + 1, range.hash, view, qc);
    let child = after(F + 1, Some((L, range.hash)));
    let taken = async |el: &MockExecutionLayer| {
        let dir = tempfile::tempdir().expect("a dir");
        check(dir.path(), Some(range), el).await.map(|start| start.expect("a range").look)
    };

    assert_eq!(taken(&on_chain(&[block.clone(), child.clone()])).await, Ok(HeadLook::Holds));
    assert_eq!(taken(&on_chain(&[])).await, Ok(HeadLook::NotYet));
    let err = taken(&on_chain(std::slice::from_ref(&block))).await.expect_err("no certificate");
    assert!(err.contains("cannot be checked"), "{err}");
    let other = header(H, B256::repeat_byte(8), L, None);
    let certified = header(H + 1, other.hash_slow(), F + 1, Some((L, other.hash_slow())));
    let err = taken(&on_chain(&[other, certified])).await.expect_err("another block");
    assert!(err.contains(&format!("not {:#x}", range.hash)), "{err}");
    let err = taken(&on_chain(&[block.clone(), after(F + 1, Some((L - 1, range.hash)))])).await.expect_err("a wrong view");
    assert!(err.contains(&format!("is of view {}, not {L}", L - 1)), "{err}");
    // A block of the range, by its own view or by the certificate in it.
    for bad in [after(L + 1, Some((L, range.hash))), after(F, Some((L, range.hash))), after(F + 1, Some((F, range.hash)))] {
        let err = taken(&on_chain(&[block.clone(), bad])).await.expect_err("of the range");
        assert!(err.contains(&format!("block {} of the execution layer's chain", H + 1)) && err.contains("nothing was changed"), "{err}");
    }
    // A checkpoint or a marker names the certificate where no block does.
    let dir = tempfile::tempdir().expect("a dir");
    let marker = Marker { hash: range.hash, height: Some(H), qc: encode_h2_qc(&wire_qc(L, range.hash)).expect("encodes") };
    committed_head_marker::write(&committed_head_marker::marker_path(dir.path()), &marker).expect("a marker");
    let start = check(dir.path(), Some(range), &on_chain(&[block])).await.expect("taken").expect("a range");
    assert_eq!((start.look, start.first), (HeadLook::Holds, true));
}

/// A crash can leave a proposal of the block's height that was run and never
/// committed. The store is right; one with a certificate on it is not.
#[tokio::test]
async fn an_uncertified_other_block_of_its_height_does_not_stop_the_start() {
    let (_, range) = head();
    let other = header(H, B256::repeat_byte(2), L - 1, Some((L - 2, B256::repeat_byte(2))));
    let hash = other.hash_slow();
    let on_it = |qc| header(H + 1, hash, L, qc);
    let mut long = vec![other.clone()];
    for number in H + 1..=H + 9 {
        long.push(header(number, long.last().expect("one").hash_slow(), L, None));
    }
    let marker = Marker { hash, height: Some(H), qc: encode_h2_qc(&wire_qc(L - 1, hash)).expect("encodes") };
    let third = on_it(None);
    let far = header(H + 2, third.hash_slow(), F, None);
    let above = header(H + 2, third.hash_slow(), L, Some((L, third.hash_slow())));
    for (what, chain, marked, fits) in [
        ("alone", vec![other.clone()], false, true),
        ("with a child", vec![other.clone(), on_it(None)], false, true),
        ("a child that certifies it", vec![other.clone(), on_it(Some((L - 1, hash)))], false, false),
        ("a block of the range above its child", vec![other.clone(), third.clone(), far], false, false),
        ("its child certified", vec![other.clone(), third, above], false, false),
        ("a commit on record", vec![other.clone()], true, false),
        ("a long chain", long, false, false),
        ("of the range", vec![header(H, B256::repeat_byte(2), L + 1, None)], false, false),
    ] {
        for first in [true, false] {
            let dir = tempfile::tempdir().expect("a dir");
            if marked {
                committed_head_marker::write(&committed_head_marker::marker_path(dir.path()), &marker).expect("a marker");
            }
            if !first {
                write_range(dir.path(), &range).expect("written");
            }
            let start = check(dir.path(), first.then_some(range), &on_chain(&chain)).await;
            assert_eq!(start.is_ok(), fits, "{what}, first {first}: {start:?}");
            if let Ok(start) = start {
                assert_eq!(start.expect("a range").look, HeadLook::LeftProposal(hash), "{what}");
            }
        }
    }
}

#[test]
fn a_store_that_begins_above_the_block_needs_an_anchor_above_the_range() {
    let (_, range) = head();
    let layer = |view| LayerView {
        latest: H + 5,
        at_head: Some(filler(H)),
        child: None,
        above: Vec::new(),
        lowest: Some(header(H + 5, B256::repeat_byte(1), view, None)),
    };
    let anchor = |view| Anchor { qc: wire_qc(view, B256::repeat_byte(1)), headers: Vec::new() };
    let look = |lowest, qc: Option<u64>, first| settle_head(&range, &layer(lowest), qc.map(anchor).as_ref(), &[], first);
    assert_eq!(look(F + 1, Some(F + 1), true), Ok(HeadLook::Below));
    assert!(look(F, Some(F + 1), true).is_err());
    assert!(look(F + 1, Some(F), true).is_err());
    assert!(look(F + 1, None, true).is_err());
    assert_eq!(look(F + 1, None, false), Ok(HeadLook::Below), "the bundle's files are not asked for again");
    let line = HeadLook::Below.line(&range).expect("a line");
    assert_eq!(line, format!("void views: head {H} is below this store and was not checked"));
    assert_eq!(HeadLook::NotYet.line(&range).expect("a line"), format!("void views: head {H} is not here yet"));
}

#[tokio::test]
async fn the_first_block_of_a_store_is_found_above_its_fillers() {
    let (_, range) = head();
    let mut blocks: Vec<_> = (1..40).map(filler).collect();
    blocks.extend((40..48).map(|number| header(number, B256::repeat_byte(1), F + number, None)));
    let view = LayerView::read(&on_chain(&blocks), &range).await.expect("reads");
    assert_eq!(view.lowest.map(|header| header.number), Some(40));
    assert!(view.child.is_none(), "a filler is no block");
}

#[test]
fn the_head_cannot_be_newer_than_its_configured_commit_view() {
    for view in [L + 1, F + 1] {
        let block = header(H, B256::repeat_byte(2), view, None);
        let range = VoidViews::new(H, block.hash_slow(), L, F).expect("a range");
        assert!(refuses_packet(&VoidGate::new(range), &block));
        let layer = LayerView { latest: H, at_head: Some(block.clone()), ..LayerView::default() };
        assert!(settle_head(&range, &layer, None, &[], false).is_err());
        let anchor = Anchor { qc: wire_qc(F + 2, B256::repeat_byte(1)), headers: vec![(range.hash, block)] };
        assert!(settle_head(&range, &LayerView::default(), Some(&anchor), &[], false).is_err());
    }
}

#[test]
fn the_block_is_found_in_the_bundle() {
    let (block, range) = head();
    let child = header(H + 1, range.hash, F + 1, Some((L, range.hash)));
    let other = header(H, B256::repeat_byte(8), L, None);
    let layer = LayerView { latest: H - 1, ..LayerView::default() };
    let anchor = |blocks: &[&N42Header]| Anchor {
        qc: wire_qc(F + 2, B256::repeat_byte(1)),
        headers: blocks.iter().map(|header| (header.hash_slow(), (*header).clone())).collect(),
    };
    assert_eq!(settle_head(&range, &layer, Some(&anchor(&[&child, &block])), &[], true), Ok(HeadLook::Holds));
    assert!(settle_head(&range, &layer, Some(&anchor(&[&other])), &[], true).is_err());
}

/// What a store holds of the range stops every start; what only moves the view
/// does not.
#[tokio::test]
async fn a_store_that_holds_one_of_the_range_does_not_start() {
    let (block, range) = head();
    let el = on_chain(&[block, header(H + 1, range.hash, F + 1, Some((L, range.hash)))]);
    let marked = |view: u64| {
        let dir = tempfile::tempdir().expect("a dir");
        let hash = B256::repeat_byte(5);
        let marker = Marker { hash, height: None, qc: encode_h2_qc(&wire_qc(view, hash)).expect("encodes") };
        committed_head_marker::write(&committed_head_marker::marker_path(dir.path()), &marker).expect("a marker");
        dir
    };
    for (view, held) in [(L, false), (L + 1, true), (F, true), (F + 1, false)] {
        let dir = marked(view);
        for (first, given) in [(true, Some(range)), (false, None)] {
            if !first {
                write_range(dir.path(), &range).expect("written");
            }
            let start = check(dir.path(), given, &el).await;
            assert_eq!(start.is_err(), held, "a marker of view {view}, first {first}: {start:?}");
            if held {
                assert!(start.expect_err("held").contains("committed-head marker"));
            }
        }
    }

    // A vote of the range at the first taking only. A view entered and a
    // Timeout never count.
    let dir = tempfile::tempdir().expect("a dir");
    store(dir.path()).vote_log().expect("log").record_view(F - 1).expect("a view");
    assert!(check(dir.path(), Some(range), &el).await.is_ok());
    store(dir.path()).vote_log().expect("log").record_timeout(F - 1, &QuorumCertificate::genesis()).expect("a Timeout");
    assert!(check(dir.path(), Some(range), &el).await.is_ok());
    store(dir.path()).vote_log().expect("log").record_vote(F, &QuorumCertificate::genesis()).expect("a vote");
    let err = check(dir.path(), Some(range), &el).await.expect_err("a vote on record");
    assert!(err.contains("a vote on record is of view"), "{err}");
    write_range(dir.path(), &range).expect("written");
    assert!(check(dir.path(), None, &el).await.is_ok());

    // Handed blocks are read too.
    let dir = tempfile::tempdir().expect("a dir");
    let handed = dir.path().join(crate::handover::start::HANDED_DIR);
    std::fs::create_dir_all(&handed).expect("a dir");
    let block = header(9, B256::repeat_byte(1), F, None);
    std::fs::write(handed.join("one.block"), n42_h2_net::encode_block_rlp_raw(&block, &[], &[], None)).expect("a block");
    let err = check(dir.path(), Some(range), &el).await.expect_err("a handed block");
    assert!(err.contains("handed block 9"), "{err}");
}

/// A record that a power cut left torn, or empty, is read as the start reads
/// it: the setting alone does not keep the member from coming back.
#[tokio::test]
async fn a_torn_record_does_not_keep_the_start_from_going_on() {
    let (block, range) = head();
    let el = on_chain(&[block, header(H + 1, range.hash, F + 1, Some((L, range.hash)))]);
    let entry = |view| EntryCertificate::Qc(QuorumCertificate { view, ..QuorumCertificate::genesis() });
    type Harm = fn(&mut Vec<u8>);
    let harms: [(&str, Harm); 4] = [
        ("whole", |_| {}),
        ("the last bytes flipped", |raw| {
            let end = raw.iter().rposition(|byte| *byte != 0).expect("bytes");
            raw[end] ^= 0xff;
        }),
        ("cut short", |raw| raw.truncate(raw.len() - 1)),
        ("empty", Vec::clear),
    ];
    for (what, harm) in harms {
        let dir = tempfile::tempdir().expect("a dir");
        let log = store(dir.path()).vote_log().expect("log");
        log.record_view_entry(F + 2, &entry(F + 1)).expect("an entry");
        drop(log);
        let path = dir.path().join("vote-log.bin");
        let mut raw = std::fs::read(&path).expect("bytes");
        harm(&mut raw);
        std::fs::write(&path, raw).expect("write");
        write_range(dir.path(), &range).expect("written");
        assert!(check(dir.path(), None, &el).await.is_ok(), "{what}");
    }
}

#[test]
fn a_phone_packet_of_the_range_is_not_taken() {
    use n42_mobileverify::packet::{header::marshal_header, PacketCache, PacketValidationError, StreamPacket};
    let (block, range) = head();
    let gate = std::sync::Arc::new(VoidGate::new(range));
    let cache = PacketCache::new(256);
    let judged = std::sync::Arc::clone(&gate);
    cache.refuse_headers(std::sync::Arc::new(move |header| refuses_packet(&judged, header)));
    let packet = |header: &N42Header| {
        let packet = StreamPacket {
            block_hash: header.hash_slow(),
            header: Bytes::from(marshal_header(header)).into(),
            read_log: vec![0, 0, 0, 0].into(),
            ..Default::default()
        };
        cache.validate_incoming(packet.encode().into(), Some(H)).map(|_| ())
    };
    let child = |view, qc| header(H + 1, range.hash, view, Some((qc, range.hash)));
    assert_eq!(packet(&block), Ok(()));
    assert_eq!(packet(&child(F + 1, L)), Ok(()));
    let other = header(H, B256::repeat_byte(8), L, None);
    let fork = header(H + 1, other.hash_slow(), F + 1, Some((L, other.hash_slow())));
    for refused in [child(L + 1, L), child(F, L), child(F + 1, L + 1), other, fork] {
        assert_eq!(packet(&refused), Err(PacketValidationError::Refused(refused.number)));
        assert!(cache.get(&refused.hash_slow()).is_none(), "not served");
    }
    assert_eq!(gate.refused(), 5);
}
