// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use n42_h2_execution::mock::MockExecutionLayer;
use n42_h2_execution::ChainBlock;

use super::*;
use crate::handover::tests::{member, qc};
use crate::handover::Domain;

/// Blocks `low` to `high` of one chain, the highest first, as an anchor names them.
fn chain(low: u64, high: u64, salt: u64) -> Vec<(B256, N42Header)> {
    let mut parent_hash = B256::repeat_byte(3);
    let mut out = Vec::new();
    for number in 1..=high {
        let header = N42Header::from(alloy_consensus::Header { number, parent_hash, timestamp: salt, ..Default::default() });
        parent_hash = header.hash_slow();
        if number >= low {
            out.push((parent_hash, header));
        }
    }
    out.reverse();
    out
}

fn halt_on((block, header): &(B256, N42Header)) -> TakenHalt {
    TakenHalt { file: B256::repeat_byte(2), block: *block, height: header.number, qc: Some(qc(50, *block, Domain::Commit)) }
}

fn anchor(headers: Vec<(B256, N42Header)>) -> (QuorumCertificate, Vec<(B256, N42Header)>) {
    (QuorumCertificate { view: 90, block_hash: headers[0].0, ..QuorumCertificate::genesis() }, headers)
}

fn layer(blocks: &[(B256, N42Header)]) -> MockExecutionLayer {
    let el = MockExecutionLayer::new();
    for (_, header) in blocks {
        el.hold_block(ChainBlock { header: header.clone(), transactions: Vec::new(), withdrawals: None });
    }
    el
}

fn directory(halt: &TakenHalt) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a dir");
    halt.take(dir.path()).expect("written");
    dir
}

/// A bundle whose anchor is the block or above it, on its chain, ends the halt; one
/// below it, one of another chain and none at all do not.
#[tokio::test]
async fn a_bundle_at_or_above_the_block_ends_the_halt() {
    let all = chain(1, 12, 0);
    let at = |number: usize| all[12 - number].clone();
    let other = chain(1, 12, 1);
    for (what, block, headers, held, over) in [
        ("above, among the headers", at(9), all[..6].to_vec(), Vec::new(), true),
        ("the anchor itself", at(12), all[..6].to_vec(), Vec::new(), true),
        ("below the headers, not held", at(3), all[..6].to_vec(), Vec::new(), true),
        ("below the headers, held", at(3), all[..6].to_vec(), vec![at(3)], true),
        ("below the headers, another one held", at(3), all[..6].to_vec(), vec![other[9].clone()], false),
        ("among the headers, another one held", at(9), all[..6].to_vec(), vec![other[3].clone()], false),
        ("another chain's headers", at(9), other[..6].to_vec(), Vec::new(), false),
        ("the anchor is below", at(12), all[1..6].to_vec(), Vec::new(), false),
    ] {
        let dir = directory(&halt_on(&block));
        let said = settle_by_the_bundle(dir.path(), &member(), Some(&anchor(headers)), &layer(&held)).await.expect("written").expect("a halt");
        assert_eq!((said.contains("is over"), standing(dir.path()) == Ok(None)), (over, over), "{what}: {said}");
        assert_eq!(dir.path().join(ENDED_FILE).exists(), over, "{what}");
    }
    let dir = directory(&halt_on(&at(3)));
    let nothing = settle_by_the_bundle(dir.path(), &member(), None, &layer(&all)).await.expect("nothing to write").expect("a halt");
    assert!(nothing.contains("nothing is signed") && standing(dir.path()) != Ok(None), "{nothing}");
    let empty = tempfile::tempdir().expect("a dir");
    assert_eq!(settle_by_the_bundle(empty.path(), &member(), Some(&anchor(all)), &layer(&[])).await.expect("nothing to write"), None);
}

/// A certificate whose block is not the first of the headers names no height.
#[tokio::test]
async fn an_anchor_without_its_own_header_ends_nothing() {
    let all = chain(1, 12, 0);
    let halt = halt_on(&all[5]);
    let (mut top, headers) = anchor(all);
    halt.covered(&member(), &top, &headers, &layer(&[])).await.expect("the anchor's own");
    halt.covered(&member(), &top, &[], &layer(&[])).await.expect_err("no headers");
    top.block_hash = B256::repeat_byte(9);
    halt.covered(&member(), &top, &headers, &layer(&[])).await.expect_err("another block");
}

/// Without a commit certificate that names the block itself the bundle ends nothing,
/// though its headers go through the block, and what is missing is said.
#[tokio::test]
async fn a_bundle_ends_nothing_without_the_blocks_own_certificate() {
    let all = chain(1, 12, 0);
    let (block, below) = (all[5].0, all[6].0);
    for (own, says) in [
        (None, "no commit certificate of that block itself"),
        (Some(qc(50, block, Domain::Prepare)), "no commit certificate"),
        (Some(qc(50, below, Domain::Commit)), "names block"),
        (Some(QuorumCertificate { view: 51, ..qc(50, block, Domain::Commit) }), "the block's own certificate"),
    ] {
        let dir = directory(&TakenHalt { qc: own, ..halt_on(&all[5]) });
        let said = settle_by_the_bundle(dir.path(), &member(), Some(&anchor(all.clone())), &layer(&all)).await.expect("nothing to write");
        assert!(said.is_some_and(|said| said.contains(says) && said.contains("nothing is signed")), "{says}");
        assert!(matches!(standing(dir.path()), Ok(Some(_))), "{says}");
    }
}
