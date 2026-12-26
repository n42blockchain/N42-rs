// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use alloy_primitives::hex;

fn hashes(n: usize) -> Vec<B256> {
    (0..n as u64).map(|i| keccak256(i.to_be_bytes())).collect()
}

/// The RLP of runs that `from_sizes` would never make.
fn raw(runs: &[(u64, u64)]) -> Vec<u8> {
    FrameLayout { runs: runs.iter().map(|&(count, size)| FrameRun { count, size }).collect() }.encode()
}

fn refused(bytes: &[u8], txs: usize) -> FrameLayoutError {
    FrameLayout::decode(bytes, txs).expect_err("refused")
}

#[test]
fn block_1605_is_three_runs() {
    let sizes = std::iter::repeat_n(500, 188).chain([400]).chain(std::iter::repeat_n(500, 463));
    let layout = FrameLayout::from_sizes(sizes).expect("within the limits");
    let runs: Vec<(u64, u64)> = layout.runs().iter().map(|run| (run.count, run.size)).collect();
    assert_eq!(runs, [(188, 500), (1, 400), (463, 500)]);
    let bytes = layout.encode();
    assert_eq!(bytes, hex!("d2c581bc8201f4c401820190c68201cf8201f4"));
    assert_eq!(FrameLayout::decode(&bytes, 325_900), Ok(layout.clone()));
    assert_eq!(layout.sizes().len(), 652);
}

#[test]
fn refusal_1_not_canonical_or_bytes_behind() {
    // [[1, 3]] is c3 c2 01 03.
    assert!(FrameLayout::decode(&hex!("c3c20103"), 3).is_ok());
    for bad in [
        &hex!("")[..],
        &hex!("c3c2010300"),   // a byte behind the list
        &hex!("c4c3010304"),   // a third field
        &hex!("c2c101"),       // one field
        &hex!("c4c3810103"),   // 1 written in two bytes
        &hex!("c5c401820003"), // a leading zero
        &hex!("c3820103"),     // the run is a string
        &hex!("83c20103"),     // the layout is a string
        &hex!("f803c20103"),   // the long form of a short length
        &hex!("c4c20103"),     // longer than the bytes
        &hex!("cccb8901000000000000000003"), // a count of nine bytes
    ] {
        assert_eq!(refused(bad, 3), FrameLayoutError::Rlp, "{}", hex::encode(bad));
    }
}

#[test]
fn refusal_2_zero_count_or_size() {
    assert_eq!(refused(&raw(&[(0, 5)]), 0), FrameLayoutError::Zero);
    assert_eq!(refused(&raw(&[(5, 0)]), 0), FrameLayoutError::Zero);
    assert_eq!(FrameLayout::from_sizes([3, 0]), Err(FrameLayoutError::Zero));
}

#[test]
fn refusal_3_a_frame_over_the_limit() {
    assert!(FrameLayout::decode(&raw(&[(1, 10_000)]), 10_000).is_ok());
    assert_eq!(refused(&raw(&[(1, 10_001)]), 10_001), FrameLayoutError::FrameTooLarge);
    assert_eq!(FrameLayout::from_sizes([10_001]), Err(FrameLayoutError::FrameTooLarge));
}

#[test]
fn refusal_4_neighbouring_runs_of_one_size() {
    assert_eq!(refused(&raw(&[(1, 5), (2, 5)]), 15), FrameLayoutError::RunsNotMerged);
    assert!(FrameLayout::decode(&raw(&[(1, 5), (1, 4), (1, 5)]), 14).is_ok());
}

#[test]
fn refusal_5_too_many_runs_or_frames() {
    let alternating = |n: u64| (0..n).map(|k| (1, 1 + k % 2)).collect::<Vec<_>>();
    let txs = |n: u64| (0..n).map(|k| 1 + k as usize % 2).sum::<usize>();
    assert!(FrameLayout::decode(&raw(&alternating(4_096)), txs(4_096)).is_ok());
    assert_eq!(refused(&raw(&alternating(4_097)), txs(4_097)), FrameLayoutError::TooManyRuns);
    assert_eq!(FrameLayout::from_sizes((0..4_097).map(|k| 1 + k % 2)), Err(FrameLayoutError::TooManyRuns));
    // The runs are counted first: what is in them does not matter yet.
    assert_eq!(refused(&raw(&vec![(0, 0); 4_097]), 0), FrameLayoutError::TooManyRuns);
    assert!(FrameLayout::decode(&raw(&[(65_536, 1)]), 65_536).is_ok());
    assert_eq!(refused(&raw(&[(65_537, 1)]), 65_537), FrameLayoutError::TooManyFrames);
    assert_eq!(refused(&raw(&[(65_536, 1), (1, 2)]), 65_538), FrameLayoutError::TooManyFrames);
    assert_eq!(FrameLayout::from_sizes(std::iter::repeat_n(1, 65_537)), Err(FrameLayoutError::TooManyFrames));
}

#[test]
fn refusal_6_the_frames_are_not_the_body() {
    let bytes = raw(&[(2, 5), (1, 3)]);
    assert!(FrameLayout::decode(&bytes, 13).is_ok());
    for txs in [0, 9, 10, 12, 14] {
        assert_eq!(refused(&bytes, txs), FrameLayoutError::Coverage, "{txs}");
    }
    // Products past 64 bits are refused before they are made.
    assert_eq!(refused(&raw(&[(u64::MAX, 10_000)]), 5), FrameLayoutError::TooManyFrames);
    assert_eq!(refused(&raw(&[(1 << 61, 8)]), 0), FrameLayoutError::TooManyFrames);
}

#[test]
fn refusal_7_the_root_is_not_the_headers() {
    let body = hashes(13);
    let layout = FrameLayout::from_sizes([5, 5, 3]).expect("within the limits");
    let root = layout.root_over(&body).expect("covers");
    assert_eq!(FrameLayout::check_body(&layout.encode(), &body, root), Ok(layout.clone()));
    let mut other = body.clone();
    other[7].0[0] ^= 1;
    assert_eq!(FrameLayout::check_body(&layout.encode(), &other, root), Err(FrameLayoutError::Root));
    other = body.clone();
    other.swap(2, 3);
    assert_eq!(FrameLayout::check_body(&layout.encode(), &other, root), Err(FrameLayoutError::Root));
    // Another cut of the same body, and the two older rules.
    let moved = FrameLayout::from_sizes([5, 4, 4]).expect("within the limits");
    assert_eq!(FrameLayout::check_body(&moved.encode(), &body, root), Err(FrameLayoutError::Root));
    let bare = crate::frame_tree_root_of(&body, &[5, 5, 3]).expect("covers");
    assert_eq!(FrameLayout::check_body(&layout.encode(), &body, bare), Err(FrameLayoutError::Root));
}

#[test]
fn an_empty_block_keeps_ethereums_root() {
    let empty = FrameLayout::from_sizes([]).expect("empty");
    assert_eq!(empty.encode(), [0xc0]);
    assert_eq!(FrameLayout::check_body(&[0xc0], &[], alloy_consensus::EMPTY_ROOT_HASH), Ok(empty));
    assert_eq!(refused(&[0xc0], 1), FrameLayoutError::Coverage);
}

/// The bare tree gives both bodies one root; the layout tells them apart, so
/// no check for equal hashes is needed.
#[test]
fn a_repeated_last_transaction_changes_the_committed_root() {
    let h = hashes(3);
    let (three, four) = ([h[0], h[1], h[2]], [h[0], h[1], h[2], h[2]]);
    assert_eq!(crate::frame_root(&three), crate::frame_root(&four));
    let root = |body: &[B256]| FrameLayout::from_sizes([body.len()]).and_then(|layout| layout.root_over(body));
    assert_ne!(root(&three), root(&four));
    // The same one level up: a repeated last frame.
    let of = |body: &[B256], n: usize| FrameLayout::from_sizes(vec![1; n]).and_then(|layout| layout.root_over(body));
    assert_ne!(of(&three, 3), of(&four, 4));
}

#[test]
fn a_body_without_frames_is_cut_at_the_maximum() {
    for (txs, runs) in [
        (1, vec![(1, 1)]),
        (10_000, vec![(1, 10_000)]),
        (25_000, vec![(2, 10_000), (1, 5_000)]),
        (0, vec![]),
    ] {
        let layout = FrameLayout::cut(txs).expect("within the limits");
        assert_eq!(layout.encode(), raw(&runs));
        assert_eq!(layout.sizes().iter().sum::<usize>(), txs);
    }
}

#[test]
fn random_layouts_round_trip() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    for _ in 0..500 {
        let mut sizes = Vec::new();
        for _ in 0..next(12) {
            let most = [3, 200, 10_000][next(3) as usize];
            let size = 1 + next(most) as usize;
            sizes.extend(std::iter::repeat_n(size, 1 + next(300) as usize));
        }
        let layout = FrameLayout::from_sizes(sizes.iter().copied()).expect("within the limits");
        assert_eq!(layout.sizes(), sizes);
        let bytes = layout.encode();
        let txs: usize = sizes.iter().sum();
        assert_eq!(FrameLayout::decode(&bytes, txs), Ok(layout));
        assert_eq!(refused(&bytes, txs + 1), FrameLayoutError::Coverage);
    }
}

#[test]
fn a_proof_holds_for_every_transaction_and_for_nothing_else() {
    for sizes in [vec![1], vec![5, 5, 3], vec![1, 2, 3, 4, 5, 6, 7], vec![4; 4], vec![3; 5]] {
        let layout = FrameLayout::from_sizes(sizes.iter().copied()).expect("within the limits");
        let body = hashes(sizes.iter().sum());
        let root = layout.root_over(&body).expect("covers");
        for index in 0..body.len() {
            let proof = FrameTxProof::new(&layout, &body, index).expect("in the block");
            assert_eq!(proof.verify(root), Ok(()), "{sizes:?} {index}");
            let mut bad = proof.clone();
            bad.tx_hash.0[31] ^= 1;
            assert_eq!(bad.verify(root), Err(FrameLayoutError::Root));
            let mut longer = proof.clone();
            longer.in_frame.push(B256::ZERO);
            assert_eq!(longer.verify(root), Err(FrameLayoutError::Proof));
            let mut longer = proof.clone();
            longer.in_block.push(B256::ZERO);
            assert_eq!(longer.verify(root), Err(FrameLayoutError::Proof));
        }
        let mut outside = FrameTxProof::new(&layout, &body, 0).expect("in the block");
        outside.index = body.len() as u64;
        assert_eq!(outside.verify(root), Err(FrameLayoutError::Proof));
    }
}

/// An inner node with the path above it reaches the top just as its leaf
/// does; only the path's length, taken from the layout, gives it away.
#[test]
fn an_inner_node_is_not_a_transaction() {
    let layout = FrameLayout::from_sizes([4, 4]).expect("within the limits");
    let body = hashes(8);
    let root = layout.root_over(&body).expect("covers");
    let leaf = FrameTxProof::new(&layout, &body, 0).expect("in the block");
    let inner = FrameTxProof {
        tx_hash: keccak256([body[0], body[1]].concat()),
        in_frame: leaf.in_frame[1..].to_vec(),
        ..leaf.clone()
    };
    let node = keccak256([inner.tx_hash, inner.in_frame[0]].concat());
    assert_eq!(node, crate::frame_root(&body[..4]), "the shorter path does reach the frame's root");
    assert_eq!(inner.verify(root), Err(FrameLayoutError::Proof));
    // A whole frame's root offered as a transaction.
    let frame = FrameTxProof { tx_hash: node, in_frame: Vec::new(), ..leaf };
    assert_eq!(frame.verify(root), Err(FrameLayoutError::Proof));
}

/// `testdata/frame_layout_vectors.json`, written by the Python beside it with
/// no code shared with this crate.
#[test]
fn the_vectors_hold() {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../testdata/frame_layout_vectors.json")).expect("the vector file parses");
    let bytes = |value: &serde_json::Value| hex::decode(value.as_str().expect("hex")).expect("hex");
    let word = |value: &serde_json::Value| B256::from_slice(&bytes(value));
    let body = |case: &serde_json::Value| -> Vec<B256> {
        case["tx_hashes"].as_array().expect("hashes").iter().map(word).collect()
    };
    let accepted = file["accepted"].as_array().expect("accepted");
    let refused = file["refused"].as_array().expect("refused");
    assert!(accepted.len() >= 8 && refused.len() >= 10);
    for case in accepted {
        let (name, body, rlp) = (&case["name"], body(case), bytes(&case["layout_rlp"]));
        let layout = FrameLayout::check_body(&rlp, &body, word(&case["root"])).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(layout.encode(), rlp, "{name}");
        let runs: Vec<[u64; 2]> = layout.runs().iter().map(|run| [run.count, run.size]).collect();
        assert_eq!(serde_json::json!(runs), case["layout"], "{name}");
        if !body.is_empty() {
            assert_eq!(crate::frame_tree_root_of(&body, &layout.sizes()), Some(word(&case["top"])), "{name}");
        }
    }
    for case in refused {
        let name = &case["name"];
        // A case of the layout's limits alone names only how many
        // transactions the body has.
        let err = match case.get("tx_hashes") {
            Some(_) => FrameLayout::check_body(&bytes(&case["layout_rlp"]), &body(case), word(&case["root"])),
            None => FrameLayout::decode(&bytes(&case["layout_rlp"]), case["tx_count"].as_u64().expect("count") as usize),
        }
        .expect_err("a refused case");
        assert_eq!(err.code(), case["reason"].as_str().expect("reason"), "{name}");
    }
}
