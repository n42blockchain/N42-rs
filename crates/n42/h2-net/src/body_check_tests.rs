// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The verdict on block bodies, and the bounds of the queue they wait in.

use alloy_primitives::{Address, U256};
use n42_h2_consensus::{HeaderExtra, N42Header, ProposerSchedule, ValidatorInfo};
use n42_h2_primitives::bls::BlsSecretKey;

use super::*;

/// The gas limit of chain 94: 2,500 of the cheapest transactions.
const GAS_LIMIT: u64 = 30_000_000;
const TIME: u64 = 1_700_000_000;
const PROFILE: HeaderProfile = HeaderProfile::Gov5H2;

fn keys() -> Vec<BlsSecretKey> {
    (1..=4u8).map(|n| BlsSecretKey::from_bytes(&[n; 32]).expect("a key")).collect()
}

pub(crate) fn rules() -> HeaderRules {
    let validators = keys()
        .iter()
        .enumerate()
        .map(|(i, key)| ValidatorInfo {
            address: Address::with_last_byte(i as u8 + 1),
            bls_public_key: key.public_key(),
            p2p_peer_id: None,
        })
        .collect();
    let schedule = ProposerSchedule { validators, leader_tenure: 1 };
    HeaderRules::profile1(GAS_LIMIT, n42_h2_consensus::PROFILE1_MAX_BLOCK_BYTES, Some(schedule))
}

/// The header of a block of `view` over `txs`, sealed by member `signer`.
fn header(view: u64, gas_limit: u64, txs: &[Bytes], signer: usize) -> N42Header {
    let mut header = N42Header::from(alloy_consensus::Header {
        parent_hash: B256::repeat_byte(1),
        number: 7,
        beneficiary: Address::with_last_byte((view % 4) as u8 + 1),
        gas_limit,
        timestamp: TIME,
        base_fee_per_gas: Some(7),
        ommers_hash: B256::ZERO,
        transactions_root: alloy_consensus::proofs::ordered_trie_root_encoded(txs),
        withdrawals_root: Some(n42_h2_consensus::GOV5_NIL_HASH),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::repeat_byte(2)),
        requests_hash: Some(n42_h2_consensus::PROFILE1_REQUESTS_HASH),
        extra_data: HeaderExtra::for_view(view).encode(),
        ..Default::default()
    });
    header.slot_number = Some(7);
    header.mobile_registry_root = Some(B256::ZERO);
    n42_h2_consensus::seal_header(&mut header, &keys()[signer]).expect("sealed");
    header
}

fn leader(view: u64) -> usize {
    (view % 4) as usize
}

fn body(header: &N42Header, txs: &[Bytes]) -> Bytes {
    crate::encode_block_rlp_raw(header, txs, &[], None).into()
}

fn txs(count: usize) -> Vec<Bytes> {
    vec![Bytes::from_static(&[0x01]); count]
}

fn judge(rlp: &Bytes) -> BodyVerdict {
    judge_body(rlp.clone(), None, PROFILE, &rules(), &KnownBodies::default())
}

fn is_good(verdict: &BodyVerdict) -> bool {
    matches!(verdict, BodyVerdict::Good(_))
}

/// Refused with nothing said of a block: the header is not genuine.
fn header_refused(verdict: &BodyVerdict) -> bool {
    matches!(verdict, BodyVerdict::Refused { block_hash: None, .. })
}

fn body_refused(verdict: &BodyVerdict, block: B256) -> bool {
    matches!(verdict, BodyVerdict::Refused { block_hash: Some(hash), .. } if *hash == block)
}

/// The chain's fullest block of the smallest transactions passes; one more
/// transaction is refused, as an error of the body.
#[test]
fn a_block_at_the_chains_limit_passes_and_one_above_it_does_not() {
    let most = (GAS_LIMIT / 12_000) as usize;
    let full = header(5, GAS_LIMIT, &txs(most), leader(5));
    let BodyVerdict::Good(checked) = judge(&body(&full, &txs(most))) else { panic!("a full block is good") };
    assert_eq!((checked.block.transactions.len(), checked.block.block_hash), (most, full.hash_slow()));
    let over = header(5, GAS_LIMIT, &txs(most + 1), leader(5));
    assert!(body_refused(&judge(&body(&over, &txs(most + 1))), over.hash_slow()));
}

#[test]
fn a_header_with_another_gas_limit_is_refused_even_when_sealed() {
    for gas_limit in [GAS_LIMIT + 1, GAS_LIMIT - 1, u64::MAX] {
        let header = header(5, gas_limit, &txs(1), leader(5));
        assert!(header_refused(&judge(&body(&header, &txs(1)))));
    }
}

#[test]
fn only_the_leader_of_the_headers_own_view_seals_it() {
    let foreign = header(5, GAS_LIMIT, &txs(1), leader(6));
    assert!(header_refused(&judge(&body(&foreign, &txs(1)))));
}

/// The verdict does not depend on the view this node is in: a block proposed
/// again later, header and seal unchanged, is good again.
#[test]
fn a_block_proposed_again_is_judged_as_the_first_time() {
    let rlp = body(&header(5, GAS_LIMIT, &txs(1), leader(5)), &txs(1));
    let good = KnownBodies::default();
    for _ in 0..2 {
        assert!(is_good(&judge_body(rlp.clone(), None, PROFILE, &rules(), &good)));
    }
    assert!(is_good(&judge(&rlp)), "nor on having seen it");
}

#[test]
fn without_a_known_proposer_nothing_is_said() {
    let rlp = body(&header(5, GAS_LIMIT, &txs(1), leader(5)), &txs(1));
    let mut unknown = rules();
    unknown.proposers = None;
    let verdict = judge_body(rlp.clone(), None, PROFILE, &unknown, &KnownBodies::default());
    assert!(matches!(verdict, BodyVerdict::Unjudged(_, back) if back == rlp));
}

/// A genuine header with another body, before and after the good one.
#[test]
fn another_body_under_a_genuine_header_is_an_error_of_the_body() {
    let header = header(5, GAS_LIMIT, &txs(2), leader(5));
    let hash = header.hash_slow();
    let right = body(&header, &txs(2));
    let paid: Bytes =
        crate::encode_block_rlp_raw(&header, &txs(2), &[(Address::repeat_byte(9), U256::from(1_000_000_000u64))], None).into();
    let good = KnownBodies::default();
    let judge = |rlp: &Bytes| judge_body(rlp.clone(), Some(hash), PROFILE, &rules(), &good);
    let wrong = [body(&header, &txs(1)), body(&header, &[]), paid];
    assert!(wrong.iter().all(|rlp| body_refused(&judge(rlp), hash)));
    assert!(is_good(&judge(&right)), "the wrong ones left nothing behind");
    assert!(wrong.iter().all(|rlp| body_refused(&judge(rlp), hash)));
    assert!(is_good(&judge(&right)));
}

#[test]
fn an_answer_with_another_block_is_refused() {
    let rlp = body(&header(5, GAS_LIMIT, &txs(1), leader(5)), &txs(1));
    let verdict = judge_body(rlp, Some(B256::repeat_byte(3)), PROFILE, &rules(), &KnownBodies::default());
    assert!(header_refused(&verdict));
}

#[test]
fn a_gossiped_body_is_bounded_and_waits_for_its_time() {
    let good = KnownBodies::default();
    let rlp = body(&header(5, GAS_LIMIT, &txs(1), leader(5)), &txs(1));
    let data = crate::compress_block_rlp(&rlp).expect("snappy");
    let at = |now| judge_gossiped(&data, PROFILE, &rules(), &good, now);
    assert!(matches!(at(TIME - 3), BodyVerdict::TooEarly(hash) if hash == of_view(5).0));
    assert!(is_good(&at(TIME - 2)));
    let mut small = rules();
    small.max_block_bytes = rlp.len() as u64 - 1;
    assert!(header_refused(&judge_gossiped(&data, PROFILE, &small, &KnownBodies::default(), TIME)));
}

fn push() -> Origin {
    Origin::Push { fork_digest: [0; 4] }
}

async fn verdicts(checks: &mut BodyChecks, count: usize) -> Vec<Judged> {
    let mut all = Vec::new();
    for _ in 0..count {
        all.push(tokio::time::timeout(std::time::Duration::from_secs(60), checks.next()).await.expect("judged"));
    }
    all
}

/// A peer has its share of pushes and no more; another peer, and an answer
/// this node asked for, are taken beside it, and the share comes back.
#[tokio::test]
async fn a_peer_has_its_share_of_pushes_and_answers_are_always_taken() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let (busy, other) = (PeerId::random(), PeerId::random());
    let rlp = body(&header(5, GAS_LIMIT, &txs(1), leader(5)), &txs(1));
    for _ in 0..PUSHES_PER_PEER {
        assert!(checks.take(busy, push(), rlp.clone()).is_ok());
    }
    assert!(checks.take(busy, push(), rlp.clone()).is_err());
    let answer = Origin::Fetched { hash: B256::repeat_byte(3), fork_digest: [0; 4] };
    assert!(checks.take(busy, answer, rlp.clone()).is_ok());
    assert!(checks.take(other, push(), rlp.clone()).is_ok());
    assert!(checks.running <= RUNNING_MAX);
    let good = verdicts(&mut checks, PUSHES_PER_PEER + 2).await.iter().filter(|judged| is_good(&judged.verdict)).count();
    assert_eq!(good, PUSHES_PER_PEER + 1, "all but the answer with another block");
    assert_eq!((checks.running, checks.bytes, checks.waiting.len(), checks.load.len()), (0, 0, 0, 0));
    assert!(checks.take(busy, push(), rlp).is_ok());
}

/// A body is under way from its arrival until its verdict is taken, wherever it
/// waits, or until it is forgotten. One that came after a mark is not before it.
#[tokio::test]
async fn a_body_is_under_way_until_its_verdict_is_taken() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let here = checks.under_way();
    let rlp = body(&header(5, GAS_LIMIT, &txs(1), leader(5)), &txs(1));
    assert!(!here.before(here.mark()));
    let peer = PeerId::random();
    for _ in 0..PUSHES_PER_PEER {
        assert!(checks.take(peer, push(), rlp.clone()).is_ok());
    }
    let mark = here.mark();
    assert!(checks.take(peer, push(), rlp.clone()).is_err(), "one that gives way has no place");
    assert_eq!(here.mark(), mark);
    let hash = B256::repeat_byte(3);
    let asked = PeerId::random();
    for n in [4, 5, 3] {
        let origin = Origin::Fetched { hash: B256::repeat_byte(n), fork_digest: [0; 4] };
        assert!(checks.take(asked, origin, rlp.clone()).is_ok());
    }
    // One peer's third is not started before a verdict is taken.
    let with_it = here.mark();
    let one_less = checks.waiting.len() - 1;
    checks.forget_answers(&hash);
    assert_eq!(checks.waiting.len(), one_less);
    for left in (0..PUSHES_PER_PEER + 2).rev() {
        assert!(here.before(with_it));
        verdicts(&mut checks, 1).await;
        assert_eq!(here.before(with_it), left > 0);
    }
    assert!(checks.take(peer, push(), rlp).is_ok());
    assert!(!here.before(mark) && here.before(here.mark()));
}

/// The header of [`header`] with `salt` in it, sealed by member `signer`.
fn salted(salt: u64, signer: usize) -> N42Header {
    let mut salted = header(5, GAS_LIMIT, &txs(1), signer);
    salted.state_root = B256::from(U256::from(salt));
    n42_h2_consensus::seal_header(&mut salted, &keys()[signer]).expect("sealed");
    salted
}

fn gossiped(rlp: &Bytes) -> Bytes {
    crate::compress_block_rlp(rlp).expect("snappy").into()
}

fn topic(n: u64) -> Origin {
    Origin::Topic { from: None, id: gossipsub::MessageId::from(n.to_be_bytes().to_vec()) }
}

/// A peer has its share of the topic's blocks here. Its next one gives way and
/// leaves its hash; another peer's is taken and does not wait for them, and
/// the answer by hash is taken from the same peer.
#[tokio::test]
async fn a_full_share_holds_up_blocks_of_its_own_peer_only() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let (one, other) = (PeerId::random(), PeerId::random());
    for n in 0..GOSSIPED_PER_PEER as u64 {
        assert!(checks.take(one, topic(n), gossiped(&body(&salted(n, leader(6)), &txs(1)))).is_ok());
    }
    let good = salted(1, leader(5));
    let rlp = body(&good, &txs(1));
    let dropped = checks.take(one, topic(100), gossiped(&rlp)).expect_err("beyond the bound");
    assert!(
        matches!(dropped, NotTaken::LetGo { origin, block_hash: Some(hash), .. } if origin.kind() == Kind::Topic && hash == good.hash_slow())
    );
    assert!(checks.take(other, topic(101), gossiped(&body(&salted(2, leader(5)), &txs(1)))).is_ok());
    let answer = Origin::Fetched { hash: good.hash_slow(), fork_digest: [0; 4] };
    assert!(checks.take(one, answer, rlp).is_ok(), "an answer is always taken");
    let all = verdicts(&mut checks, GOSSIPED_PER_PEER + 2).await;
    assert_eq!(all.iter().filter(|judged| is_good(&judged.verdict)).count(), 2);
    let at = |found: &dyn Fn(&Judged) -> bool| all.iter().position(found).expect("judged");
    assert!(at(&|judged| judged.peer == other) <= 3 * RUNNING_MAX);
    assert!(at(&|judged| matches!(judged.origin, Origin::Fetched { .. })) <= 3 * RUNNING_MAX);
}

/// What the header alone shows to be wrong has its verdict at once and takes
/// no place, on the topic and pushed.
#[tokio::test]
async fn a_header_wrong_at_first_sight_takes_no_place() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let mut elsewhere = salted(1, leader(5));
    elsewhere.beneficiary = Address::repeat_byte(9);
    for header in [header(5, GAS_LIMIT + 1, &txs(1), leader(5)), elsewhere] {
        let rlp = body(&header, &txs(1));
        for (origin, data) in [(topic(1), gossiped(&rlp)), (push(), rlp.clone())] {
            let not_taken = checks.take(PeerId::random(), origin, data).expect_err("wrong");
            assert!(matches!(not_taken, NotTaken::Wrong(judged) if header_refused(&judged.verdict)));
        }
    }
    assert_eq!((checks.waiting.len(), checks.running, checks.load.len()), (0, 0, 0));
}

/// The start of a compressed body is what the whole expands to, and shows the
/// header the whole has.
#[test]
fn the_start_of_a_body_shows_its_header() {
    let header = salted(1, leader(5));
    for count in [0, 1, 2_000, 40_000] {
        let rlp = body(&header, &txs(count));
        let data = gossiped(&rlp);
        for want in [1, 100, 5_000, usize::MAX] {
            let start = snappy_prefix(&data, want).expect("reads");
            assert!(rlp.starts_with(&start) && start.len() >= want.min(rlp.len()), "{count} {want}");
        }
        for (data, compressed) in [(&data, true), (&rlp, false)] {
            assert_eq!(peek_header(data, compressed).expect("a header"), (header.hash_slow(), header.clone()));
        }
    }
    assert!(peek_header(&[], true).is_none() && peek_header(&[0xf8], false).is_none());
    // A copy from before the start.
    assert!(snappy_prefix(&[4, 0x01, 0x01], 4).is_none());
}

/// A seal is checked once per header hash. The hash covers the seal: a copy
/// with a wrong one does not stand in the way of the genuine header.
#[test]
fn a_seal_is_checked_once_and_a_wrong_copy_does_not_bar_the_genuine_header() {
    let known = KnownBodies::default();
    let (wrong, right) = (salted(1, leader(6)), salted(1, leader(5)));
    assert_eq!(n42_h2_consensus::seal_hash(&wrong), n42_h2_consensus::seal_hash(&right));
    assert_ne!(wrong.hash_slow(), right.hash_slow());
    let judge = |header: &N42Header, txs: &[Bytes]| judge_body(body(header, txs), None, PROFILE, &rules(), &known);
    assert!(header_refused(&judge(&wrong, &txs(1))));
    assert!(body_refused(&judge(&right, &txs(2)), right.hash_slow()));
    // Both verdicts are there: nothing is checked again.
    assert!(known.seal(wrong.hash_slow(), || unreachable!()).is_err());
    assert!(known.seal(right.hash_slow(), || unreachable!()).is_ok());
    assert!(is_good(&judge(&right, &txs(1))));
    for n in 0..2 * SEALS_REMEMBERED as u64 {
        let _ = known.seal(B256::from(U256::from(n)), || Err(String::new()));
    }
    let seals = known.seals.lock().expect("not poisoned");
    assert_eq!((seals.0.len(), seals.1.len()), (SEALS_REMEMBERED, SEALS_REMEMBERED));
}

fn window(commit: u64, current: u64) -> ViewWindow {
    let window = ViewWindow::default();
    window.commit.raise(commit);
    window.current.raise(current);
    window
}

pub(crate) fn of_view(view: u64) -> (B256, Bytes) {
    let header = header(view, GAS_LIMIT, &txs(1), leader(view));
    (header.hash_slow(), body(&header, &txs(1)))
}

/// The topic takes a view from sixteen under the highest commit's to fifty
/// past this node's. Outside, the block takes no place; one ahead leaves its
/// hash. Pushes and answers know no window.
#[tokio::test]
async fn the_topic_takes_the_views_of_its_window_only() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(100, 110));
    let peer = PeerId::random();
    let mut taken = 0;
    for (view, place) in [
        (1, ViewPlace::Below),
        (83, ViewPlace::Below),
        (84, ViewPlace::Inside),
        (160, ViewPlace::Inside),
        (161, ViewPlace::Ahead),
        (u64::MAX - 1, ViewPlace::Ahead),
    ] {
        let (hash, rlp) = of_view(view);
        let on_topic = checks.take(peer, topic(view), gossiped(&rlp));
        match place {
            ViewPlace::Inside => assert!(on_topic.is_ok(), "{view}"),
            ViewPlace::Below => assert!(matches!(on_topic, Err(NotTaken::LetGo { block_hash: None, .. })), "{view}"),
            ViewPlace::Unknown | ViewPlace::Ahead => {
                assert!(matches!(on_topic, Err(NotTaken::LetGo { block_hash: Some(left), .. }) if left == hash), "{view}");
            }
        }
        taken += usize::from(place == ViewPlace::Inside);
        assert_eq!(checks.load.get(&peer).map_or(0, |load| load.topic), taken, "{view}");
        assert!(checks.take(PeerId::random(), push(), rlp.clone()).is_ok(), "{view}");
        assert!(checks.take(PeerId::random(), Origin::Fetched { hash, fork_digest: [0; 4] }, rlp).is_ok(), "{view}");
    }
    let all = verdicts(&mut checks, taken + 12).await;
    assert!(all.iter().all(|judged| is_good(&judged.verdict)));
}

/// Until the node's view is given, a gossiped block is ignored, takes no place
/// and leaves its hash, whatever its view; so no view is noted, and none given
/// up. Pushed and by hash it is taken. With the view given the topic brings it.
#[tokio::test]
async fn the_topic_takes_nothing_before_the_window_is_known() {
    let window = ViewWindow::default();
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window.clone());
    let peer = PeerId::random();
    // The commit alone does not open it.
    for commit in [0, 5] {
        window.commit.raise(commit);
        for view in [5, 1_000_000] {
            let (hash, rlp) = of_view(view);
            let on_topic = checks.take(peer, topic(view), gossiped(&rlp));
            assert!(matches!(on_topic, Err(NotTaken::LetGo { block_hash: Some(left), .. }) if left == hash), "{view}");
            assert_eq!(checks.pass_on(&hash, view), PassOn::Unknown);
            assert!(checks.load.is_empty());
            assert!(checks.take(peer, push(), rlp.clone()).is_ok());
            assert!(checks.take(peer, Origin::Fetched { hash, fork_digest: [0; 4] }, rlp).is_ok());
            assert!(verdicts(&mut checks, 2).await.iter().all(|judged| is_good(&judged.verdict)));
        }
    }
    assert_eq!((checks.passed.views.len(), checks.passed.floor), (0, 0));
    window.current.raise(5);
    let (hash, rlp) = of_view(5);
    assert_eq!(checks.pass_on(&hash, 5), PassOn::Yes);
    assert!(checks.take(peer, topic(9), gossiped(&rlp)).is_ok());
}

/// A node that is far behind comes into the window as its view rises.
#[test]
fn the_window_moves_with_the_node() {
    let window = ViewWindow::default();
    assert_eq!(window.place(5_000), ViewPlace::Unknown);
    window.current.raise(3);
    assert_eq!(window.place(2_003), ViewPlace::Ahead);
    window.current.raise(2_003);
    window.commit.raise(2_002);
    assert_eq!(window.place(2_003), ViewPlace::Inside);
    assert_eq!(window.place(2_002 - VIEWS_BELOW_COMMIT), ViewPlace::Inside);
    assert_eq!(window.place(2_001 - VIEWS_BELOW_COMMIT), ViewPlace::Below);
}

/// Raw snappy without copies, in literals of `piece` bytes: another encoding
/// of the same body.
fn in_literals(rlp: &[u8], piece: usize) -> Bytes {
    assert!((1..=60).contains(&piece));
    let mut out = Vec::new();
    let mut len = rlp.len();
    while len >= 0x80 {
        out.push(len as u8 | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    for part in rlp.chunks(piece) {
        out.push(((part.len() - 1) << 2) as u8);
        out.extend_from_slice(part);
    }
    out.into()
}

/// A block goes on once. Another encoding of it is judged like the first as
/// long as none was passed on, a wrong body before it changes nothing, and
/// after it no further one takes a place.
#[tokio::test]
async fn a_block_is_passed_on_once_whatever_its_encoding() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(4, 5));
    let peer = PeerId::random();
    let header = header(5, GAS_LIMIT, &txs(1), leader(5));
    let (hash, rlp) = (header.hash_slow(), body(&header, &txs(1)));
    assert!(checks.take(peer, topic(1), gossiped(&body(&header, &txs(2)))).is_ok());
    assert!(body_refused(&verdicts(&mut checks, 1).await[0].verdict, hash));
    for (n, data) in [(2, gossiped(&rlp)), (3, in_literals(&rlp, 60))] {
        assert!(checks.take(peer, topic(n), data).is_ok(), "none was passed on yet");
    }
    let all = verdicts(&mut checks, 2).await;
    assert!(all.iter().all(|judged| is_good(&judged.verdict)));
    assert_eq!([checks.pass_on(&hash, 5), checks.pass_on(&hash, 5)], [PassOn::Yes; 2], "it has not gone on yet");
    checks.passed_on(hash, 5);
    assert_eq!(checks.pass_on(&hash, 5), PassOn::Again);
    let again = checks.take(peer, topic(4), in_literals(&rlp, 59));
    assert!(matches!(again, Err(NotTaken::LetGo { block_hash: None, .. })));
    assert!(checks.take(peer, push(), rlp).is_ok(), "a push is taken all the same");
}

/// Two blocks of a header view go on, whatever came first. A third is ignored,
/// before its check and after it, and leaves its hash; it is taken pushed and
/// by hash. A wrong one uses up nothing.
#[tokio::test]
async fn two_blocks_of_a_view_are_passed_on_and_no_third() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(4, 5));
    let peer = PeerId::random();
    let blocks: Vec<_> = (0..3u8)
        .map(|n| {
            // Another state root, sealed anew.
            let mut header = header(5, GAS_LIMIT, &txs(1), leader(5));
            header.state_root = B256::repeat_byte(n);
            n42_h2_consensus::seal_header(&mut header, &keys()[leader(5)]).expect("seal");
            (header.hash_slow(), header.clone(), body(&header, &txs(1)))
        })
        .collect();
    // The third's body is another one's: nothing is counted for it.
    assert!(checks.take(peer, topic(1), gossiped(&body(&blocks[2].1, &txs(2)))).is_ok());
    assert!(body_refused(&verdicts(&mut checks, 1).await[0].verdict, blocks[2].0));
    for (n, (_, _, rlp)) in blocks.iter().enumerate() {
        assert!(checks.take(peer, topic(2 + n as u64), gossiped(rlp)).is_ok(), "none was passed on yet");
    }
    assert!(verdicts(&mut checks, 3).await.iter().all(|judged| is_good(&judged.verdict)));
    for (hash, _, _) in &blocks[..2] {
        assert_eq!(checks.pass_on(hash, 5), PassOn::Yes);
        checks.passed_on(*hash, 5);
    }
    let (third, _, rlp) = &blocks[2];
    assert_eq!(checks.pass_on(third, 5), PassOn::Further);
    assert_eq!(checks.pass_on(&blocks[0].0, 5), PassOn::Again);
    assert!(!checks.passed.views[&5].told);
    let again = checks.take(peer, topic(9), gossiped(rlp));
    assert!(matches!(again, Err(NotTaken::LetGo { block_hash: Some(hash), .. }) if hash == *third));
    assert!(checks.passed.views[&5].told, "said once");
    assert!(checks.load.is_empty(), "it took no place");
    assert!(checks.take(peer, push(), rlp.clone()).is_ok());
    assert!(checks.take(peer, Origin::Fetched { hash: *third, fork_digest: [0; 4] }, rlp.clone()).is_ok());
    assert!(verdicts(&mut checks, 2).await.iter().all(|judged| is_good(&judged.verdict)));
}

/// Without a commit the window grows by a view a view. What went on is known
/// for the highest views; one that had to be forgotten passes nothing on, new
/// or old, though the window still has it. With a commit those under it go.
#[test]
fn a_forgotten_view_passes_nothing_on() {
    let window = window(100, 101);
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window.clone());
    let hash = |view: u64, n: u64| B256::from(U256::from(2 * view + n));
    let last = 100 + 2 * VIEWS_REMEMBERED as u64;
    for view in 100..=last {
        window.current.raise(view);
        for n in 0..2 {
            assert_eq!(checks.pass_on(&hash(view, n), view), PassOn::Yes);
            checks.passed_on(hash(view, n), view);
        }
    }
    assert_eq!(checks.passed.views.len(), VIEWS_REMEMBERED);
    let lowest = last + 1 - VIEWS_REMEMBERED as u64;
    assert_eq!(window.place(lowest - 1), ViewPlace::Inside);
    for n in [0, 1, 7] {
        assert_eq!(checks.pass_on(&hash(lowest - 1, n), lowest - 1), PassOn::Forgotten);
    }
    assert_eq!(checks.pass_on(&hash(lowest, 0), lowest), PassOn::Again);
    assert_eq!(checks.pass_on(&B256::repeat_byte(9), lowest), PassOn::Further);
    assert_eq!(checks.pass_on(&B256::repeat_byte(9), last + 1), PassOn::Yes);

    window.commit.raise(last);
    checks.passed_on(B256::repeat_byte(9), last + 1);
    let kept: Vec<_> = checks.passed.views.keys().copied().collect();
    assert_eq!(kept, (last - VIEWS_BELOW_COMMIT..=last + 1).collect::<Vec<_>>());
}

/// Answers have a bound in bytes of their own: past the first one, only the
/// first answer for a hash is taken, and past the second none; one waits per
/// peer and hash. What they hold comes back.
#[tokio::test]
async fn answers_by_hash_are_bounded_beside_the_rest() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let large = Bytes::from(vec![0u8; ANSWER_BYTES / 2]);
    let answer = |n: u8| Origin::Fetched { hash: B256::repeat_byte(n), fork_digest: [0; 4] };
    let peers: Vec<_> = (0..RUNNING_MAX + 2).map(|_| PeerId::random()).collect();
    // The places to run are taken, so the next ones wait.
    for peer in &peers[..RUNNING_MAX] {
        assert!(checks.take(*peer, answer(9), Bytes::from_static(&[0])).is_ok());
    }
    let one = peers[RUNNING_MAX];
    assert!(checks.take(one, answer(1), Bytes::from_static(&[0])).is_ok());
    let twice = checks.take(one, answer(1), Bytes::from_static(&[0]));
    assert!(matches!(twice, Err(NotTaken::LetGo { block_hash: None, .. })), "one waits already");
    checks.forget_answers(&B256::repeat_byte(1));
    assert_eq!((checks.answer_bytes, checks.waiting.len()), (RUNNING_MAX, 0));
    verdicts(&mut checks, RUNNING_MAX).await;

    assert!(checks.take(peers[0], answer(1), large.clone()).is_ok());
    assert!(checks.take(peers[1], answer(1), large.clone()).is_ok());
    let third = checks.take(peers[2], answer(1), large.clone());
    assert!(matches!(third, Err(NotTaken::LetGo { block_hash: None, .. })), "others of the hash are here");
    assert!(checks.take(peers[2], answer(2), large.clone()).is_ok(), "the first of its hash");
    let past = checks.take(peers[3], answer(3), large.clone());
    assert!(matches!(past, Err(NotTaken::LetGo { block_hash: Some(hash), .. }) if hash == B256::repeat_byte(3)));
    assert_eq!(checks.answer_bytes, FIRST_ANSWER_BYTES);
    // Blocks nobody asked for have their own room.
    assert!(checks.take(peers[0], topic(1), gossiped(&of_view(5).1)).is_ok());
    verdicts(&mut checks, 4).await;
    assert_eq!((checks.answer_bytes, checks.answers.len(), checks.bytes, checks.load.len()), (0, 0, 0, 0));
}

/// Answers a peer owes do not count as blocks it passed on.
#[tokio::test]
async fn answers_take_none_of_a_peers_places_for_blocks() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let peer = PeerId::random();
    for n in 0..GOSSIPED_PER_PEER as u64 {
        let origin = Origin::Fetched { hash: B256::from(U256::from(n)), fork_digest: [0; 4] };
        assert!(checks.take(peer, origin, Bytes::from_static(&[0])).is_ok());
    }
    assert!(checks.take(peer, topic(1), gossiped(&of_view(5).1)).is_ok());
}

/// With the bytes of bodies nobody asked for used up, a peer that has none
/// here still brings a block of an honest size, and no larger one. A gossiped
/// body counts with what it expands to.
#[tokio::test]
async fn a_peers_first_block_is_taken_past_the_bytes_all_share() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let room = checks.room;
    let large = Bytes::from(vec![0u8; room.all.div_ceil(3)]);
    for part in [large.len(), large.len(), room.all - 2 * large.len()] {
        assert!(checks.take(PeerId::random(), push(), large.slice(..part)).is_ok());
    }
    assert_eq!(checks.bytes, room.all);
    let leader = PeerId::random();
    assert!(checks.take(leader, push(), large.slice(..room.first + 1)).is_err());
    let rlp = of_view(5).1;
    let data = gossiped(&rlp);
    assert!(checks.take(leader, topic(1), data.clone()).is_ok());
    assert_eq!(checks.bytes, room.all + data.len() + rlp.len());
    assert!(checks.take(leader, push(), rlp).is_err(), "its second");
}

/// At 15M gas the room is the least there is; at 480M a peer's largest block,
/// by the topic too, is taken with two others at their bound, and three pushes
/// of 26 MB of one leader wait side by side.
#[tokio::test]
async fn the_room_for_bodies_grows_with_the_chains_gas_limit() {
    let of = |gas_limit| {
        let rules = HeaderRules { gas_limit, ..rules() };
        BodyChecks::new(Arc::new(rules), PROFILE).with_window(window(0, 5))
    };
    let least = Room { all: 192 << 20, peer: 128 << 20, first: 8 << 20 };
    assert_eq!(of(15_000_000).room, least);
    for gas_limit in [30_000_000, 60_000_000, 480_000_000, 1_000_000_000] {
        let Room { all, peer, first } = of(gas_limit).room;
        assert!(first > least.first && peer >= least.peer.max(2 * first) && all > 2 * peer, "{gas_limit}");
    }

    let mut checks = of(480_000_000);
    let room = checks.room;
    assert_eq!(room.first, 2 * (64 << 20));
    let half = Bytes::from(vec![0u8; room.peer / 2]);
    for peer in [PeerId::random(), PeerId::random()] {
        for _ in 0..2 {
            assert!(checks.take(peer, push(), half.clone()).is_ok());
        }
        assert!(checks.take(peer, push(), half.slice(..1)).is_err(), "past its share");
    }
    let leader = PeerId::random();
    for n in 0..3 {
        assert!(checks.take(leader, push(), half.slice(..26_000_000)).is_ok(), "{n}");
    }
    assert!(checks.take(PeerId::random(), push(), half.slice(..64 << 20)).is_ok(), "another's first");
}

/// One peer's bodies have a bound in bytes below what all share.
#[tokio::test]
async fn a_peers_bodies_are_bounded_in_bytes() {
    let mut checks = BodyChecks::new(Arc::new(rules()), PROFILE).with_window(window(0, 5));
    let large = Bytes::from(vec![0u8; LEAST_ROOM.all / 3]);
    let peer = PeerId::random();
    assert!(checks.take(peer, push(), large.clone()).is_ok());
    assert!(checks.take(peer, push(), large.clone()).is_ok());
    assert_eq!(checks.bytes, LEAST_ROOM.peer);
    assert!(checks.take(peer, push(), large.clone()).is_err(), "past its share");
    assert!(checks.take(PeerId::random(), push(), large).is_ok(), "there is room for another's");
}

/// The rewards of a body are counted while they are read: past the bound the
/// rest is not, whatever the header says of them.
#[test]
fn a_bodys_rewards_are_read_up_to_their_bound() {
    let header = header(5, GAS_LIMIT, &txs(1), leader(5));
    let reward = (Address::repeat_byte(1), U256::from(1_000_000_000u64));
    let rewards = vec![reward; n42_h2_consensus::MAX_BODY_REWARDS + 1];
    let rlp: Bytes = crate::encode_block_rlp_raw(&header, &txs(1), &rewards, None).into();
    let BodyVerdict::Refused { block_hash, reason } = judge(&rlp) else { panic!("refused") };
    assert_eq!((block_hash, reason.starts_with(&format!("more than {} block rewards", n42_h2_consensus::MAX_BODY_REWARDS))), (Some(header.hash_slow()), true), "{reason}");
}
