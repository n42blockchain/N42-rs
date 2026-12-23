// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The shared vector of ruling 52
//! (`testdata/profile1/R52/withheld-certificate-4.json`) against this engine,
//! then its seven-member case with every running member an engine: a member
//! that joined the withholding ones helps those behind it too.

use super::profile1_tests::{key, outputs};
use super::*;
use crate::protocol::quorum::TimeoutCollector;
use crate::{ValidatorInfo, VoteRules};
use alloy_primitives::Address;
use n42_h2_primitives::consensus::{EntryCertificate, QcDomain, TimeoutCertificate, TimeoutMessage};
use serde_json::Value;

const SHA256: &str = "e3546f30fe591b50cb0064b3543e5c9705f0f4bec8de10133c3d6e39d0d30ac1";

fn vector() -> Value {
    use alloy_primitives::hex;
    use sha2::{Digest, Sha256};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/profile1/R52");
    let raw = std::fs::read(dir.join("withheld-certificate-4.json")).expect("the vector");
    assert_eq!(hex::encode(Sha256::digest(&raw)), SHA256);
    serde_json::from_slice(&raw).expect("json")
}

fn num(value: &Value, key: &str) -> u64 {
    value[key].as_u64().unwrap_or_else(|| panic!("{key}: {value}"))
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap_or_else(|| panic!("a list: {value}"))
}

/// The members' keys and set, and an engine to sign with.
struct Set {
    keys: Vec<n42_h2_primitives::BlsSecretKey>,
    vs: ValidatorSet,
    probe: ConsensusEngine,
}

struct Member {
    e: ConsensusEngine,
    rx: mpsc::Receiver<EngineOutput>,
}

/// What a member starts from: its view, the view up to which it gave up
/// voting, its lock, and its journalled entry.
struct Record {
    view: u64,
    gave_up: u64,
    lock: QuorumCertificate,
    entry: Option<EntryCertificate>,
}

const fn identity() -> H2V4ChainIdentity {
    H2V4ChainIdentity { chain_id: 1144, genesis_hash: B256::repeat_byte(0x44) }
}

impl Set {
    fn new(members: u64, quorum: u64) -> Self {
        let keys: Vec<_> = (0..members).map(|i| key(0x90 + i as u8)).collect();
        let infos: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, sk)| ValidatorInfo { address: Address::with_last_byte(i as u8), bls_public_key: sk.public_key(), p2p_peer_id: None })
            .collect();
        let vs = ValidatorSet::new(&infos, (members - quorum) as u32);
        assert_eq!(vs.quorum_size() as u64, quorum);
        let mut probe = ConsensusEngine::new(0, keys[0].clone(), vs.clone(), 60_000, 120_000, mpsc::channel(1).0);
        probe.enable_h2_v4_signing(identity());
        Self { keys, vs, probe }
    }

    fn quorum(&self) -> usize {
        self.vs.quorum_size()
    }

    /// The `PrepareQC` of `view` on the block named `block`; view 0 is genesis.
    fn qc(&self, view: u64, block: &str) -> QuorumCertificate {
        if view == 0 {
            return QuorumCertificate::genesis();
        }
        let hash = B256::repeat_byte(block.as_bytes()[0]);
        let message = self.probe.signing_profile.vote_message(view, hash);
        let mut votes = VoteCollector::new(view, hash, self.vs.len());
        for i in 0..self.quorum() {
            votes.add_vote(i as u32, self.probe.signing_profile.sign(&self.keys[i], &message)).expect("a vote");
        }
        votes.build_qc_with_profile_message(&self.vs, &message, self.probe.signing_profile).expect("a QC")
    }

    fn tc(&self, view: u64, high: &QuorumCertificate) -> TimeoutCertificate {
        let mut timeouts = TimeoutCollector::new(view, self.vs.len());
        for i in 0..self.quorum() {
            timeouts.add_timeout(i as u32, self.timeout(i, view, high).signature, high.clone()).expect("a timeout");
        }
        timeouts.build_tc_with_profile(&self.vs, self.probe.signing_profile).expect("a TC")
    }

    fn timeout(&self, sender: usize, view: u64, high_qc: &QuorumCertificate) -> TimeoutMessage {
        let message = self.probe.signing_profile.timeout_message(view);
        let signature = self.probe.signing_profile.sign(&self.keys[sender], &message);
        TimeoutMessage { view, high_qc: high_qc.clone(), sender: sender as u32, signature }
    }

    fn start(&self, me: usize, tenure: u64, record: Record) -> Member {
        let (tx, rx) = mpsc::channel(4096);
        let mut e = ConsensusEngine::with_recovered_state_and_vote_log(
            me as u32,
            self.keys[me].clone(),
            EpochManager::new(self.vs.clone()),
            60_000,
            120_000,
            tx,
            record.view,
            record.lock,
            QuorumCertificate::genesis(),
            0,
            record.gave_up,
            record.gave_up,
            Arc::new(NoopVoteLog),
        );
        e.enable_h2_v4_signing(identity());
        e.set_vote_rules(VoteRules::PROFILE1);
        e.set_leader_tenure(tenure);
        e.set_rotate_on_timeout(Some(0), 200);
        e.restore_entry_certificates_with_domains(record.entry.map(|entry| (entry, QcDomain::Vote)));
        assert_eq!(e.current_view(), record.view);
        Member { e, rx }
    }

    /// `record` of the vector as member 0's.
    fn member_0(&self, tenure: u64, record: &Value) -> Member {
        let qc = |of: &Value| self.qc(num(of, "view"), of["block"].as_str().expect("a block"));
        let entry = match &record["timeout"] {
            Value::Null => EntryCertificate::Qc(qc(&record["highest"])),
            tc => EntryCertificate::Tc(self.tc(num(tc, "view"), &qc(&tc["high_qc"]))),
        };
        let lock = if record["lock"].is_null() { QuorumCertificate::genesis() } else { qc(&record["lock"]) };
        let mut member = self.start(0, tenure, Record {
            view: num(record, "view"),
            gave_up: num(record, "gave_up"),
            lock,
            entry: Some(entry),
        });
        assert!(member.e.withheld_entry());
        if record["abstains"] == Value::Bool(true) {
            member.e.abstain_without_floor();
        }
        if !record["floor"].is_null() {
            member.e.set_vote_floor(num(record, "floor")).expect("a floor");
        }
        member
    }

    /// Hands a member the listed Timeouts, each with the HighQC it states.
    fn deliver(&self, to: &mut Member, gets: &Value) {
        for get in list(gets) {
            let high = self.qc(num(get, "high_qc_view"), "P");
            to.get(self.timeout(num(get, "timeout_of") as usize, num(get, "view"), &high));
        }
    }
}

impl Member {
    fn get(&mut self, timeout: TimeoutMessage) {
        self.e.process_event(ConsensusEvent::Message(ConsensusMessage::Timeout(timeout))).expect("a timeout");
    }

    /// The Timeouts broadcast since the last look.
    fn sent(&mut self) -> Vec<TimeoutMessage> {
        outputs(&mut self.rx)
            .into_iter()
            .filter_map(|output| match output {
                EngineOutput::BroadcastMessage(ConsensusMessage::Timeout(timeout)) => Some(timeout),
                _ => None,
            })
            .collect()
    }
}

/// The one Timeout expected, checked against the vector's answer.
fn answer(sent: Vec<TimeoutMessage>, expected: &Value, name: &str) -> TimeoutMessage {
    assert_eq!(sent.len() as u64, num(expected, "times"), "{name}: {:?}", sent.iter().map(|t| t.view).collect::<Vec<_>>());
    let timeout = sent.into_iter().next().expect("one");
    assert_eq!(timeout.view, num(expected, "view"), "{name}");
    let allowed: Vec<u64> = list(&expected["high_qc_view_one_of"]).iter().map(|v| v.as_u64().expect("a view")).collect();
    assert!(allowed.contains(&timeout.high_qc.view), "{name}: HighQC {} not in {allowed:?}", timeout.high_qc.view);
    timeout
}

#[test]
fn the_withheld_certificate_vectors_replay_against_the_engine() {
    let doc = vector();
    let setup = &doc["setup"];
    let set = Set::new(num(setup, "members"), num(setup, "quorum"));
    let tenure = num(setup, "leader_tenure");
    assert_eq!(list(&doc["vectors"]).len(), 2);
    for vector in list(&doc["vectors"]) {
        let name = vector["name"].as_str().expect("a name");
        let mut zero = set.member_0(tenure, &vector["member_0_record"]);
        let started = &vector["member_0_after_start"];
        assert_eq!(zero.e.current_view(), num(started, "view"), "{name}");
        zero.e.announce_view_after_restart().expect("announced");
        let own = zero.sent();
        assert_eq!(serde_json::json!(own.iter().map(|t| t.view).collect::<Vec<_>>()), started["sends_timeouts_for"], "{name}");
        assert!(own.iter().all(|t| t.high_qc.view == started["high_qc_view"]), "{name}");
        assert_eq!(Value::from(zero.e.high_tc().is_some()), started["sends_timeout_certificate"], "{name}");
        assert_eq!(Value::from(zero.e.view_report(B256::repeat_byte(1)).is_some()), started["sends_report"], "{name}");

        set.deliver(&mut zero, &vector["member_0_gets"]);
        let for_w = answer(zero.sent(), &vector["member_0_sends_timeout"], name);
        set.deliver(&mut zero, &vector["member_0_gets"]);
        assert!(zero.sent().is_empty(), "{name}: once within the interval");

        for order in list(&vector["member_2_gets"]) {
            let p = set.qc(25, "P");
            let mut two = set.start(2, tenure, Record {
                view: 26,
                gave_up: 25,
                lock: p.clone(),
                entry: Some(EntryCertificate::Qc(p.clone())),
            });
            two.e.on_timeout().expect("its own timeout");
            for get in list(order) {
                let (of, view) = (num(get, "timeout_of") as usize, num(get, "view"));
                two.get(match of {
                    0 if view == for_w.view => for_w.clone(),
                    0 => own[0].clone(),
                    of => set.timeout(of, view, &p),
                });
            }
            let formed = &vector["member_2_forms_timeout_certificate"];
            assert_eq!(two.e.high_tc().expect("a TC").view, num(formed, "view"), "{name}: {order}");
            assert_eq!(two.e.current_view(), num(formed, "enters"), "{name}: {order}");
        }
    }
}

#[test]
fn the_vectors_without_an_answer_get_none() {
    let doc = vector();
    let set = Set::new(num(&doc["setup"], "members"), num(&doc["setup"], "quorum"));
    let tenure = num(&doc["setup"], "leader_tenure");
    assert_eq!(list(&doc["without_an_answer"]).len(), 4);
    for vector in list(&doc["without_an_answer"]) {
        let name = vector["name"].as_str().expect("a name");
        let mut zero = set.member_0(tenure, &vector["member_0_record"]);
        set.deliver(&mut zero, &vector["member_0_gets"]);
        assert_eq!(vector["member_0_sends_timeout_for_26"], Value::Bool(false));
        assert!(zero.sent().is_empty(), "{name}");
        // Neither with its own next Timeout.
        zero.e.on_timeout().expect("the timer");
        assert!(zero.sent().iter().all(|timeout| timeout.view != 26), "{name}");
        if !vector["then_member_0_gets"].is_null() {
            set.deliver(&mut zero, &vector["then_member_0_gets"]);
            answer(zero.sent(), &vector["member_0_sends_timeout"], name);
        }
    }
}

/// Member 1 of the seven-member case: in 26 by `PrepareQC(25)`, it joins 27
/// on the Timeouts of 0, 5 and 6 and gives it up.
fn joined(set: &Set, tenure: u64) -> Member {
    let p = set.qc(25, "P");
    let mut one = set.start(1, tenure, Record { view: 26, gave_up: 25, lock: p.clone(), entry: Some(EntryCertificate::Qc(p)) });
    for sender in [0, 5, 6] {
        one.get(set.timeout(sender, 27, &QuorumCertificate::genesis()));
    }
    assert_eq!(one.e.current_view(), 27);
    assert!(matches!(one.e.journalled_entry(), Some(EntryCertificate::Jc(_))));
    assert!(!one.e.withheld_entry(), "it withholds nothing");
    assert!(one.e.view_cert_reply(26).is_none(), "a join certificate is no answer");
    if one.e.highest_signed_view() < 27 {
        one.e.on_timeout().expect("the timer");
    }
    let _ = one.sent();
    one
}

#[test]
fn a_member_that_joined_the_withholding_ones_helps_too() {
    let doc = vector();
    let tenure = num(&doc["setup"], "leader_tenure");
    let [case] = list(&doc["with_seven_members"]) else { panic!("one case") };
    let set = Set::new(num(case, "members"), num(case, "quorum"));

    // As the vector states it, for member 1 alone.
    let mut one = joined(&set, tenure);
    let record = &case["member_1_record"];
    assert_eq!((one.e.current_view(), one.e.locked_qc().view), (num(record, "view"), num(&record["lock"], "view")));
    set.deliver(&mut one, &case["member_1_gets"]);
    answer(one.sent(), &case["member_1_sends_timeout"], "member 1");
    set.deliver(&mut one, &case["member_1_gets"]);
    assert!(one.sent().is_empty(), "once within the interval");

    // The five running members, every one an engine; 5 and 6 are away.
    let p = set.qc(25, "P");
    let lost = set.qc(26, "X");
    let zero = set.start(0, tenure, Record {
        view: 27,
        gave_up: 27,
        lock: QuorumCertificate::genesis(),
        entry: Some(EntryCertificate::Qc(lost.clone())),
    });
    assert!(zero.e.withheld_entry());
    let mut running = vec![zero, joined(&set, tenure)];
    for me in 2..5 {
        running.push(set.start(me, tenure, Record {
            view: 26,
            gave_up: 25,
            lock: p.clone(),
            entry: Some(EntryCertificate::Qc(p.clone())),
        }));
    }
    for member in &mut running {
        member.e.on_timeout().expect("the timer");
    }
    let mut for_26 = std::collections::BTreeSet::new();
    loop {
        let mut sent = Vec::new();
        for member in &mut running {
            sent.extend(member.sent());
        }
        if sent.is_empty() {
            break;
        }
        for timeout in sent {
            assert_ne!(timeout.high_qc.block_hash, lost.block_hash, "the withheld certificate leaves nobody");
            if timeout.view == 26 {
                for_26.insert(u64::from(timeout.sender));
            }
            for (index, member) in running.iter_mut().enumerate() {
                if index != timeout.sender as usize {
                    member.get(timeout.clone());
                }
            }
        }
    }
    assert_eq!(serde_json::json!(for_26), case["timeouts_for_26_from"]);
    for (index, member) in running.iter().enumerate() {
        assert_ne!(member.e.locked_qc().block_hash, lost.block_hash, "member {index}");
        if index >= 2 {
            assert_eq!(member.e.current_view(), num(case, "enters"), "member {index}");
        }
    }
}
