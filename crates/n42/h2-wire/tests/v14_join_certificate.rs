// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The V14-1 join-certificate amendment (`docs/V14_SPEC_DRAFT.md`, "Join
//! certificate"), checked on the counterexample that motivated it.
//!
//! A logical model of the spec's rules, not of any client's code: the
//! weak-sync join target (the (f+1)-th highest future view among distinct
//! senders), `enter(cert)` (QC: view + 1; TC: ViewAfterTimeout(view) under the
//! chain's tenure and epoch length; JC: min(view_i)), the invariant "a node
//! that signs in view w holds a certificate with enter(cert) >= w", the
//! responder's choice of the certificate with the maximal enter(), the
//! requester's check 5 (enter(cert) >= v_m), N0 (the highest enter() of the
//! counted replies) and the floor ViewAfterTimeout(N0) (no vote at or below
//! it; W0 + 2 at tenure 1). Two counterexamples: the weak-sync join at
//! tenure 1 (the JC amendment) and rotate-on-timeout at tenure 8 (the tenure
//! amendment). BLS and the wire are covered by the vectors; here every
//! message is valid by construction and only the views matter.

use std::collections::BTreeMap;

/// n = 5, f = 1, quorum n - f = 4.
const N: usize = 5;
const F: usize = 1;
const QUORUM: usize = N - F;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    // Declared in the tie order of the responder (QC first).
    Qc,
    Tc,
    Jc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cert {
    kind: Kind,
    /// The certificate's view; a JC's is min(view_i) - 1.
    view: u64,
}

/// The chain's view-change rules (Profile 1 rotates on timeout from view 0).
#[derive(Clone, Copy, Debug)]
struct Rules {
    tenure: u64,
    epoch_length: u64,
}

const TENURE_1: Rules = Rules { tenure: 1, epoch_length: 0 };
/// The replay genesis: tenure 8, epoch 200.
const TENURE_8: Rules = Rules { tenure: 8, epoch_length: 200 };

/// ViewAfterTimeout (sync standard 10.4), for 1 <= t < 2^64 - 1.
fn vat(t: u64, rules: Rules) -> u64 {
    let next = t + 1;
    if rules.tenure <= 1 {
        return next;
    }
    let Some(target) = (t / rules.tenure + 1).checked_mul(rules.tenure) else {
        return next;
    };
    if rules.epoch_length > 0 && t >= 1 {
        let boundary = ((t - 1) / rules.epoch_length + 1) * rules.epoch_length + 1;
        if boundary > t && boundary < target {
            return boundary;
        }
    }
    target
}

impl Cert {
    /// The view this certificate lets its holder enter.
    fn enter(self, rules: Rules) -> u64 {
        match self.kind {
            Kind::Qc | Kind::Jc => self.view + 1,
            Kind::Tc => vat(self.view, rules),
        }
    }
}

#[derive(Debug)]
struct Node {
    rules: Rules,
    view: u64,
    certs: Vec<Cert>,
    /// Views this node signed anything in.
    signed: Vec<u64>,
    /// Highest future-view Timeout per sender.
    future_timeouts: BTreeMap<usize, u64>,
    correct: bool,
}

impl Node {
    fn correct(cert: Cert, rules: Rules) -> Self {
        Self {
            rules,
            view: cert.enter(rules),
            certs: vec![cert],
            signed: Vec::new(),
            future_timeouts: BTreeMap::new(),
            correct: true,
        }
    }

    /// The highest enter() among the held certificates.
    fn highest_enter(&self) -> u64 {
        self.certs.iter().map(|c| c.enter(self.rules)).max().unwrap_or(0)
    }

    /// Holds a verified certificate without moving (a QC adopted as a
    /// HighQC, AM38 item 1).
    fn hold(&mut self, cert: Cert) {
        self.certs.push(cert);
    }

    /// Enters `enter(cert)` on a QC or TC.
    fn enter_by_cert(&mut self, cert: Cert) {
        assert!(
            cert.kind != Kind::Jc,
            "a JC is not a way to enter a view in v1.4"
        );
        self.certs.push(cert);
        self.view = self.view.max(cert.enter(self.rules));
    }

    /// Signs anything in `view`; checks the invariant for a correct node.
    fn sign(&mut self, view: u64) {
        assert_eq!(view, self.view, "a node signs only in the view it is in");
        if self.correct {
            assert!(
                self.highest_enter() >= view,
                "invariant: a node signing in view {view} holds a certificate with enter() >= {view}"
            );
        }
        self.signed.push(view);
    }

    /// A verified Timeout from `sender` at `view`; the weak-sync join on f+1
    /// distinct senders above the current view, at the (f+1)-th highest view,
    /// with the JC made of those f+1 Timeouts. Returns the JC when it joined.
    fn on_future_timeout(&mut self, sender: usize, view: u64) -> Option<Cert> {
        let latest = self.future_timeouts.entry(sender).or_insert(view);
        *latest = (*latest).max(view);
        let current = self.view;
        self.future_timeouts.retain(|_, v| *v > current);
        if self.future_timeouts.len() < F + 1 {
            return None;
        }
        let mut views: Vec<u64> = self.future_timeouts.values().copied().collect();
        views.sort_unstable_by(|a, b| b.cmp(a));
        let target = views[F];
        // The JC: the top f+1 entries, so min(view_i) = target.
        let jc = Cert {
            kind: Kind::Jc,
            view: views[..=F].iter().copied().min()? - 1,
        };
        assert_eq!(jc.view + 1, target);
        // Durable with the view entry, before the Timeout (AM38 item 9).
        self.certs.push(jc);
        self.view = target;
        Some(jc)
    }
}

/// Whether a responder may report a certificate of this kind. The amendment
/// makes the JC reportable (kind 4).
fn reportable(kind: Kind) -> bool {
    match kind {
        Kind::Qc | Kind::Tc | Kind::Jc => true,
    }
}

/// A correct responder's reply: the reportable certificate with the maximal
/// enter() (ties: the higher view, then QC, TC, JC) and
/// `v_m = min(view, enter(cert))`.
fn report(node: &Node) -> (Cert, u64) {
    let rules = node.rules;
    let cert = node
        .certs
        .iter()
        .copied()
        .filter(|c| reportable(c.kind))
        .max_by(|a, b| {
            a.enter(rules)
                .cmp(&b.enter(rules))
                .then(a.view.cmp(&b.view))
                .then(b.kind.cmp(&a.kind))
        })
        .expect("a node holds at least one certificate");
    (cert, node.view.min(cert.enter(rules)))
}

/// The requester: check 5 (enter(cert) >= v_m) on every reply, N0 = the
/// highest enter() over 2f+1 counted replies of one round, the floor
/// ViewAfterTimeout(N0).
fn floor_from(replies: &[(Cert, u64)], rules: Rules) -> Option<u64> {
    let counted: Vec<u64> = replies
        .iter()
        .filter(|(c, v_m)| c.enter(rules) >= *v_m)
        .map(|(c, _)| c.enter(rules))
        .collect();
    // 2f + 1 counted replies.
    (counted.len() > 2 * F).then(|| vat(counted.iter().copied().max().expect("non-empty"), rules))
}

/// Members: k (wiped later), x (faulty), c1, c2, c3.
const K: usize = 0;
const X: usize = 1;
const C1: usize = 2;
const C2: usize = 3;
const C3: usize = 4;

/// The counterexample with u = 11 (the certificate every member holds) and
/// v = 14 (the view k votes in before it is wiped). Returns k's floor and the
/// view it voted in.
fn counterexample() -> (u64, u64) {
    let u = Cert {
        kind: Kind::Qc,
        view: 11,
    };
    let mut nodes: Vec<Node> = (0..N).map(|_| Node::correct(u, TENURE_1)).collect();
    nodes[X].correct = false;

    // View 12: every member votes; the QC reaches only k (its aggregator).
    for node in &mut nodes {
        node.sign(12);
    }
    nodes[K].enter_by_cert(Cert {
        kind: Kind::Qc,
        view: 12,
    });
    let v_minus_1 = nodes[K].view;
    assert_eq!(v_minus_1, 13);

    // k times out v - 1; faulty x signs a Timeout at v - 1 without being there.
    nodes[K].sign(v_minus_1);
    let timeouts = [(K, v_minus_1), (X, v_minus_1)];

    // c1 and c2 see f + 1 future Timeouts, join v - 1 and time out at once.
    for c in [C1, C2] {
        let mut joined = None;
        for &(sender, view) in &timeouts {
            joined = joined.or(nodes[c].on_future_timeout(sender, view));
        }
        let jc = joined.expect("f + 1 distinct future senders: the weak-sync join");
        assert_eq!(nodes[c].view, v_minus_1);
        assert_eq!(jc.view, v_minus_1 - 1);
        nodes[c].sign(v_minus_1);
    }

    // TC(v - 1) = {k, x, c1, c2}: a quorum, and it reaches only k.
    let tc_signers = [K, X, C1, C2];
    assert!(tc_signers.len() >= QUORUM);
    let tc = Cert {
        kind: Kind::Tc,
        view: v_minus_1,
    };
    nodes[K].enter_by_cert(tc);
    let v = nodes[K].view;
    nodes[K].sign(v);

    // Soundness, second direction: no JC above the fleet's highest QC/TC.
    let c_max = tc.view;
    for node in &nodes {
        for jc in node.certs.iter().filter(|c| c.kind == Kind::Jc) {
            assert!(jc.view <= c_max, "a JC never exceeds C_max");
        }
    }

    // k is wiped. Its responders: c1, c3 and faulty x, which reports the
    // genesis QC (a genuine certificate, the lowest it can sign for).
    let replies = [
        report(&nodes[C1]),
        report(&nodes[C3]),
        (
            Cert {
                kind: Kind::Qc,
                view: 0,
            },
            0,
        ),
    ];
    (floor_from(&replies, TENURE_1).expect("2f + 1 counted replies"), v)
}

/// With the JC, k's floor covers the view it voted in: no second vote there.
#[test]
fn jc_closes_the_weak_sync_counterexample() {
    let (floor, v) = counterexample();
    assert!(
        floor >= v,
        "floor {floor} must be >= v = {v}: no vote at or below the floor"
    );
}

/// Rotate-on-timeout at tenure 8, epoch 200 (gov5's finding): a TC of view t
/// enters the next window start, so a member's highest-VIEW certificate can
/// enter far below the view it signed in. Returns k's floor and the view it
/// voted in.
fn rotation_counterexample() -> (u64, u64) {
    let rules = TENURE_8;
    let qc = |view| Cert { kind: Kind::Qc, view };
    let tc = |view| Cert { kind: Kind::Tc, view };
    // Every member holds QC(7) and is in view 8 (window 8-15).
    let mut nodes: Vec<Node> = (0..N).map(|_| Node::correct(qc(7), rules)).collect();
    nodes[X].correct = false;
    assert!(nodes.iter().all(|n| n.view == 8));

    // View 8: c1, c2, c3 and x vote; QC(8) moves them to 9. k misses it,
    // times out 8 and stays there.
    for i in [X, C1, C2, C3] {
        nodes[i].sign(8);
        nodes[i].enter_by_cert(qc(8));
    }
    nodes[K].sign(8);

    // View 9: they vote again (QC(9) forms), then time out 9; TC(9), whose
    // HighQC is QC(9), moves them to VAT(9) = 16. They now hold QC(9) and
    // TC(9): one view, enter() 10 and 16.
    for i in [X, C1, C2, C3] {
        nodes[i].sign(9);
        nodes[i].hold(qc(9));
        nodes[i].sign(9);
        nodes[i].enter_by_cert(tc(9));
        assert_eq!(nodes[i].view, 16);
    }

    // View 16: c1, c2, c3 and x vote; QC(16) reaches only k (the faulty x
    // aggregates it as the leader of 17), which enters 17 and votes.
    for i in [X, C1, C2, C3] {
        nodes[i].sign(16);
    }
    nodes[K].enter_by_cert(qc(16));
    let v = nodes[K].view;
    assert_eq!(v, 17);
    nodes[K].sign(v);

    // k is wiped. Responders c1, c3 and faulty x (the genesis QC).
    let replies = [report(&nodes[C1]), report(&nodes[C3]), (qc(0), 0)];
    (floor_from(&replies, rules).expect("2f + 1 counted replies"), v)
}

/// With the maximal-enter() report, k's floor covers the view it voted in.
#[test]
fn max_enter_report_closes_the_rotation_counterexample() {
    let (floor, v) = rotation_counterexample();
    assert!(
        floor >= v,
        "floor {floor} must be >= v = {v}: no vote at or below the floor"
    );
}

/// The floor needs VAT(N0), not N0 + 1: at tenure 8 TC(9) reaches only k,
/// which enters VAT(9) = 16 and signs there, while TC(9)'s signers are still
/// in view 9 holding QC(8) (enter() 9). Returns k's floor and its view.
fn tc_entry_counterexample() -> (u64, u64) {
    let rules = TENURE_8;
    let qc = |view| Cert { kind: Kind::Qc, view };
    let tc = |view| Cert { kind: Kind::Tc, view };
    let mut nodes: Vec<Node> = (0..N).map(|_| Node::correct(qc(7), rules)).collect();
    nodes[X].correct = false;
    // View 8: everyone votes; QC(8) moves everyone to 9.
    for node in &mut nodes {
        node.sign(8);
        node.enter_by_cert(qc(8));
    }
    // View 9: x, c1, c2, c3 time out; TC(9) reaches only k.
    for i in [X, C1, C2, C3] {
        nodes[i].sign(9);
    }
    nodes[K].enter_by_cert(tc(9));
    let v = nodes[K].view;
    assert_eq!(v, 16);
    nodes[K].sign(v);
    let replies = [report(&nodes[C1]), report(&nodes[C3]), (qc(0), 0)];
    (floor_from(&replies, rules).expect("2f + 1 counted replies"), v)
}

/// k's floor VAT(N0) = VAT(9) = 16 covers the view it signed in.
#[test]
fn vat_floor_closes_the_tc_entry_counterexample() {
    let (floor, v) = tc_entry_counterexample();
    assert!(
        floor >= v,
        "floor {floor} must be >= v = {v}: no vote at or below the floor"
    );
}

/// The floor reduces to W0 + 2 at tenure 1, and the rules match the shared
/// ViewAfterTimeout vectors.
#[test]
fn floor_and_view_after_timeout_match_the_vectors() {
    let raw = include_str!("../testdata/v14_draft_vectors.json");
    let doc: serde_json::Value = serde_json::from_str(raw).expect("vectors parse");
    let vat_doc = &doc["view_after_timeout"];
    for (key, rules) in [("tenure8_epoch200", TENURE_8), ("tenure1", TENURE_1)] {
        for row in vat_doc[key].as_array().expect("table") {
            let (t, want) = (row[0].as_u64().expect("t"), row[1].as_u64().expect("vat"));
            assert_eq!(vat(t, rules), want, "{key}: VAT({t})");
        }
    }
    for w0 in [0u64, 1, 40, 41_000] {
        let qc = Cert { kind: Kind::Qc, view: w0 };
        assert_eq!(vat(qc.enter(TENURE_1), TENURE_1), w0 + 2);
    }
    let responders = doc["item1_view_report_tenure8"]["responder"].as_array().expect("responder");
    for case in responders {
        let held: Vec<Cert> = case["held"]
            .as_array()
            .expect("held")
            .iter()
            .map(|h| Cert {
                kind: match h["cert_kind"].as_u64() {
                    Some(1 | 2) => Kind::Qc,
                    Some(3) => Kind::Tc,
                    _ => Kind::Jc,
                },
                view: h["view"].as_u64().expect("view"),
            })
            .collect();
        let node = Node {
            rules: TENURE_8,
            view: case["current_view"].as_u64().expect("current"),
            certs: held,
            signed: Vec::new(),
            future_timeouts: BTreeMap::new(),
            correct: true,
        };
        let (cert, v_m) = report(&node);
        assert_eq!(cert.view, case["chosen"]["view"].as_u64().expect("view"), "{}", case["case"]);
        assert_eq!(cert.enter(TENURE_8), case["chosen"]["enter"].as_u64().expect("enter"));
        assert_eq!(v_m, case["v_m"].as_u64().expect("v_m"));
    }
}
