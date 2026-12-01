// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The V14-1 join-certificate amendment (`docs/V14_SPEC_DRAFT.md`, "Join
//! certificate"), checked on the counterexample that motivated it.
//!
//! A logical model of the spec's rules, not of any client's code: the
//! weak-sync join target (the (f+1)-th highest future view among distinct
//! senders), the invariant "a node that signs in view w holds a QC, TC or JC
//! of view >= w - 1", the responder's choice of its highest certificate, the
//! requester's checks 5 and W0, and the floor W0 + 2 (no vote at or below it).
//! BLS and the wire are covered by the vectors; here every message is valid
//! by construction and only the views matter.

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
    view: u64,
}

#[derive(Debug, Default)]
struct Node {
    view: u64,
    certs: Vec<Cert>,
    /// Views this node signed anything in.
    signed: Vec<u64>,
    /// Highest future-view Timeout per sender.
    future_timeouts: BTreeMap<usize, u64>,
    correct: bool,
}

impl Node {
    fn correct(cert: Cert) -> Self {
        Self {
            view: cert.view + 1,
            certs: vec![cert],
            correct: true,
            ..Self::default()
        }
    }

    fn highest(&self) -> u64 {
        self.certs.iter().map(|c| c.view).max().unwrap_or(0)
    }

    /// Enters `cert.view + 1` on a QC or TC.
    fn enter_by_cert(&mut self, cert: Cert) {
        assert!(
            cert.kind != Kind::Jc,
            "a JC is not a way to enter a view in v1.4"
        );
        self.certs.push(cert);
        self.view = self.view.max(cert.view + 1);
    }

    /// Signs anything in `view`; checks the invariant for a correct node.
    fn sign(&mut self, view: u64) {
        assert_eq!(view, self.view, "a node signs only in the view it is in");
        if self.correct {
            assert!(
                self.highest() + 1 >= view,
                "invariant: a node signing in view {view} holds a certificate >= {}",
                view - 1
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

/// A correct responder's reply: its highest reportable certificate (ties: QC,
/// then TC, then JC) and `v_m = min(view, cert.view + 1)`.
fn report(node: &Node) -> (Cert, u64) {
    let cert = node
        .certs
        .iter()
        .copied()
        .filter(|c| reportable(c.kind))
        .max_by(|a, b| a.view.cmp(&b.view).then(b.kind.cmp(&a.kind)))
        .expect("a node holds at least one certificate");
    (cert, node.view.min(cert.view + 1))
}

/// The requester: checks 5 on every reply, W0 over 2f+1 counted replies of
/// one round, the floor W0 + 2.
fn floor_from(replies: &[(Cert, u64)]) -> Option<u64> {
    let counted: Vec<u64> = replies
        .iter()
        .filter(|(c, v_m)| c.view + 1 >= *v_m)
        .map(|(c, _)| c.view)
        .collect();
    // 2f + 1 counted replies.
    (counted.len() > 2 * F).then(|| counted.iter().copied().max().expect("non-empty") + 2)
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
    let mut nodes: Vec<Node> = (0..N).map(|_| Node::correct(u)).collect();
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
    (floor_from(&replies).expect("2f + 1 counted replies"), v)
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
