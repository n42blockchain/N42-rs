# VIEW_CERT_V1: view certificate by direct req/resp (the TC gap)

Cross-client rule, approved by n42-b2 on 2026-12-05 from draft 3 (rs; acked by gov5 and n42-26),
with draft 4's amendments (R3 ask spacing, R4 drop instead of buffering).
Byte-exact vectors: `crates/n42/h2-wire/testdata/view_cert_vectors.json`
(generator `crates/n42/h2-wire/examples/view_cert_vectors.rs`).

## Problem (mxb3, three instances)

A member whose own Timeout(v) completes TC(v) on the others is never sent that TC:

- B: m3 restarted and re-announced Timeout(112). It was byte-identical to the one sent before the kill
  (deterministic BLS signature), so gossipsub dropped it as a duplicate.
- N: rs2 restarted and sent a new Timeout(200). It completed TC(200) on rs1, which logged
  "timeout relay left to gossip view=200 sender=2 target=2". rs2 never got TC(200) and lost its
  tenure 208-215.
- Q4: m3 restarted and sent a new Timeout(240). It completed TC(240) on rs1 and rs2. m3 left 240
  only 12 s later, by forming TC(248) from the others' Timeouts.

The members that move ahead send nothing more in the old view. Gossip cannot fix the first case at
all, so the certificate has to travel by direct request/response.

## Rule

### R1. Protocol

`/rpc/view_cert/1/ssz_snappy`. Framing is the same as `/rpc/view_report/1/ssz_snappy` (status
framing). The declared length is capped before decompression, and the decoded length must equal the
declared length.

```text
request  : view u64 LE                                   (8 bytes)
response : 0x00 ‖ cert_kind u8 ‖ changes_hash (32) ‖ cert_len u32 LE ‖ cert
           or 0x03 RESOURCE_UNAVAILABLE
```

- `cert_kind` and `cert` reuse the view-report certificate encodings, kinds 1-3:
  - kind 1: a Vote-domain QC;
  - kind 2: a Commit-domain QC, with its changes_hash;
  - kind 3: a TC, with changes_hash for a Commit-domain HighQC.
- Kind 4 (JC) is not used.
- The body is not signed. A certificate verifies on its own.
- Caps:
  - request: 8 bytes;
  - response body: 1 + 32 + 4 + 1,292 bytes (the largest TC at 4,096 validators).

### R2. Server

Certificates are ranked by the view they let the asker enter, `enter(cert)`:

- QC(v) enters v + 1;
- TC(v) enters VAT(v), the first view of the next tenure. VAT is view_after_timeout with tenure 8,
  and it respects epoch boundaries.

So TC(v) ranks above QC(v') for every v' in [v, VAT(v) − 1]. This is n42-26's
`ViewTiming::enter(kind, view)`.

On a request for view `v`, the server answers with its highest-ranked certificate, a QC or a TC, if
`enter(cert) > v`. Otherwise it answers RESOURCE_UNAVAILABLE.

- On a tie in `enter`, the server returns the QC, because it carries the block.
- A kind-2 Commit QC is returned with the changes_hash the server holds for it.
- It answers members only.
- It sends at most one reply per member per second (the same limit as view_report).
- It answers even under the E < S silence: the reply carries no new signature.
- It may reuse the persisted highest-QC/TC lookup that its view_report server already does.

### R3. Client triggers

A Profile-1 validator in view `v` asks members for view `v` as follows.

- (a) At start: while it is still in its start view, it asks each member as soon as that member's
  connection is up. This is per member, not at a fixed instant: restarts dial for 1-3 s, and in
  mxb1 and mxb2 gov5's m0 ran alone for 37 s. It applies once AM42 has announced its Timeout for
  `v`. This covers case B.
- (b) After its own Timeout(v): whenever it has sent its own Timeout(v) and is still in `v`, it
  asks every connected member at 1 s, 3 s and 7 s after that Timeout, then every 8 s while still
  in `v`, bounded by the armed timeout of `v`.
  - "Its own Timeout(v)" includes one sent by the local timer, by the AM33(b) f + 1 join, or by
    AM42.
  - This covers cases N and Q4, where the TC forms from the asker's own Timeout after (a) has
    already run. It also covers an asker that timed out before the others did.

Limits:

- The client sends at most one request per member per scheduled ask. Over a 60 s view that is at
  most 10 requests per member, well under the server's 1/s/member.
- When the view advances by any path (a gossiped TC or QC, or a view_cert reply), every pending ask
  is cancelled, including any scheduled retry.
- A client never sends two requests to the same member less than 1.05 s apart; an ask that would
  fall earlier is delayed to that spacing, not skipped, and is cancelled with the other pending asks
  when the view advances.

In normal operation a TC forms within milliseconds of the f + 1-th Timeout, so (b) costs nothing.
It only spends messages in views that are already lost.

### R4. Receipt

A certificate received by view_cert is verified exactly like the same certificate received by gossip:
same domain, the set of its own epoch, quorum, and canonical encoding. It is then processed through
the same path: highQC and lock update, view advance, and AM38 rules.

- A reply that cannot be verified yet (e.g. its validator set is unknown) is dropped, not buffered;
  the next ask retries; it is never a penalty.
- A verified reply may only advance the view and raise highQC and the lock. It never makes the
  asker sign anything beyond what the same certificate received by gossip would make it sign.
- A reply with `enter(cert) ≤ v` is ignored without penalty: the server may have moved on only to
  `v`, or the reply may arrive late.
- A certificate that fails verification counts as one misbehaviour of the peer that sent it, as for
  gossip.

### Profile-1 (H2-v4) rule for changes_hash (n42-b2, option A, 2026-12-05)

H2-v4 signs the Commit domain over the zero changes_hash only. A kind-2 or kind-3 reply carrying a
non-zero changes_hash is refused before any pairing (vector check id `changes_hash`), whatever the
domain of a kind-3 HighQC. It counts as one misbehaviour of the sender, as for any reply that fails
verification. The same rule holds on every path that verifies a Commit-domain certificate (gossip,
headers, view_report kinds 2 and 3, the Decide envelope).

### R5. No other change

- Gossip, Timeout and TC handling are unchanged. The rule is additive.
- A peer that does not speak the protocol means no reply (v1.3 binaries).
- Safety does not depend on it. It is liveness only.

## Why pull, not push on a stale Timeout

The node that moved ahead cannot reach the restarted node when the stale message is a gossip
duplicate (B): it never sees that message. A pull from the node that is behind covers all three
cases with one protocol. It also needs no unsolicited sends, so nothing can be amplified by
replaying old Timeouts. "Serve on a stale Timeout" becomes "serve on request" (R2).

## Implementation notes (rs)

- Codec: `n42_h2_wire::view_cert`; protocol and framing: `n42_h2_net::view_cert`. RESOURCE_UNAVAILABLE
  is written `03 00` (the code and an empty error message) and read on the code alone. A requester
  waits 2 s for a reply.
- Server lookup and receipt: `ConsensusEngine::view_cert_reply` / `process_view_cert`
  (`crates/n42/h2-consensus/src/protocol/view_cert.rs`). A TC goes through `adopt_tc_certificate`
  (shared with the gossip piggyback), a QC through `jump_by_carried_qc` (shared with the gossip QC
  jump, the kind fixing the domain: kind 1 as a PrepareQC, kind 2 as a Decide). A low reply still
  offers its QC to the lock (AM38 item 1), as a stale gossip message does. A reply whose set (or
  whose TC's HighQC's set) is unknown is `UnknownSet`: dropped, no penalty.
- Node: `n42_h2_node::view_certs`; `h2_validator` enables it on Profile 1. R3(b) restarts on every
  own Timeout of the view (a repeat included), bounded by the timer that Timeout armed. R3(a) is
  bound to the view AM42 announces in. The 1.05 s spacing is `VIEW_CERT_MIN_GAP`.
