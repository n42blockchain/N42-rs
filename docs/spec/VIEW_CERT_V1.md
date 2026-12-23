# VIEW_CERT_V1: view certificate by direct req/resp (the TC gap)

Cross-client rule, approved by n42-b2 on 2026-12-05 from draft 3 (rs; acked by gov5 and n42-26),
with draft 4's amendments (R3 ask spacing, R4 drop instead of buffering) and draft 5's (n42-b2
ruling (i) on the mxv1 findings: R2 serves any connected peer within a per-peer and a global limit,
R3 asks unmapped connected peers too; approved by n42-b2) and draft 6's (R2: the global limit
applies only to replies to peers not mapped to a member; approved; draft text sha256 e6e5cf88…205a)
and draft 7's (R3(a) also arms when the start view is set on a start without an AM42 announce;
approved in direction by n42-b2, acked by gov5 and n42-26; draft text sha256 74635034…bc38)
and ruling 57 (R2: the HighQC counts for the view a TC enters; it may be of the TC's view or above).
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
- TC(v) enters max(VAT(v), HighQC.view + 1) (ruling 57). VAT(v) is the first view of the next
  tenure: view_after_timeout with tenure 8, which respects epoch boundaries. The HighQC's view has no
  relation to v: a server offers a TC whose HighQC is of view v or above. Vectors:
  `crates/n42/h2-wire/testdata/v14_ruling57_vectors.json` (`view_cert` in each `responder` case).

So TC(v) ranks above QC(v') for every v' in [v, VAT(v) − 1]. This is n42-26's
`ViewTiming::enter(kind, view)`.

On a request for view `v`, the server answers with its highest-ranked certificate, a QC or a TC, if
`enter(cert) > v`. Otherwise it answers RESOURCE_UNAVAILABLE.

A TC(v) with VAT(v) ≤ V and a HighQC of exactly view V moves an asker in V nowhere and only raises its
lock in place (R4), although `enter` is V + 1: in the second `responder` case of the vectors `enter` is
41, and an asker in view 40 stays in 40.

- On a tie in `enter`, the server returns the QC, because it carries the block.
- A kind-2 Commit QC is returned with the changes_hash the server holds for it.
- It answers any connected peer. It MUST NOT refuse a peer only because it has not yet seen a
  consensus message from it, nor because it cannot yet map the peer to a member. (Amendment, draft 5:
  in mxv1 a server that had just started refused askers it had not yet heard from, which is exactly
  when R3(a) asks.) The reply is an unsigned certificate that verifies on its own, so serving a
  non-member reveals nothing a gossip subscriber does not see.
- Per-peer limit: at most one reply per peer per second, keyed by transport (libp2p) peer id.
- Global limit: at most G = 2 * (n - 1) + 8 replies per second in total to peers NOT mapped to a
  member, where n is the validator count of the set of the server's current view (14 at n = 4, 20
  at n = 7). G counts and applies only to those replies. A peer mapped to a member is limited only
  by the per-peer limit, so members get at most n - 1 replies per second between them, and many
  connected non-members cannot multiply the work or crowd out a member. (Amendment, draft 6: with G
  shared by everyone, about G stranger peer ids asking once a second each could use up G
  permanently and starve the members this protocol exists for. Residual: right after the server's
  own cold start, before a member is mapped, that member competes with strangers for G; this lasts
  only until its first signed message, and strangers are rare in the Profile-1 explicit-peer mesh.)
- The per-peer limiter is a bounded map with at least G + n entries. An entry older than 1 s limits
  nothing and may be evicted at any time, so a full map never forces a refusal that the two limits
  above would not make.
- A request over either limit is refused: the stream is closed or reset without a reply. Every
  refusal (limit, or anything else) is logged at debug level or above, rate-limited.
- Size caps are unchanged.
- It answers even under the E < S silence: the reply carries no new signature.
- It may reuse the persisted highest-QC/TC lookup that its view_report server already does.

### R3. Client triggers

A Profile-1 validator in view `v` asks for view `v` as follows. "Ask" in (a) and (b) means: ask
every member it can map to a connected peer, AND every connected peer it cannot yet map to a member
(amendment, draft 5), at most n such unmapped peers per ask step, rotating through them across steps.
A member whose mapping is not yet learned is therefore still asked.

- (a) At start: while it is still in its start view, it asks each peer (in the sense above) as soon as
  that peer's connection is up. This is per peer, not at a fixed instant: restarts dial for 1-3 s, and in
  mxb1 and mxb2 gov5's m0 ran alone for 37 s. It applies once AM42 has announced its Timeout for
  `v`, or, on a start without an AM42 announce (journal-less or CP1), when the start view is set.
  This covers case B. (Amendment, draft 7: in mxv2 Q5 a cold-started member below its vote floor
  announced no AM42 Timeout, so (a) never armed and it asked nobody.)
- (b) After its own Timeout(v): whenever it has sent its own Timeout(v) and is still in `v`, it
  asks (in the sense above) at 1 s, 3 s and 7 s after that Timeout, then every 8 s while still
  in `v`, bounded by the armed timeout of `v`.
  - "Its own Timeout(v)" includes one sent by the local timer, by the AM33(b) f + 1 join, or by
    AM42.
  - This covers cases N and Q4, where the TC forms from the asker's own Timeout after (a) has
    already run. It also covers an asker that timed out before the others did.

Limits:

- The client sends at most one request per peer per scheduled ask. Over a 60 s view that is at
  most 10 requests per peer, well under the server's 1/s/peer.
- A client never sends two requests to the same peer less than 1.05 s apart. An ask that would
  fall earlier is delayed to that spacing, not skipped. It is cancelled with the other pending asks
  when the view advances. (Amendment, draft 4: without it, the server's 1/s limit could drop the
  1 s R3(b) ask after an R3(a) ask, adding about 2 s of stall.)
- When the view advances by any path (a gossiped TC or QC, or a view_cert reply), every pending ask
  is cancelled, including any scheduled retry.

In normal operation a TC forms within milliseconds of the f + 1-th Timeout, so (b) costs nothing.
It only spends messages in views that are already lost.

### R4. Receipt

A certificate received by view_cert is verified exactly like the same certificate received by gossip:
same domain, the set of its own epoch, quorum, and canonical encoding. It is then processed through
the same path: highQC and lock update, view advance, and AM38 rules. Ruling 57 does not change that
path: a TC whose VAT is not above the asker's view moves no view, and its HighQC is taken as AM48 1.2
says.

- A reply that cannot be verified yet (for example, its validator set is unknown) is dropped, not
  buffered, and the next ask retries. It is never a penalty. (Amendment, draft 4: it replaces "the
  same buffering as gossip"; gov5 and rs drop it, like gossip's piggybacked-TC path. On Profile 1,
  gov5 resolves every view to the genesis set.)
- A verified reply may only advance the view and raise highQC and the lock. It never makes the
  asker sign anything beyond what the same certificate received by gossip would make it sign.
- A reply with `enter(cert) ≤ v` is ignored without penalty: the server may have moved on only to
  `v`, or the reply may arrive late.
- A certificate that fails verification counts as one misbehaviour of the peer that sent it, as for
  gossip, at the transport-peer level when the sender is not mapped to a member.
- All of R4 applies whatever the sender: a reply from an unmapped peer is verified exactly as gossip,
  and an unverifiable or low reply from it is dropped without penalty, like any other.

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
- Node: `n42_h2_node::view_certs`; `h2_validator` enables it on Profile 1. The R2 limiter is
  `n42_h2_consensus::protocol::view_cert_limit::ViewCertReplyLimit`: one map keyed by libp2p peer
  id, an entry per allowed reply; entries a second old are evicted before every decision, so the
  entries left are exactly the last second's replies, and a full
  map holds only fresh entries. Each entry records whether its peer was mapped when answered;
  the unmapped ones are the global count. Its capacity is `G + n` of the largest set (4,096:
  8,198 + 4,096 = 12,294 entries).
  A refusal is logged at debug at most once a second, with the count suppressed. R3's unmapped
  peers rotate least-recently-asked first (`UnmappedRotation`); under R3(a) every peer whose
  connection comes up is asked once, mapped or not. A forged reply is counted against the
  transport peer id, so an unmapped peer is penalised the same way. R3(b) restarts on every
  own Timeout of the view (a repeat included), bounded by the timer that Timeout armed. R3(a) is
  bound to the view AM42 announces in. When AM42 announces no Timeout there (mxv2: a CP1 anchor
  start below its floor, "already voted in this view; no Timeout"), R3(a) opens without one: every
  peer already connected (members, at most n unmapped) is asked once at the announcement, because
  its connection came up before R3(a) could open, and later connections are asked as they come up
  (`ViewCertSchedule::on_start_without_timeout`; only in the start view, never once R3(a) opened on
  an own Timeout). The 1.05 s spacing is `VIEW_CERT_MIN_GAP`.
