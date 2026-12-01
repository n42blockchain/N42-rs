# v1.4 cross-client spec draft: signed view reports, signed justify, failed-aggregate cache

**Status: DRAFT (2026-11-30). Proposed by n42-rs, for n42-58 to adopt as amendments to
`docs/MIXED_PRODUCTION_STANDARD.md`. Rulings of n42-58 applied, 2026-11-30; open for cross-client review.
Nothing here is normative until adopted. No client implements it.**
Base: main `a328a0100`. Clients: gov5 (Go), n42-26 and n42-rs (Rust).

Scope: three of the items under "DEFERRED to v1.4" in `docs/MIXED_PRODUCTION_STATUS.md` (lines 850-866):

| # | Item | Source | Wire change | Activation |
|---|---|---|---|---|
| V14-1 | Signed view report for a journal-less validator (AM43's "nonce-signed status extension", vector V14) | STATUS 853, 863-866; STANDARD AM43 rule 1 | new req/resp protocol, new signing phase 7 | per peer (no fork) |
| V14-2 | The proposer signs the justify (AM44 item 3's residual) | STATUS 860-862; STANDARD AM44 item 3 | none in the codec; new signing phase 6 | Profile 2 only |
| V14-3 | Cache failed aggregate checks (junk QCs above the lock) | STATUS 860-862; STANDARD AM44 item 2 | none | local rule |

Conventions (all from the code as it is today, checked on both sides):
- `base(phase, view)` is the 56-byte H2-v4 domain: `"N42H2V4"` ‖ phase (u8) ‖ chain_id (u64 LE) ‖
  genesis_hash (32) ‖ view (u64 LE). n42-rs `crates/n42/h2-primitives/src/consensus/h2_v4.rs`, gov5
  `internal/consensus/hotstuff/interop_v4.go` (`h2V4Base`). Phases in use: 1 Proposal, 2 Vote, 3 Commit,
  4 Timeout, 5 NewView. This draft takes **6 = ProposalV2** and **7 = ViewReport**.
- Signatures are BLS12-381 min-pk, gov5's POP ciphersuite (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`).
- `qc_ssz(q)` is gov5's QC encoding (`encode_h2_qc`: view u64 LE ‖ u32-LE-prefixed block hash ‖ u32-LE-prefixed
  aggregate ‖ u32-LE-prefixed bitmap; bitmap = u16 LE count ‖ LSB-first bits). `keccak256` as in AM39.

## Test vectors and how to regenerate them

All bytes below come from running code: the real codec (`n42-h2-wire`) and blst (`n42-h2-primitives`). Nothing
was written by hand.

```bash
cargo run -p n42-h2-wire --example v14_vectors > crates/n42/h2-wire/testdata/v14_draft_vectors.json
```

Generator: `crates/n42/h2-wire/examples/v14_vectors.rs`. Full output (every preimage, signature, QC encoding and
accept/refuse flag): `crates/n42/h2-wire/testdata/v14_draft_vectors.json`. The output is deterministic (BLS
signing is deterministic; keys come from a fixed seed). The tables quote the values a second implementation
checks first; the JSON holds the rest.

Common inputs:

| Field | Value |
|---|---|
| chain_id | 1143 |
| genesis_hash | `keccak256("n42-v14-vector-genesis")` = `0x2b4229290acbac5180ee92ef71213de8535057a3053d14f7291c3440931e3a32` |
| keys | n = 4, quorum 3; `sk_i = KeyGen(ikm = keccak256("n42-v14-vector-key" ‖ u8 i))`, i = 0..3 |
| pk_0 | `0xb8974de2e8985dc12c426d4f7724f3c1b617f91f5d1261cf4323e6401d08bf4f0ff3acf51906e0d7555602465e5d4d33` |
| pk_1 | `0x918afc85cff2ade8ebf32c99ef0e9e10ee149d9abd5b35dcea14088e8bed6d9c796f3efe1ad5cccc15f9d4f36710bbb1` |
| pk_2 | `0xa47239a60761d412b8460f9d89844c13d6f7d2f82b8c0cb7d1b88f5d9cea2b54f3632c161e02a72724d33c6cbba750d9` |
| pk_3 | `0xa5c6ff24692dca568678e9cb085db94e48e9a5675e90fbd6ca1ce4c512e382b71d3f0587cc5f42233465d43842bde72f` |
| set_id | `keccak256(pk_0 ‖ pk_1 ‖ pk_2 ‖ pk_3)` = `0xf0eb63ab4c4bf69bece3681c0cded421a967409676fbd4d8bfd66d818587e787` |

All QCs in the vectors are Round-1 QCs (aggregate over `vote_signing_message` = `base(2, view) ‖ block_hash`).

---

## V14-1: signed view report (AM43's deferred extension)

### Motivation

AM43 (STANDARD "## Amendment AM43", rule 1) has a validator that starts without its consensus journal take a vote
floor `W0 + 2`, where W0 is the highest certificate view reported by at least 2f+1 other members, but only from
replies that are signed over a fresh nonce: a gossiped or pushed message cannot tell "m says this now" from "m
forwarded its own old message" (AM43, "Why a nonce"). The extension was deferred (STATUS 853), so v1.3 runs the
interim: the operator passes `--consensus.vote-floor` (rule 7), otherwise the node only sends Timeouts and logs
`journal missing, no floor source, abstaining`. That needs an operator at every wiped restart, and a fresh fleet
needs `--consensus.vote-floor 0`. V14-1 gives the node the floor from its peers instead.

### Why not an optional field on `/rpc/status/1/ssz_snappy`

AM43 rule 1 describes the extension as "an added optional field" on the status message. The code says that would
break the handshake with every v1.3 peer:
- n42-rs `crates/n42/h2-net/src/status.rs` `Status::from_ssz` refuses any length other than 72 bytes;
- gov5 `proto/sync_pb/generated.ssz.go` `Status.UnmarshalSSZ` hands `buf[o1:]` (everything after the second
  offset) to the fixed-size `H256.UnmarshalSSZ`, so trailing bytes fail the decode;
- gov5 drops a peer whose status exchange fails (`reValidatePeer` / goodbye, see the module doc of `status.rs`).

So V14-1 is a **separate request/response protocol**. A v1.3 peer does not negotiate it, the stream open fails,
and that peer simply does not count toward W0. The status handshake is unchanged.

### Wire

Protocol id: `/rpc/view_report/1/ssz_snappy`. Framing exactly as the status RPC (status.rs module doc): request
`varint(len) ‖ snappy-framed(body)`, response `0x00 ‖ varint(len) ‖ snappy-framed(body)`; any other response code
is "no reply". One request, one response per stream.

Request body: `nonce` (32 bytes). The requester draws it from a CSPRNG after it started, one per collection round
(the same nonce may go to all peers of that round).

Response body (all integers LE, as in the H2 codec):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version = 1 (anything else: no reply) |
| 1 | 4 | member index m (u32) |
| 5 | 8 | v_m (u64): the responder's current view, capped at `cert.view + 1` |
| 13 | 1 | cert_kind: 1 = Round-1 QC (Vote domain), 2 = CommitQC (Commit domain), 3 = TC |
| 14 | 4 | cert_len (u32), at most 4096 |
| 18 | cert_len | cert: `qc_ssz` for kinds 1-2, the TC codec of `NewView.timeout_certificate` for kind 3 |
| 18+cert_len | 96 | signature of m |

Exactly that length; trailing bytes refuse the reply.

Signed preimage (129 bytes), signed with m's consensus key:

```
base(7, v_m) ‖ "N42P1VIEW" ‖ nonce ‖ keccak256(cert_kind ‖ cert)
```

### Semantics

Responder (any validator running a v1.4 binary; it needs no journal of its own to answer):
- answers with its current view and its highest certificate. If that certificate is below `view − 1` (a node can
  enter a view on f+1 Timeouts, AM33(b)), it reports `v_m = cert.view + 1`. It never reports a certificate it has
  not verified.
- rate-limits per peer (proposal: one reply per peer per second; excess requests get no reply). Signing a view
  report has no safety meaning: phase 7 cannot verify as a vote, commit, timeout or proposal.

Requester (a node in the AM43 situation: no AM35 vote/lock record and no E7a timeout view, and no operator floor):
a reply counts toward W0 only if all of these hold:
1. m is a member of the current validator set and m is not this node;
2. the signature verifies over the preimage with **this node's nonce of this round**;
3. the certificate verifies and is recent enough for v_m:
   - a QC (kind 1 or 2): its aggregate verifies in its domain (Vote or Commit) and `qc.view >= v_m − 1`;
   - a TC (kind 3, accepted by n42-58's ruling): its aggregate verifies over `base(4, tc.view)`, its HighQC
     verifies with `high_qc.view < tc.view`, and `tc.view >= v_m − 1`. The bound is the same as for a QC because
     the evidence is the same: a QC for view c and a TC for view c each let any holder enter c + 1, so either
     shows the fleet reached `cert.view + 1 >= v_m`. The HighQC inside the TC is not a second certificate for
     W0; only `tc.view` counts.

W0 is the highest `cert.view` (a QC's view or a TC's view) over counted replies from at least 2f+1 distinct other members (AM43 rule 1). AM43
rules 2-7 apply unchanged: floor W0 + 2, Timeouts allowed, floor persisted with the first journal write,
damaged journals refused, operator floor wins when given and never lowers an existing journal floor. A requester
that cannot collect 2f+1 counted replies keeps retrying (proposal: every 2 s with a fresh nonce) and keeps the
v1.3 behaviour meanwhile (Timeouts only, the abstaining log line).

Activation: none needed. A v1.4 binary serves the protocol on every profile and uses it when it has no journal.
Fleets of mixed v1.3/v1.4 members collect from the v1.4 ones only; with fewer than 2f+1 of those the operator floor
stays necessary.

### Safety and liveness

AM43 rule 2 already carries the proof: any 2f+1 responders among the other n−1 members share a correct member with
the n−f signers of the fleet's highest certificate C_max, and that member is at view ≥ C_max with a certificate
≥ C_max − 1, so W0 + 2 ≥ C_max + 1 ≥ V (the wiped key's last voted view). What V14-1 adds is that the correct
member's report is **current**: its signature covers a nonce drawn after the requester started, so it cannot be a
replay of an older report, and it covers the certificate's digest, so a relaying peer cannot swap in a lower
certificate (AM43's text signed only the nonce and v_m; see "AM43 erratum" below). Faulty members can only raise W0
(a higher genuine certificate), which costs views, never safety. Liveness: as AM43 (needs 2f+1 other members
reachable; at n = 3f+1 that is all of them).

### AM43 erratum (ruled by n42-58, 2026-11-30: all three points agreed)

AM43 rule 1 writes the preimage as `"N42H2V4" ‖ "N42P1VIEW" ‖ nonce ‖ v_m (8 bytes BE)`. The erratum replaces it
with the preimage above, `base(7, v_m) ‖ "N42P1VIEW" ‖ nonce ‖ keccak256(cert_kind ‖ cert)`, which changes three
things:
1. it uses `base(7, v_m)`, which adds the chain identity (chain id and genesis hash) that every other H2-v4
   signature carries, and gives the report its own phase byte;
2. the view is **little-endian**, as everywhere else in the H2-v4 domains (AM43's BE is the only BE integer in a
   consensus preimage);
3. the certificate is bound by its digest, so a relay cannot replace it.

AM43 rule 1's "an added optional field" on `/rpc/status/1/ssz_snappy` is replaced by the separate protocol above
(see "Why not an optional field"). AM43's acceptance check also gains the TC case of rule 3 above.

### Vector V14 (replaces AM43's V14 outline)

Member m = 2 replies to `nonce = keccak256("n42-v14-vector-nonce")`
= `0x9c7d51d341025e206fe20afb83670a05c007c601da958fb41a334a4a2fb30775` with v_m = 41 and a Round-1 QC at view
40 on `keccak256("n42-v14-vector-block-40")`, signers {0,1,2}.

| Item | Value |
|---|---|
| cert (151 bytes) | `json: item1_view_report.cert_ssz` |
| preimage (129 bytes) | `0x4e343248325634 07 7704000000000000 2b4229290acbac5180ee92ef71213de8535057a3053d14f7291c3440931e3a32 2900000000000000 4e3432503156494557 9c7d51d341025e206fe20afb83670a05c007c601da958fb41a334a4a2fb30775 d113bb032665dc6fe05b47a56f178b0fbb7c65a08fd50060dc283aa6e528d1fe` (spaces added between fields) |
| signature | `0xa74f7a4a7d117f624d7b9cd41b9dbd673f516ca68bc5eba3c87aefb752677eda4ba73daa30a61db14bd17267f63592850eb287c6cbd64f691c68d06d4101ee470e610d5320d8d9303b70994faba9d8bb2e9ef9ac0dc58e6955c0f821054c3a12` |
| response body (265 bytes) | `json: item1_view_report.response_body` (begins `0x01 02000000 2900000000000000 01 97000000 ...`) |

Expected results (all produced by the generator):
- accept: signature verifies for pk_2, nonce is ours, cert verifies and 40 ≥ 41 − 1;
- refuse, wrong nonce: the same reply checked against `keccak256("n42-v14-vector-other-nonce")`;
- refuse, another member's signature: the preimage signed by sk_1, presented as m = 2;
- refuse, swapped certificate: the reply with its cert replaced by a genuine QC at view 39 (signers {0,1,3}) under
  m's original signature (the digest no longer matches). Full bytes: `item1_view_report.swapped_cert` (the reply as
  received, the preimage a verifier builds from it, and m's original signature);
- refuse, low certificate: m = 2 itself signs a report with the view-39 QC; the signature verifies but
  39 < 41 − 1. Full bytes: `item1_view_report.low_cert` (reply, signed preimage, signature).

TC case (`item1_view_report.tc` in the JSON): member m = 1, same nonce, v_m = 41, cert_kind 3, a TC at view 40
(signers {0,2,3}, bitmap `0x04000d`) whose HighQC is the view-39 QC above. The generator checks its 270 TC bytes
against the real codec by finding them inside an encoded NewView.

| Item | Value |
|---|---|
| cert (270 bytes) | `json: item1_view_report.tc.cert` |
| preimage (129 bytes) | `json: item1_view_report.tc.preimage` (phase 7, v_m 41, same nonce, digest over `0x03 ‖ cert`) |
| signature (sk_1) | `0x973dfa340c3214f9d6bcba7b00eb0c78bf6d44d87efc742bdec0c826dc416e7957f10410658b13d00c8e6e1159b0c1ee027053b2f2ad3fb31e2eb2aedf27bb54d40b5fa08be2e2aca19f20450692ea00a2650f739a9c119a08d52052b3335df1` |
| response body (384 bytes) | `json: item1_view_report.tc.response_body` |

- accept: m's signature verifies, the TC aggregate and its HighQC verify, 40 ≥ 41 − 1; it counts W0 ≥ 40;
- refuse, the same TC bytes relabelled as cert_kind 1: m's signature no longer verifies (the kind is in the digest);
- refuse, low TC: m signs a report carrying a genuine TC at view 39 (HighQC at 38); signature and aggregate verify
  but 39 < 41 − 1.

### Open questions

1. Legacy (non-Profile-1) mode: STATUS 863-866 notes that rs and gov5 abstain on a fresh datadir in every mode,
   n42-26 only under Profile 1 (a fresh legacy datadir votes at floor 0). V14-1 proposes: every mode abstains
   without a journal and uses V14-1 or the operator floor. The knob name is SETTLED: `--consensus.vote-floor` in
   all three clients (n42-26 adds it as an alias of its `N42_CONSENSUS_VOTE_FLOOR`, review 2026-11-30).
2. RESOLVED (n42-58, 2026-11-30): a TC is accepted as the certificate, with the bound in rule 3.
3. Should a member that is itself journal-less (still collecting) answer? Proposal: yes; it reports only
   certificates it verified, and it is one of the at most f faulty-equivalent replies at worst.
4. Rate limit and retry interval values.

---

## V14-2: the proposer signs the justify

### Motivation

AM44 item 3 (STANDARD "## Amendment AM44"): "the proposer's signature does not cover the justify, so a relay could
otherwise substitute another genuine QC and withhold the vote". AM44 fixes the repeat case (a relayed repeat never
replaces the stored justify), but the residual is listed in STATUS 860-862: a relayer that races the leader's copy
and arrives **first** attaches another valid QC and costs the view. A wire change, so v1.4 / Profile 2.

What is signed today (n42-rs `h2_v4.rs` `proposal_signing_message`, gov5 `H2V4ProposalSigningMessage`, byte-equal):
`base(1, view) ‖ block_hash ‖ changes_hash` (120 bytes). The proposal payload (n42-rs
`crates/n42/h2-wire/src/h2_wire.rs` `H2Proposal`, kind 1) is `view ‖ block_hash ‖ justify_qc ‖ proposer ‖
signature ‖ prepare_qc (optional) ‖ tx_root_hash`. `justify_qc`, `prepare_qc` and `tx_root_hash` are unsigned.

The concrete attack: the block hash binds the parent, but not the view of the certificate on it. A parent that was
re-certified (AM38's re-proposal edge, a block certified in two views) has two genuine QCs. A relay that attaches
the older one makes honest followers see `justify.view < lock.view` (rank rule fails; the extends clause of AM44
item 3 covers only the cast-time re-check) or fail AM38 item 6's range `justify.view < header.view <= view`, so
they do not vote. A QC on the same (view, block) with another bitmap is harmless in meaning but still unbound.

### Wire and semantics

Payload: **unchanged**: kind 1, same codec, same fields. Only the preimage of `signature` changes.

ProposalV2 preimage (264 bytes):

| Offset | Size | Field |
|---|---|---|
| 0 | 56 | `base(6, view)` |
| 56 | 8 | epoch (u64 LE): AM40's set epoch, Profile 2 only (ruling 3); 0 until the set-change amendment defines it |
| 64 | 32 | block_hash |
| 96 | 32 | changes_hash (as today, AM40: keccak256 of the full next set, or zero) |
| 128 | 8 | justify_qc.view (u64 LE) |
| 136 | 32 | justify_qc.block_hash |
| 168 | 32 | keccak256(qc_ssz(justify_qc)) |
| 200 | 32 | keccak256(qc_ssz(prepare_qc)), or 32 zero bytes when absent |
| 232 | 32 | tx_root_hash |

The view and block of the justify are also written out in clear so a reader of the preimage need not decode the
QC; the digest binds the aggregate and bitmap too.

Follower order: (1) decode; (2) leader check; (3) the proposer signature over the V2 preimage built from the
**received** fields (one pairing); (4) the QC aggregate checks. A copy whose justify, prepare_qc or tx_root was
replaced fails step 3 and is refused as a forged message. It is **not** leader equivocation (the leader signed
nothing new), it does not occupy the view's proposal slot, and it carries no adoption duty (AM44 item 2: its QC was
never verified). Two copies that pass step 3 are equal in every signed field, so AM44 item 3's repeat rule holds
trivially.

Leader: signs after its justify is final, which AM38 item 6 already requires (the range check is done against the
justify it actually sends). Re-signing on a rebuild (AM38 item 6 "rebuild once per view") is a new signature over
the new justify; the old one was never sent.

Activation: **Profile 2 only.** V14-2 activates only with Profile 2; legacy (non-Profile-1) geneses are out of
scope and keep the v1.3 proposal signature. The phase byte differs (6 instead of 1), so a v1.3 signature never verifies as V2
and back. A v1.3 binary must refuse a Profile-2 genesis, so no chain mixes the two rules; a Profile-1 chain keeps
phase 1 forever. n42-58 ruled that each client proves the refusal with a test:

| Client | Test | Commit | Result |
|---|---|---|---|
| n42-rs | `n42-qmdb-reth` `profile1_digest::tests::a_profile_2_genesis_is_refused` | `6a3967dd1` on branch `test/am39-refuse-profile2` (from main `a328a0100`) | PASS (`cargo test -p n42-qmdb-reth --lib a_profile_2_genesis_is_refused`) |
| gov5 | open (review pending) | | |
| n42-26 | proven by test; its codec and BLS also reproduce every vector of this draft | `8e4f285` on branch `test/v14-draft-vectors` | PASS (n42-26 review, 2026-11-30) |

What the rs test shows: mxa1-am39 with `n42Profile` = 2 and `extraData` = the digest of its config under encoding
version 2 is refused by the chain-spec parser and by the strict start-up check
(`genesis config n42Profile = 2: this node implements profile 1 only`); the profile-1 original loads; a profile-1
config whose `extraData` is a version-2 digest is refused as a digest mismatch (`is not the configDigest`).
Note: the refusal comes from the `n42Profile` value (`profile1::profile1`, `UnsupportedProfile`), not from reading
the digest's version byte. The version byte exists only inside the hashed preimage, so no client can read it back
from a genesis; a node recomputes the digest under the one version it implements and compares. The other clients'
tests should assert both refusals the same way. A v1.3 peer that somehow sees a V2 proposal reads a bad proposer
signature and drops it (AM44 item 2 lists that as a rejection before QC verification).

### Safety and liveness

Safety is unchanged: the vote rule, lock and commit rules are the same; V2 only removes inputs a relay could
choose. Liveness improves: a follower's vote depends only on what the leader chose, so a correct leader's view can
no longer be lost to a racing relay. The leader cost is one hash of its QC (~150-4,200 bytes) per proposal.

### Vectors

Leader 3, view 12, block `keccak256("n42-v14-vector-block-12")`, epoch 0, changes_hash 0, tx_root
`keccak256("n42-v14-vector-txroot-12")`, no prepare_qc. Parent `keccak256("n42-v14-vector-block-11")` has two
genuine view-11 QCs: A (signers {0,1,2}, bitmap `0x040007`) and B (signers {1,2,3}, bitmap `0x04000e`).

| Item | Value |
|---|---|
| keccak256(qc_ssz(A)) | `0xe3034fcb8d2c16d2171e1c3b967fad88245672c85149cc61d17c869d6d893d64` |
| keccak256(qc_ssz(B)) | `0xcb0ed31d987fd0ef1d82ac83459fad58947821285e301cee28e2c87c6481c6f8` |
| V2 preimage with A | `json: item2_proposal_v2.v2_preimage` (begins `0x4e34324832563406`) |
| V2 signature (sk_3) | `0x85e1aacd7de1fa83fc907ec28f959607de51a985233bd6c877d04644616956bb12d91ed08827ec915788380295d6eafb12640323acc26257535daa27b7e6fd9bd43efaf07a8c743e3c7a30a971a1fd7ec9b3812321dd4af1e3a011ee58f5a92d` |
| full kind-1 message with A | `json: item2_proposal_v2.proposal_wire_kind1` |
| v1.3 preimage (phase 1) | `json: item2_proposal_v2.v13_preimage` |

Expected: both A and B verify as QCs; the V2 signature verifies with A; the same message with B in place of A is
refused (the preimage now carries B's digest); the v1.3 signature does not cover the justify, so it survives the
same swap (the residual, reproduced); and a v1.3 signature does not verify under V2.

### Open questions

1. RESOLVED (n42-58, 2026-11-30): the epoch slot is tied to AM40 and exists on Profile 2 only; its value is the
   set epoch the Profile-2 set-change amendment defines (0 until then).
2. Should tx_root_hash and prepare_qc be bound? This draft binds them: they are proposal fields a relay can edit
   today, and binding costs 64 bytes of preimage. gov5 and n42-26 to confirm neither client mutates them after
   the leader signs.
3. Alternative activation: a fork time (`proposalV2Time`) on Profile 1. n42-rs prefers Profile 2 only, since
   AM40 already makes Profile 2 the wire-change profile.

### Non-issues (ruled by n42-58, 2026-11-30; do not "fix")

The TC carried in a NewView and the HighQC carried in a Timeout are not covered by their sender's signature
(NewView signs `base(5, view)`, Timeout `base(4, view)`). This is not a gap. Per the HotStuff-2 paper both are
self-certifying: each is an aggregate of 2f+1 signatures and is verified on its own (AM38 item 1), so whoever
relays it, it proves what it says, and the sender's signature would add no safety. A relay that swaps in another
genuine TC or HighQC only changes which valid evidence a node sees. The one exception is the proposal's justify
(V14-2): there the signature binds the proposer to the content it chose, and a follower's vote depends on that
choice (rank rule, AM38 item 6 range), so the binding matters for liveness.

---

## V14-3: cache failed aggregate checks

### Motivation

AM44 item 2 makes it a MUST to verify and adopt every QC above the lock, on every path, including late and refused
messages; the cost bound is "verify only above the lock". A QC above the lock is cheap to forge (any view number,
a valid bitmap, any G2 point), and one forged QC can be embedded in many messages: a proposal's justify or
prepare_qc, a Timeout's HighQC, a Vote's or Timeout's high_tc, a NewView's TC, a Decide. GossipSub's message-id
de-duplication does not help, because the enclosing messages differ. Each copy costs an aggregate pairing check
(plus the public-key aggregation over the bitmap). STATUS 860-862 asks for a cache of failed checks.

### Rule (SHOULD; local)

A node keeps an in-memory cache of aggregate checks that **failed**:

```
key = keccak256("N42V14QCFAIL" ‖ set_id ‖ u32 LE len(msg) ‖ msg ‖ aggregate_signature ‖ signers_bitmap)
```

- `msg` is the exact signing message the aggregate was checked against (`base(phase, view) ‖ ...`), so the domain
  (Vote, Commit, Timeout), chain identity, view and block are all in the key;
- `aggregate_signature` and `signers_bitmap` are the raw bytes from the wire;
- `set_id` identifies the validator set the bitmap was resolved against: Profile 1, keccak256 of the genesis set's
  48-byte public keys in index order; Profile 2, the epoch's set (AM40), so a failure in epoch e never blocks
  epoch e+1.

Before an aggregate check the node looks the key up: a hit means "invalid", with no BLS work. After a check that
fails, it inserts the key.

The key format is informative: it is local, and another client may key differently, provided it keys on at least
the signing message, the aggregate bytes, the bitmap bytes and the set.

What is cached: only a `fast_aggregate_verify` that returned false on a well-formed input whose bitmap resolved
completely against a known, final set.

What must NOT be cached:
1. a failure that depends on a set not yet known or not final: a QC for an epoch the node has not switched to
   (Profile 2: before the epoch-change proof arrives), or any check done against a provisional set;
2. a failure from a local fault: a public-key cache miss, a worker pool error, a timeout, an out-of-memory guard;
3. a QC as a whole when the **enclosing** message failed (bad sender signature, wrong leader, equivocation): the key
   is the QC's own check, inserted only when that check ran and failed;
4. successes: a positive cache, if a client has one (n42-rs memoizes verified header QCs in the sync prescreen),
   is a separate structure; a hit in the failure cache never means "valid".

Cheap refusals (decode errors, a bitmap whose count differs from the set size, fewer than quorum signers, a point
that fails subgroup or deserialization checks) need no cache and are not inserted (proposal; caching them is
harmless but pointless).

Bound and eviction (proposal): at most 4,096 entries (32-byte keys, ~128 KiB), FIFO or LRU; entries whose view is
at or below the node's lock may be dropped early, since AM44 item 2 never verifies such a QC again. In memory only:
never persisted, cleared on restart.

What the cache does not do: it removes the cost of **replays** of one junk QC, not of fresh junk (each new random
aggregate is a new key). Fresh junk is bounded by the peer, not the cache. Rule
(ruled by n42-58, 2026-11-30, amended by n42-26's review):
- a node MUST never act on a QC whose aggregate check failed (no adoption, no vote, no view entry, no commit);
- against a **known, final** set, the message carrying it SHOULD be `Reject` at gossip (GossipSub P4 penalty on
  the peer that sent it); a req/resp reply with one counts against the peer the same way. n42-26 checks
  aggregates only in the engine today (so it acts on nothing but does not penalise at gossip) and moves the
  check to gossip validation in v1.5;
- a QC that cannot be checked because its set is **unknown** (a future epoch, Profile 2) is `Ignore`, not
  `Reject`: the peer may be ahead, not faulty. This is the same line as rule 1 of "must NOT be cached".

### Wire and semantic contract

No wire change, no activation. The one semantic contract: the cache is a memo of a deterministic predicate
(`fast_aggregate_verify` on fixed inputs against a fixed set), so it must never change an accept/refuse outcome. A
cache hit counts as "not verified" for AM44 item 2: nothing to adopt.

### Safety and liveness

Safety: the cached predicate is deterministic and the key holds every input of it (message, aggregate, bitmap,
set), so a hit returns exactly what a recomputation would. A valid QC can only be refused if it collides with a
failed one under keccak256. Liveness: a valid QC that shares view, block, or even bitmap with a junk one has a
different aggregate, hence a different key (vectors below), so it is checked normally. Excluding set-dependent
failures (rule 1) keeps an early arrival from being refused for good after the set becomes known.

### Vector

View 20, block `keccak256("n42-v14-vector-block-20")`, set_id as above, Vote domain.

| QC | Bitmap | Aggregate over | aggregate_ok | cache key |
|---|---|---|---|---|
| bad | `0x040007` {0,1,2} | `keccak256("n42-v14-vector-junk")`, not the block | false | `0x1eb155adf42f9724e5ece290ae81d727e4106fc887cafaafe4a2d0398616d27e` |
| good_other_bitmap | `0x04000e` {1,2,3} | the block | true | `0x3b01a4e2c78594f287f335755e7dad88b538e3724f010b7f7829f96a778f4124` |
| good_same_bitmap | `0x040007` {0,1,2} | the block | true | `0x547350945a16b71c97d8b1a6766e744da51f028ee33c275e17d3ad971efbc707` |

The QCs' full bytes are under `item3_failed_aggregate_cache` in the JSON. Expected sequence for a unit test in each
client (count BLS calls):
1. check `bad` (e.g. as a Timeout's HighQC): miss, one aggregate check, false, insert;
2. check `bad` again inside another message (e.g. a proposal's justify): hit, refused, **zero** aggregate checks;
3. check `good_other_bitmap` (same view and block, another bitmap): miss, one check, true, not inserted;
4. check `good_same_bitmap` (same view, block **and** bitmap as `bad`): miss, one check, true;
5. a restart (new cache) and `bad` again: one aggregate check.

### Open questions

1. RESOLVED (n42-58, 2026-11-30; n42-26 review): never act on a failed QC (MUST); `Reject` against a known final
   set (SHOULD), `Ignore` against an unknown set (above).
2. Capacity: 4,096 is a guess sized for n ≤ 64 and a few views of junk; no measurement backs it.
3. Should a TC's failure be cached under the same rule? Its aggregate is over the single message `base(4, tc.view)`,
   so the same key applies with that message; proposal: yes. Its embedded HighQC is a separate entry.

---

## Gate (proposal, after adoption)

Per client: the unit tests named under each vector (V14-1 accept and four refusals, also round-tripping the
response body; V14-2 accept, swapped-justify refusal, and a relay-first test showing the follower still votes on the
leader's copy; V14-3 the five-step sequence). Then one mixed round: V14-1 as an AM37 leg with one member's journal
deleted between kill and restart and **no** operator floor (the fleet resumes within the stall bound, the member
logs `journal missing, vote floor <W0+2> (W0 from <k> members)`), and V14-2 on the first Profile-2 genesis, with a
relay proxy (Matrix group C) that re-sends proposals with the other genuine justify ahead of the leader's copy.
