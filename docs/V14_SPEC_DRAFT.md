# v1.4 cross-client spec: signed view reports, signed justify, failed-aggregate cache

**Status: ADOPTED 2026-11-30, AMENDED 2026-12-01 (join certificate; tenure-aware enter() and floor; n42-58).** Adopted by n42-58 (under the
owner's delegation) at `20dc9b60f`, with the vectors confirmed by all three clients (n42-26 `24774b6`, gov5 main
`afa3357e`); the amendment (join certificate, tenure-aware enter() and floor, check ids; vectors schema 5, sha256
`63afa7364cf3591a359bb06c34ef9bc218a63e0e5ef97fb467baee9db2498b20`) was merged into n42-rs main on 2026-12-01 under
n42-90's approval (the coordinator formerly n42-58). Re-checks: gov5 passes schema 4 by outcome (`feat/v14-view-report`
`d9cfaa7b`) and schema 5 by outcome and check id (`de289c69`); n42-26 passes schema 4 by outcome (`feat/v14-items`
`334665b`) and schema 5 by outcome and check id (`a480b3d`; its certificate refusal split into QcAggregate,
TcHighQc and TcAggregate); n42-rs passes schema 5 by outcome and check id (`crates/n42/h2-wire/tests/
v14_vectors.rs`). Proposed by n42-rs as amendments to
`docs/MIXED_PRODUCTION_STANDARD.md`. Implementation: V14-1 and V14-3 now (Profile 1); V14-2 with Profile 2. v1.4 is
not part of the testnet cutover: it follows as an upgrade after its own mixed round.**
Base: main `a328a0100`. Clients: gov5 (Go), n42-26 and n42-rs (Rust).

Review log:
- n42-58 rulings, round 1: AM43 erratum; Profile-2 refusal proven by test per client; ProposalV2's epoch slot tied
  to AM40; NewView TC and Timeout HighQC are non-issues; gossip outcome for failed QCs; TC accepted in V14-1.
- n42-26 review (its branch `test/v14-draft-vectors` `8e4f285`, against schema 0 of the vectors): vectors matched its
  codec and BLS; full bytes for the refusals; MUST/SHOULD gossip wording; vote-floor knob name.
- gov5 review of `504b3eb96` (gov5 branch `review/v14-spec-draft`, `c3c9c71d..7657f717`): vectors matched byte for
  byte; 14 points, each resolved below (the judgement calls among them by n42-58 round 3).
- n42-58 rulings, round 2 (on gov5 points 1-4): genesis QC is a valid certificate; canonical encoding is a MUST;
  changes_hash is always explicit; gossip MUST never act, SHOULD Reject, Ignore plus out-of-band penalty allowed.
- n42-58 rulings, round 3 (2026-11-30; "item A-H" below names the entry of the former "Open for n42-58" list): round 2's "W0 = 0 means floor 0" withdrawn on n42-rs's counterexample (the
  floor is W0 + 2 always); timing defaults, same-block re-signing, the AM40 list, cache capacity,
  journal-less responders and peer scoring decided; wire changes accepted (kind 8, `N42VIEWRPT`, the size caps at
  4,096 validators). No item of this draft is left open for n42-58.
- n42-58 correction to round 3, item B: the earlier c3 ruling stands. In v1.4 abstain-without-journal, and so V14-1,
  applies to Profile 1 only; legacy (non-Profile-1) geneses keep their current behaviour and are out of scope,
  including n42-26's fresh legacy datadir voting at floor 0. That risk is a v1.5 item (see "v1.5 items").
- n42-26 re-check of `f9a59cc6e`: no mismatch (its branch `test/v14-draft-vectors` `24774b6`; vectors file sha256
  `b18640d9...dff7`; 20 V14-1 entries, 5 accept and 15 refuse, plus V14-2 and V14-3).
- gov5 re-check of `20dc9b60f` (gov5 main `afa3357e`, codec + blst): no mismatch. Caps 662 / 1,292 / 1,438; all 20
  V14-1 entries with refusals at the same checks; V14-2 kind 8, the 296-byte preimage and identical signatures; V14-3
  keys and sequence. gov5's review points are all closed. With it the adoption condition is met.
- **Amendment 2026-12-01 (n42-58, final): join certificate.** n42-rs found V14-1's proof false for TC signers that
  entered a view by the weak-sync join (they hold no certificate of that view, counterexample under "Join
  certificate"). Ruled: report certificate kind 4, the JC; the invariant every signature rests on; its durability;
  the canonical JC encoding; the weak-sync join target as a MUST (n42-26 aligns as a v1.4 item); the rollout
  condition; a mixed-round leg with three members restarted at three different views. Vectors schema 2: every
  earlier vector byte-identical except the size caps, `refuse_over_cap` (rebuilt at the new cap) and the reason
  text of `refuse_unknown_kind` (same bytes; kind 4 is now the JC, so it fails at the JC decode); new file sha256
  `d3591126...a844` (superseded by schema 3 below). **V14-2, V14-3 and the strict-decode rule are unaffected.** n42-26 input taken: its two join
  paths install no certificate and drop the f+1 signatures on view change, and it proposes the JC journal record
  before the Timeout record (now the durability MUST).
- **n42-58 rulings on the amendment (on `f78904fcf`, final).** Durability stated as a MUST on what the journal holds
  before anything signed in w is sent, with the two new records "entered by TC" and "entered by JC" (a QC entry is
  covered by the durable lock); the invariant binds journal-less members, recorded as an erratum narrowing AM43
  rule 3; JC.view ≤ C_max agreed as written; **one JC encoding**, the grouped form (the form byte and the
  shorter-form rule of schema 2 dropped); the J bound defined. Vectors schema 3 (`n42-v14-draft-vectors-3`), file
  sha256 `fd29e27de6e815491b40eec1a6462df9766b6295948c4fbda016803b56fa2a01`: kind-4 vectors regenerated,
  `refuse_jc_non_canonical_form` dropped, `refuse_jc_views_not_ascending` and `refuse_jc_empty_group` added; against
  schema 1 every entry is byte-identical except the size caps, `refuse_over_cap` (rebuilt at the new cap: its body
  grew from 1,439 to 16,637 bytes) and the reason text of `refuse_unknown_kind` (same bytes, now `JC: empty group`).
- n42-26 re-check of `fc80d6a48` (schema 3, its branch `feat/v14-items` `66b205f`): PASS. Kind 4 implemented from
  this text, not the generator (AggregateVerify per view through its own multi-message verifier); all 30 item-1
  entries give the expected outcome and the accepted JCs re-encode byte for byte; mutations JC.view = min (no −1)
  and one message for all groups are caught. gov5's re-check is pending.
- n42-26 re-check of `1071d87df` (schema 4, its `feat/v14-items` `334665b`): PASS, no disagreements. Item 1's 32 entries
  (12 kind 4) recomputed; the tenure-8 block (3 accept, 4 refuse) through its own `view_after_tc`, refused under no
  rotation as expected; the three responder cases (max enter, then view, then QC > TC > JC); the 16 + 10 + 50 VAT rows;
  the property sweep with 0 violations and the t = 0 exception pinned. Mutations caught: TC enter = view + 1,
  highest-view responder, TC > QC tie order. Its decoder maps the two new JC refusals to its own reason texts
  (`signer out of range`, `view zero`); reason texts are informative, outcomes must match.
- **Tenure amendment (2026-12-01, gov5's finding, n42-58 final).** On Profile 1 every client rotates on timeout
  (A22), so a TC of view t enters `ViewAfterTimeout(t)`, up to t + tenure; "a certificate of view ≥ w − 1" and
  `W0 + 2` hold only at tenure 1, and every engine test ran at tenure 1. Ruled: `enter(cert)` (QC c + 1, genesis
  QC 1; TC VAT(t) for t ≥ 1; JC min(view_i)); the invariant and the journal record keep a certificate with
  `enter() ≥ w`, the **maximal** one (ties: higher view, then QC, TC, JC); `v_m = min(view, enter)`; check 5
  `enter(cert) ≥ v_m`; floor `VAT(N0)`; hand floors `VAT(q + 1)` (CP1, node-enforced), `VAT(L) + 1`, `VAT(F) + 1`.
  n42-rs tried to break it and found the responder rule (gov5 point A, the same): reporting the highest **view**
  lets a member that entered 16 by TC(9) report QC(9), enter 10 (counterexample under "Safety and liveness"); with
  the maximal-`enter()` report the proof closes. Vectors schema 4 (`n42-v14-draft-vectors-4`), file sha256
  `ac5172ec65773df68acd1afb1ba133c8794520b53222c0d4543dddd1dd492cc1`: every schema-3 entry byte-identical (63 of
  63 entries by sha256 of their canonical JSON; only the schema string changed), plus gov5's `refuse_jc_view_0` and
  `refuse_jc_signer_not_a_member`, `item1_view_report_tenure8` (tenure 8, epoch 200: rotated TC, unrotated QC,
  epoch clamp, mid-window JC, three responder cases) and `view_after_timeout` (the 16 sync-standard tuples and two
  tables). All three clients re-check V14-1 against schema 4 and add the VAT sweep.
- **Check ids (n42-90, 2026-12-01, ruled).** The reason text is informative, but a refusal must be for the right
  cause: every refuse entry carries a stable `check` id from the table in "Test vectors" (also given inline at each
  check), each client maps its own errors to the ids in its vector test, and an entry that fails several checks lists
  the set (four entries; table there). Vectors schema 5 (`n42-v14-draft-vectors-5`), file sha256
  `63afa7364cf3591a359bb06c34ef9bc218a63e0e5ef97fb467baee9db2498b20`: with `result.check` removed and the schema
  string ignored, the file is equal to schema 4 as JSON, entry by entry (87 of 87 second-level entries; every byte
  field, outcome, reason and derived value unchanged) apart from one new entry; 29 schema-4 refuse entries gained
  `check` (25 tenure-1, 4 tenure-8), 25 with one id and 4 with a set. New entry (n42-90): `refuse_tc_view_0`, a TC of
  view 0 with the genesis HighQC, check `tc_high_qc` (one id: the rs reference, gov5 and n42-26's
  `high_qc.view >= tc.view` all fire it, and its aggregate and bound pass), with the TC-of-view-0 refusal now stated
  at check 4. The first schema-5 file (`16a3c62d3`, without the new entry, sha256 `f6a42ad9...819b`) matched gov5 by
  check id. n42-rs asserts the id per entry (`crates/n42/h2-wire/tests/v14_vectors.rs`); gov5 and n42-26 add the
  mapping to theirs.

**Schema 5 (`n42-v14-draft-vectors-5`, check ids)** adds `result.check` to every refuse entry and the entry `refuse_tc_view_0`; nothing else changes.
**Schema 4 (`n42-v14-draft-vectors-4`, the tenure amendment)** adds the tenure-8 entries, the VAT tables and two JC
refusals; schema-3 entries are unchanged. **Schema 3 (`n42-v14-draft-vectors-3`, the JC amendment as ruled; schema 2
was its first draft with two JC forms)**
adds kind 4 and its vectors and raises the size caps; all three clients re-check V14-1. Before it, **the vectors changed after both reviews** (schema `n42-v14-draft-vectors-1`): the view report's tag, layout and
acceptance rule changed, and ProposalV2 gained a field. The V14-3 vectors and the justify QCs of V14-2 are
byte-identical to schema 0. gov5 and n42-26 need to re-check V14-1 and V14-2.

Scope: three of the items under "DEFERRED to v1.4" in `docs/MIXED_PRODUCTION_STATUS.md` (lines 850-866):

| # | Item | Source | Wire change | Activation |
|---|---|---|---|---|
| V14-1 | Signed view report for a journal-less validator (AM43's "nonce-signed status extension", vector V14) | STATUS 853, 863-866; STANDARD AM43 rule 1 | new req/resp protocol, signing phase 7 | Profile 1, per peer (no fork) |
| V14-2 | The proposer signs the justify (AM44 item 3's residual) | STATUS 860-862; STANDARD AM44 item 3 | message kind 8, signing phase 6 | Profile 2 only |
| V14-3 | Cache failed aggregate checks (junk QCs above the lock) | STATUS 860-862; STANDARD AM44 item 2 | none | local rule |
| V14-4 | Profile-1 environment allowlist (AM44's env check becomes an allowlist) | n42-58 ruling 2026-12-01, gov5 pin audit | none | Profile 1, at every start |

Conventions (from the code as it is today, checked in gov5 and n42-rs):
- `base(phase, view)` is the 56-byte H2-v4 domain: `"N42H2V4"` ‖ phase (u8) ‖ chain_id (u64 LE) ‖
  genesis_hash (32) ‖ view (u64 LE). n42-rs `crates/n42/h2-primitives/src/consensus/h2_v4.rs`, gov5
  `internal/consensus/hotstuff/interop_v4.go` (`h2V4Base`). Phases in use: 1 Proposal, 2 Vote, 3 Commit,
  4 Timeout, 5 NewView. This draft takes **6 = ProposalV2** and **7 = ViewReport**.
- Signatures are BLS12-381 min-pk, gov5's POP ciphersuite (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`).
- `qc_ssz(q)` is gov5's QC encoding (`encode_h2_qc`: view u64 LE ‖ u32-LE-prefixed block hash ‖ u32-LE-prefixed
  aggregate ‖ u32-LE-prefixed bitmap; bitmap = u16 LE count ‖ LSB-first bits, padding bits zero). `tc_ssz(t)` is
  the TC codec of `NewView.timeout_certificate`: view u64 LE ‖ u32-LE-prefixed aggregate, bitmap and `qc_ssz`
  of the HighQC. `keccak256` as in AM39.
- **QC domains.** A QC's aggregate is over `base(2, view) ‖ block_hash` (Vote domain, a Round-1 / Prepare QC) or
  `base(3, view) ‖ block_hash ‖ changes_hash` (Commit domain). The **genesis QC** is the canonical constant
  view 0, zero block hash, empty aggregate, empty bitmap (n42-rs `wire_bridge::is_genesis_qc`); it has no
  aggregate and is valid by definition wherever an embedded QC may be genesis. An **embedded QC** (a TC's HighQC,
  a proposal's justify) is admissible in the Vote domain or in the Commit domain with an explicitly carried
  changes_hash (zero on Profile 1), as gov5 does today; it is refused only after **every** admissible domain
  failed. `prepare_qc` is a Prepare QC: Vote domain only.
- **Canonical encoding (MUST, n42-58 round 2).** Every certificate a node hashes, caches or signs over is decoded
  and re-encoded with the codec and byte-compared; a non-canonical one (trailing bytes, a set padding bit, a
  bitmap whose count differs from the set size, the in-memory `[0, 0]` genesis bitmap) is refused. Every digest in
  this draft (`keccak256(cert)`, the V14-3 key) relies on it.
- **Strict decode (MUST, all clients, n42-58 at adoption).** Beyond the re-encode compare, a QC/TC decoder itself
  refuses a set padding bit in the bitmap and any trailing byte. gov5's DecodeQC was lenient on both (the re-encode
  compare still refused them, so outcomes matched); it becomes strict in gov5's v1.4 implementation.

## Test vectors and how to regenerate them

All bytes below come from running code: the real codec (`n42-h2-wire`: `encode_h2_qc`, `decode_h2_qc`,
`encode_message`) and blst (`n42-h2-primitives`). The generator also contains reference code for the draft's new
encoders, the view-report decoder and the requester's acceptance check, so every accept/refuse result in the JSON
is computed by running that check, with the reason it gives.

```bash
cargo run -p n42-h2-wire --example v14_vectors > crates/n42/h2-wire/testdata/v14_draft_vectors.json
```

Generator: `crates/n42/h2-wire/examples/v14_vectors.rs`. Output: `crates/n42/h2-wire/testdata/v14_draft_vectors.json`
(deterministic: BLS signing is deterministic and the keys come from a fixed seed).

**The HighQC of a TC** has a file of its own; the file above keeps its bytes (no entry of it has a HighQC at or above its TC):

```bash
cargo run -p n42-h2-wire --example v14_vectors -- ruling57 > crates/n42/h2-wire/testdata/v14_ruling57_vectors.json
```

sha256 `19218dbfcb95ffceacefbc01e82f080c132ce7781e7a5f6b0c0e1fb06203abc7`. Its `responder` cases give the certificates
a member holds, the one it sends (`chosen`) and the one that `ViewAfterTimeout` alone would have picked, with the bytes
of its `/rpc/view_report/1` and `/rpc/view_cert/1` answers; `requester` has the accepts and refusals; `round` has three
reports whose floor is 48.

**What must match (n42-90, 2026-12-01; ruled).** The `reason` text is informative only, but a refusal must be for the
right cause. Per entry:
- the outcome (accept or refuse) must match;
- for a refusal, the `check` id must match: each client maps its own error to an id of the table below in its vector
  test and asserts it (n42-26's `view zero` and `signer out of range` map to `jc_view_zero` and `jc_non_member`);
- for an accept, the re-encoded bytes and the derived values (floor, v_m, enter) must match.

`result.check` (schema 5) is on every refuse entry and nowhere else. It is a **string** when the input fails exactly
one check, and an **array** of ids, sorted, when it fails several; a client's id must equal the string, or be one of
the array. The generator derives it from the reference checker's error variant (`Refusal::check` in
`crates/n42/h2-wire/examples/v14_reference/mod.rs`), not from the entry name, and computes the array by evaluating
every check on its own, wherever the bytes allow it, with no order assumed (`failing_checks`). Two orders are part of
the rules and so are assumed: the size cap is checked before anything is decompressed or read (`over_cap` alone), and
a body that does not fill its layout exposes no field to check (`body_length` alone). Adding the field changed no
vector bytes (review log, schema 5).

Check ids (one per refusal path; each is also given where its check is defined):

| Check id | Spec check | Refused when |
|---|---|---|
| `over_cap` | Wire, size caps | the response body is longer than the cap (16,636 bytes); checked before decompression |
| `body_length` | check 1 | the body does not fill its layout, or bytes follow the signature |
| `version` | check 1 | version ≠ 1 |
| `non_member` | check 2 | m is not a member of the set, or is this node |
| `signature` | check 3 | m's signature (or its encoding) does not verify over the preimage with this round's nonce |
| `unknown_kind` | check 4 | cert_kind is not 1-4 |
| `changes_hash` | check 4 (kinds 1-4) | kind 1 or kind 4 carries a non-zero changes_hash; on H2-v4 also kind 2 or 3 (n42-b2 option A), checked before any pairing |
| `cert_encoding` | check 4, canonical encoding and strict decode (kinds 1-3) | the QC or TC does not decode strictly or does not re-encode to the same bytes (padding bit, trailing byte, wrong lengths) |
| `qc_aggregate` | check 4 (kinds 1-2) | kind 1: not the genesis QC and the aggregate fails in the Vote domain; kind 2: the aggregate fails in the Commit domain with the carried changes_hash, or view 0 |
| `tc_aggregate` | check 4 (kind 3) | the TC aggregate fails over `base(4, tc.view)` |
| `tc_high_qc` | check 4 (kind 3) | `tc.view` is 0, or the HighQC is not admissible as an embedded QC; its view has no relation to the TC's |
| `jc_length` | JC encoding | the JC ends inside its layout, or bytes follow the aggregate |
| `jc_no_group` | JC encoding | g = 0 |
| `jc_empty_group` | JC encoding | a group with count 0 |
| `jc_view_order` | JC encoding | group views not strictly ascending |
| `jc_signer_order` | JC encoding | signers not strictly ascending within a group |
| `jc_duplicate` | JC encoding | a signer appears twice (in two groups, or repeated in one, which is also `jc_signer_order`) |
| `jc_count` | JC encoding | not exactly f + 1 entries |
| `jc_non_member` | JC encoding | a signer index ≥ n |
| `jc_view_zero` | JC encoding | a group at view 0 |
| `jc_aggregate` | JC verification | AggregateVerify over `(pk_signer_i, base(4, view_i))` fails |
| `bound` | check 5 | `enter(cert) < v_m` |

Refuse entries that carry an id set (schema 5), all others carry one id:

| Entry | `check` | Why |
|---|---|---|
| `refuse_swapped_cert` | `["bound", "signature"]` | the swapped-in QC(39) is genuine but enters 40 < 41 |
| `refuse_tc_relabelled_as_qc` | `["cert_encoding", "signature"]` | the TC bytes do not decode as a QC |
| `refuse_jc_view_0` | `["bound", "jc_aggregate", "jc_view_zero"]` | the reused aggregate is over view 41, and min(view_i) = 0 enters 0 |
| `refuse_unknown_kind` | `["jc_duplicate", "jc_empty_group", "jc_length", "jc_non_member", "jc_signer_order"]` | a QC's bytes read as a JC break several JC rules; a decoder that stops at the first meets `jc_empty_group` |

V14-2 and V14-3 have no refuse entries: V14-2's vectors are booleans over signatures and QC domains, and a V14-3
cache hit refuses with the id of the aggregate check it memoizes. V14-2's own refusal paths have ids under "Wire and
semantics" of V14-2.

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
| size caps (4096 validators, computed) | QC 662 bytes, TC 1,292 bytes, JC 16,490 bytes, view-report body 16,636 bytes (`size_caps_4096_validators`; 1,438 before the JC amendment) |

---

## V14-1: signed view report (AM43's deferred extension)

### Motivation

AM43 (STANDARD "## Amendment AM43", rule 1) has a validator that starts without its consensus journal take a vote
floor `W0 + 2` (since the tenure amendment `VAT(N0)`, "Floor" below), where W0 is the highest certificate view
reported by at least 2f+1 other members, but only from
replies signed over a fresh nonce: a gossiped or pushed message cannot tell "m says this now" from "m forwarded its
own old message" (AM43, "Why a nonce"). The extension was deferred (STATUS 853), so v1.3 runs the interim: the
operator passes `--consensus.vote-floor` (rule 7), otherwise the node signs nothing and logs
`journal missing, no floor source, abstaining`. V14-1 gives the node its floor from its peers instead of an
operator.

### Why not an optional field on `/rpc/status/1/ssz_snappy`

AM43 rule 1 describes the extension as "an added optional field" on the status message. That would break the
handshake with every v1.3 peer: n42-rs `crates/n42/h2-net/src/status.rs` `Status::from_ssz` refuses any length other
than 72 bytes; gov5 `proto/sync_pb/generated.ssz.go` `Status.UnmarshalSSZ` hands everything after the second offset
to the fixed-size `H256.UnmarshalSSZ`; gov5 drops a peer whose status exchange fails. So V14-1 is a **separate
request/response protocol**; a v1.3 peer does not negotiate it and simply does not count toward W0.

### Wire

Protocol id: `/rpc/view_report/1/ssz_snappy`. Framing exactly as the status RPC: request
`varint(len) ‖ snappy-framed(body)`, response `0x00 ‖ varint(len) ‖ snappy-framed(body)`, one request and one
response per stream. **The body is not SSZ** despite the protocol suffix (kept for gov5's RPC stack); it is the
fixed little-endian layout below, which a client may wrap in an SSZ-shaped type.

Size caps (`over_cap`), checked on the varint **before** decompressing, and again on the decompressed length (it must equal the
varint): request exactly 32; response at most **16,636** (`REPORT_FIXED` 146 + the largest certificate, a JC at
4,096 validators with f + 1 = 1,366 distinct views, 16,490; computed by the generator; the TC cap is 1,292, the QC cap 662). Before
the JC amendment the response cap was 1,438.

Request body: `nonce` (32 bytes), drawn from a CSPRNG for each round (see "Rounds").

Response body (integers LE, as in the H2 codec):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version = 1 |
| 1 | 4 | member index m (u32) |
| 5 | 8 | v_m (u64) |
| 13 | 1 | cert_kind: 1 = QC, Vote domain (also the genesis QC); 2 = QC, Commit domain; 3 = TC; 4 = JC (join certificate, amendment 2026-12-01) |
| 14 | 32 | changes_hash: kind 2, the Commit-domain changes_hash of the QC; kind 3, the changes_hash for a Commit-domain HighQC (zero when the HighQC is Vote-domain or genesis, and on Profile 1); kinds 1 and 4, MUST be zero (`changes_hash`) |
| 46 | 4 | cert_len (u32) |
| 50 | cert_len | cert: `qc_ssz` for kinds 1-2, `tc_ssz` for kind 3, `jc_ssz` for kind 4, canonical |
| 50+cert_len | 96 | signature of m |

The body is exactly that long (`body_length`). Signed preimage (130 bytes), with m's consensus key:

```
base(7, v_m) ‖ "N42VIEWRPT" ‖ nonce ‖ keccak256(cert_kind ‖ changes_hash ‖ cert)
```

"No reply" on the wire is any of: the protocol not negotiated, the stream reset or closed without a response
chunk, a response code other than 0, no complete response within the reply timeout (default 5 s), or a body
refused by the checks below. A no-reply never counts toward W0.

### Semantics

**Responder** (any validator running a v1.4 binary, journal or not):
- sends the certificate with the **maximal `enter(cert)`** (see "Entering a view" below) that it has verified or
  formed, QC, TC or JC; on an `enter()` tie the higher view, then the QC, then the TC, then the JC (fewest pairings
  first). The value it reports never goes down. A certificate restored from its journal counts as held.
  *Tenure amendment:* the highest **view** is not the right choice once a TC enters a later window: at tenure 8 a
  member that entered 16 by TC(9) and also holds QC(9) (TC(9)'s HighQC, the same view) would report QC(9), whose
  `enter()` is 10, below the view it signed in (counterexample under "Safety and liveness").
  A node that holds only the genesis QC sends it (kind 1, n42-58 round 2). A journal-less node that is itself
  still collecting answers too (round 3): it reports only certificates it verified.
- sets `v_m = min(current view, enter(cert))`. `v_m < cert.view` is allowed (a node that adopted a late QC above
  the view it is in); the requester uses only `enter(cert)` for N0.
- answers a peer at most once per second (default); excess requests get no reply. **Any peer** is answered
  (n42-90 ruling 2026-12-03, replacing "members only"): the per-peer map is bounded, stale entries are pruned, and
  when it is full the oldest entry is evicted rather than the request refused; peers known to be members
  (configured, or from `ValidatorInfo.p2p_peer_id`) are always answered and never evicted for strangers. The
  membership proof stays v1.5 item 2. Phase 7 cannot verify as a vote,
  commit, timeout or proposal, so a report has no safety meaning for the responder.
- **Serve load (n42-90, 2026-12-01).** The per-peer limit bounds a server's work to (connected peers) x 1 report per
  second, one BLS signature each. A server **MUST NOT** add a global limit that can starve committee members: a
  stranger minting peer ids would then crowd out the one requester that matters, a restarting member collecting
  2f+1 reports, and a cost limit would become a liveness hole. No membership proof and no wire change in v1.4; the
  design for a limit, if one is ever needed, is the v1.5 item "View-report membership proof".

**Requester** (a node with no AM35 vote/lock record, no E7a timeout view and no operator floor). A reply counts only
if all hold:
1. it decodes under the caps and layout above (`over_cap`, `body_length`), version 1 (`version`), no trailing bytes
   (`body_length`);
2. m is a member of the validator set (Profile 1: the genesis set, AM40 rule 1) and not this node (`non_member`);
3. m's signature verifies over the preimage built with **this round's nonce** (`signature`);
4. the certificate kind is 1-4 (`unknown_kind`), and the certificate is canonical (`cert_encoding` for kinds 1-3; the
   `jc_*` decode ids for kind 4) and verifies:
   - kind 1: changes_hash is zero (`changes_hash`); the QC is the genesis QC, or its aggregate verifies in the Vote
     domain (`qc_aggregate`);
   - kind 2: the aggregate verifies in the Commit domain with the carried changes_hash (view > 0) (`qc_aggregate`);
   - kind 3: the TC aggregate verifies over `base(4, tc.view)` (`tc_aggregate`); its HighQC is
     admissible as an embedded QC (genesis, Vote, or Commit with the carried changes_hash) (`tc_high_qc`).
     **There is no relation between `high_qc.view` and `tc.view`.** A member that holds the PrepareQC of
     its view and then times out signs a Timeout whose HighQC is of that very view, so an honest TC can carry
     `high_qc.view = tc.view`. The rule holds for `/rpc/view_report/1` and `/rpc/view_cert/1` alike, and for a
     certificate restored from the own journal. A responder OFFERS such a TC. **A TC of view 0 is refused** by a
     check of its own (`tc_high_qc`, vector `refuse_tc_view_0`), so `enter()` is never evaluated at t = 0;
   - kind 4: changes_hash is zero (`changes_hash`); the JC decodes canonically against the set (see "Join
     certificate", ids `jc_length` to `jc_view_zero`) and its aggregate verifies (`jc_aggregate`); its view is
     `min(view_i) − 1`;
   - **on H2-v4 (Profile 1), a non-zero changes_hash is refused for kinds 2 and 3** (n42-b2's ruling, option A,
     2026-12-05): H2-v4 signs the Commit domain over the zero changes_hash only (gov5 `interop_v4.go`), so a
     carried non-zero hash names a domain no v4 certificate is signed in. It is refused with `changes_hash`, after
     the certificate decodes and before any pairing, the id kinds 1 and 4 use for a non-zero hash. For kind 3 this
     holds whatever the HighQC's domain: a Vote-domain HighQC never reads the hash, and is refused with a non-zero
     one all the same (vector `refuse_tc_vote_high_qc_nonzero_changes_hash_v4`). The rule is H2-v4's (gov5's
     profiles); a profile that signs validator changes keeps the carried hash. It is the same
     rule, through the same verification, as on every other path that verifies a Commit-domain certificate
     (gossip, headers, the Decide envelope, `/rpc/view_cert/1`);
5. `enter(cert) >= v_m` (`bound`), under the genesis's `leaderTenure` and `epochLength`. At tenure 1 this is the schema-3
   check `cert.view + 1 >= v_m` for every kind (a QC and a TC of view c both enter c + 1); at tenure > 1 a TC of
   view t enters `VAT(t)`, which can be up to t + tenure. For a JC it reads `min(view_i) >= v_m`, unchanged.

**Entering a view (tenure amendment, n42-58 final).** On Profile 1 every client rotates on timeout from view 0
(A22, `hotstuff.rotateOnTimeoutView` implied): a TC of view t moves its holder to `ViewAfterTimeout(t)`, the start of
the next tenure window, not to t + 1. So the view a certificate lets its holder enter is

| Certificate | `enter(cert)` |
|---|---|
| QC of view c (Vote or Commit domain) | c + 1; the genesis QC gives 1 |
| TC of view t (t ≥ 1; a TC of view 0 is refused at check 4, `tc_high_qc`) | `max(VAT(t), high_qc.view + 1)`, `VAT(t) = ViewAfterTimeout(t, leaderTenure, epochLength)`. Responder and requester both choose the best certificate by this value |
| JC | `min(view_i)` (= JC.view + 1) |

This value says what a report may carry and how the best certificate is chosen; it does not change which TC moves a
running member, which stays with AM48 1.3 on purpose: a TC whose VAT is not above the current view moves no view, and
its HighQC goes the way of AM48 1.2 (in place at or below the view, entering when above it).

**`ViewAfterTimeout` (VAT)** is the sync standard's section 10.4 rule (N42-SYNC-SPEC "Leader rotation on timeout";
gov5 `ViewAfterTimeout`, `internal/consensus/hotstuff/validator.go`; n42-rs `LeaderSelector::view_after_timeout`,
`crates/n42/h2-consensus/src/validator/selection.rs` 57-82, through `ConsensusEngine::view_after_tc`,
`state_machine.rs` 1425 at the pin `cc2b119c3` (1419 on main `14ba879b3`); n42-26 `view_after_tc`, `crates/n42-consensus/src/validator/selection.rs` 248-277),
a pure function of t and the genesis (`leaderTenure` T, `epochLength` E, rotation active):
- T ≤ 1 (0 reads as 1): `t + 1`, whatever E;
- otherwise the next window start `W = (⌊t / T⌋ + 1) · T`; if E > 0 and t ≥ 1, the first epoch boundary
  `B = (⌊(t − 1) / E⌋ + 1) · E + 1` (a boundary b has `(b − 1) mod E = 0`) replaces it when `t < B < W`;
- overflow: a window start that overflows u64 gives `t + 1`; VAT is defined for `1 ≤ t < 2^64 − 1` (AM34 refuses a
  certificate of the last view; at t = 2^64 − 1 gov5 and n42-26 return 2^64 − 1 and n42-rs's pure function wraps to
  0, which its engine maps to 2^64 − 1; no caller reaches it).

The proof needs two properties, for t ≥ 1 only: **VAT(t) ≥ t + 1** and **VAT is non-decreasing**. Both hold (each
of W and B is the least value of an arithmetic progression above t, and VAT is their minimum); every client tests
them by sweeping T ∈ {1, 2, 3, 8, 16} × E ∈ {0, 1, 7, 200, 256} × 1 ≤ t ≤ 20,000 (gov5: 0 violations; n42-rs:
`view_after_timeout_is_monotone_for_t_from_1`, also over the last 20,000 views below 2^64 − 1). At **t = 0** VAT is
not monotone with a small epoch (T = 8, E = 1: VAT(0) = 8, VAT(1) = 2, because the clamp needs t ≥ 1); the proof
never evaluates it there, because a TC of view 0 is refused and N0 ≥ 1 (the genesis QC enters 1).

On the testnet genesis (chain 1144: `leaderTenure` 1, `epochLength` 10,800) VAT(t) = t + 1 and every rule below is
the schema-3 rule. On the replay genesis (`leaderTenure` 8, `epochLength` 200) it is not.

**Rounds.** A round is one nonce sent to every member. A reply is valid only for the nonce of the round it answers,
and W0 needs counted replies from at least 2f+1 distinct other members **of one round**; replies never combine
across rounds. A round that does not reach 2f+1 is discarded and a new round starts with a fresh nonce (default
every 2 s). W0 is the highest `cert.view` and **N0 the highest `enter(cert)`** among the counted replies of the
completed round (N0 = W0 + 1 at tenure 1).

**Floor.** As AM43 rules 2-7: floor **`VAT(N0)`** (tenure amendment; at tenure 1 it is `N0 + 1 = W0 + 2`),
persisted before it holds for anything (rule 4), damaged journals refused, the operator floor wins when given and never lowers a journal floor. The floor is
**final** once persisted: no later round raises or lowers it (the node has a journal from then on, and AM38 item 9
applies). **A collected floor does not end the abstention.** The node signs nothing, Timeouts included, until it holds a
commit above the floor whose block and ancestors are durable here; what had arrived by then is handled first, and the
floor covers every view it shows. More than f such members stop the chain, also while they run; the way out is an
operator's floor.
Abstain-without-journal, and V14-1 with it, applies to Profile 1 only (c3, restated by n42-58's correction to round
3); legacy (non-Profile-1) geneses keep their current behaviour and are out of scope. The knob is `--consensus.vote-floor` in all three clients (n42-26 adds it as an alias of
`N42_CONSENSUS_VOTE_FLOOR`).

**At tenure 1 the floor is W0 + 2 always, including a genesis-only W0, where it is 2** (at any tenure:
`VAT(1)`, the genesis QC entering 1) (n42-58 round 3, withdrawing round 2's
"W0 = 0 means floor 0"). W0 is only a lower bound on the fleet's progress: a key may have voted at W0 + 1 without any
responder holding that QC. The counterexample that decided it, at n = 5, f = 1: the wiped key voted in view 1 for the
leader's block X (it entered view 1 on the genesis QC). Its 2f+1 = 3 responders are three members other than the
view-1 leader, all still holding only the genesis QC, so W0 = 0. At floor 0 the key may vote again in view 1; a faulty
view-1 leader (within f) proposes Y and gets a second vote from a correct key in one view. AM43's bound is
V ≤ C_max + 1, and with C_max = 0 that still allows V = 1 (in enter() terms: N0 = 1 and the floor VAT(1) = 2 at
tenure 1). Floor 0 comes only from the operator knob, for keys known
never to have signed (runbook S3). An all-fresh fleet without the knob loses views 1-2 (about 48 s), which is
accepted. What survives of round-2 ruling 1: the genesis QC is a valid certificate, so a fresh fleet's collection
completes and the protocol does not deadlock.

**Hand floors (tenure amendment, n42-58 final).** Every floor set by hand or by a start path is tenure-aware. An
operator floor (`--consensus.vote-floor`, AM43 rule 7) is at least the maximum of the sources the operator has:
- **`VAT(q + 1)`** for a CP1 checkpoint start, where q is the view of the bundle's highest verified QC (the QC enters
  q + 1, and the key may have signed up to VAT of that); this is also the **minimum the node enforces** on a CP1
  start (CP1's "floor ≥ q + 2" is the tenure-1 case);
- **`VAT(L) + 1`** when the key's last signed view L is known (from its stopped process's log or journal);
- **`VAT(F) + 1`** for the highest current view F read from at least 2f+1 members (the runbook reads n − f = 4 at n = 5 as a margin) (their RPCs, v1.3's transitional
  source).
At tenure 1 these are q + 2, L + 2 and F + 2, the v1.3 runbook's numbers. Worked numbers: with a highest counted
QC at view 41,000 (N0 = 41,001) the V14-1 floor is 41,002 on the testnet genesis (T = 1) and 41,008 on the replay
genesis (T = 8, E = 200: the window start above 41,001); with a TC at 41,000 instead (N0 = VAT(41,000) = 41,008 at
T = 8) it is 41,016. A CP1 start from q = 41,000 enforces at least 41,002 (T = 1) or 41,008 (T = 8, E = 200).

Timing defaults (round 3, item C; **unmeasured**, to be measured in the first v1.4 mixed round): reply timeout 5 s, a
new round every 2 s while incomplete, one reply per peer per second.

**Certificates in a report are verified certificates** for AM44 item 2: a QC from a counted report that is above the
lock is adopted like an AM38 item-1 HighQC; a TC's HighQC likewise. A JC from a report is used for W0 only: v1.4 adds
no way to enter a view on a received JC.

**Peer scoring** (n42-58 round 3, item H). A reply that fails checks 1, 3 or 4 counts against the responding peer
with the weight of one gossip `Reject` (a provably bad message signed or sent by that peer); a reply that fails only
check 5 or 2 is dropped without a penalty (stale or misaddressed, not forged). A no-reply costs nothing (a v1.3 peer).

Activation: none beyond the profile. A v1.4 binary serves and uses the protocol on Profile 1 chains (it uses it when
it has no journal). Whether Profile 2 adopts it, with the epoch's set for check 2, is for the AM40 amendment. With
fewer than 2f+1 v1.4 members reachable the operator floor stays necessary.

**Runbook fact (n42-90, 2026-12-03; same in rs and gov5).** The requester never counts its own report (gov5
`VerifyViewReport` refuses `r.Member == self`, `internal/consensus/hotstuff/view_report.go:348`, quorum at :442-444,
gov5 main 84fb5baf; rs counts only other members). It needs 2f+1 distinct **other** members. At n = 4 (f = 1) that
is 3 of the 3 others: a single silent or unreachable peer leaves the wiped node abstaining until an
operator sets `--consensus.vote-floor`. At n = 7 (f = 2) it is 5 of the 6 others, so one silent peer is tolerated.
A member that abstains is itself a silent peer, and casts no vote. More than f abstaining or stopped members (two at
n = 4, three at n = 7) therefore neither commit nor complete a collection; if all of them abstain, only an operator ends it.
A wiped restart on a four-member network therefore keeps the operator floor in its runbook step.

**Rollout (amendment 2026-12-01).** V14-1 works only once at least 2f+1 **other** members run v1.4 (with the JC
rules and their journal records): a v1.3 member does not answer, and a v1.4 member without the JC record can report
a certificate whose `enter()` is below the view it signed in. On the 5-member testnet layout that is at least 4 of the 5 members upgraded before
any member relies on V14-1. Members are upgraded one at a time with their journals intact (each restart then keeps
its own floor from the journal, AM38 item 9, and never needs V14-1); until the condition holds the operator floor
(`--consensus.vote-floor`, AM43 rule 7) stays mandatory for any journal-less start. A v1.3 member still follows the
old AM43 rule 3 and may sign Timeouts for views it never entered; it does not answer V14-1, but its Timeout can be
one of a JC's f + 1 entries. The worst effect on a v1.4 requester is a JC, and so a W0, above C_max: a floor that is
too high (views lost, liveness), never one that is too low. *Tenure amendment:* a v1.3 member also does not journal
the TC it entered by and reports by highest view; on a genesis with tenure > 1 its report can enter far below the
view it signed in (up to a tenure window), which is the same reason it does not count toward the 2f+1. The v1.3
operator floors become tenure-aware now ("Hand floors"): `F + 2` and `q + 2` are wrong at tenure > 1 (n42-26 agrees
for its `cert.view + 2`); the testnet genesis has tenure 1, so its runbook numbers are unchanged.

**Rollback v1.4 → v1.3 (n42-90, 2026-12-01, from gov5's and n42-rs's journal checks).** A rollback needs **no journal
action**, and the journal **must not be cleared**: clearing it loses the last voted view, the highest timeout and the
vote floor, forces abstention, and risks a double signature. Each client keeps its v1.3 journal readable by its v1.3
pin. gov5 and n42-rs append the entry certificate ("entered by TC/JC") to the v1.3 record, so the pin loads it with
every v1.3 field intact and drops the certificate at its first rewrite (gov5: `9d2c521a` loads the 827-byte v1.4 record and rewrites it as 427 bytes,
tests `TestJournalDowngradeV14RecordIsPinPrefixed` / `TestJournalUpgradeLoadsPinRecord`; n42-rs: `persistence.rs`
ignores every byte past the record, identical on `cc2b119c3` and main, and rs's v1.4 record must be a trailing
magic-tagged extension with a downgrade and an upgrade test). *rs implementation note (`feat/v14-1-entry-cert`):* the v1.3 vote record stays byte for byte at offset 0, and the entry certificate goes into two magic-tagged slots at fixed offsets past the record's sector, each written alone; a certificate read from disk is checked by its CRC only, which suffices because a damaged or stale one can only lower E. A slot is a 64 KiB region holding at most 65,511 certificate bytes; a certificate larger than that is skipped with a warning and the view is recorded without it, so E does not rise and the node stays silent once it signs there. At the 4,096-validator cap the largest certificates in rs's slot encoding (bincode of the engine types, measured) are a QC 678 bytes, a TC 1,312 bytes (its HighQC included) and a JC 16,508 bytes (f + 1 = 1,366 entries), against wire sizes of 662, 1,292 and 16,490 bytes: the largest, the JC, uses about a quarter of the slot (margin 48,003 bytes, about 4x). n42-26 does not ignore trailing bytes at its pin `1e35881`
(`vote_log.bin` must be 8/16/24/32 bytes, `blocks.journal` truncates at the first frame it cannot decode), so it keeps
the certificate it entered its current view by (QC, TC or JC) in a separate two-slot file, `view_entry.bin`, fsynced
before the vote-log watermark and before any signature in that view; the v1.3 binary neither reads nor writes it, and
its v1.3 journal files (`vote_log.bin`, `blocks.journal`) are unchanged. A damaged or missing `view_entry.bin` never
refuses the start (it is the first-upgrade state). Its tests (downgrade, upgrade, the v1.3 interlude, crash order in
both directions with the wrong order failing, damaged slots) come with its V14-1 implementation. Each v1.4 decoder also ignores unknown bytes after the
entry certificate, so a later field does not break a rollback to v1.4. **A re-upgrade to v1.4 counts as a first
upgrade:** a view entered while on v1.3 (by a weak join) has no certificate with `enter ≥ w` in the journal, so the
rollout condition above applies again. **Consistency test at start (common to all three clients, n42-90 2026-12-01).** Let E be the
maximal `enter()` over the certificates the node holds in its journal (QC, TC or JC) and S the highest view its vote
record says it signed in (votes, CommitVotes, Timeouts). Three cases (n42-90 ruling 2026-12-01, after gov5 found two
QC-entry paths whose journal held no certificate entering the signed view):
- **E ≥ S:** consistent.
- **E < S with a vote record** (first upgrade from v1.3, a v1.3 interlude, a damaged or missing entry record): the node
  does **not** abstain; it keeps signing by its vote record, as v1.3 does. It **MUST NOT answer V14-1 view requests**
  (it sends **no reply at all**, not a refusal message, exactly as a v1.3 member; the requester counts only valid
  replies, so the node is never counted in any 2f+1) until it **holds a verified certificate** with `enter ≥ S`
  (n42-90 ruling 2026-12-03: the reply carries that certificate and the requester verifies it, so held is safe).
  A node MAY be stricter and wait until such a certificate is journalled, that is until E ≥ S (rs does; gov5
  answers on the held certificate). This makes the rollout condition self-enforcing.
- **No journal:** unchanged (abstain; the floor comes from the view reports or the operator floor).

Required test in every client (named, no wire vector needed): a node started with E < S sends no reply to a
view request, then answers after its next entry by a journalled certificate with `enter ≥ S`. The test needs no stored watermark: in normal v1.4 running the vote
record moves ahead of any earlier entry record, and E ≥ S still holds because the invariant is kept before each
signature. The invariant therefore covers views entered by a **QC** too: before the first signature in a view
w, a certificate (QC, TC or JC) with `enter ≥ w` is durable in the journal, whatever kind entered w; a high QC that is
saved lazily does not count. A fresh datadir is a fresh start, not the first-upgrade state.

### Join certificate (kind 4; amendment 2026-12-01, n42-58)

**The gap.** The proof below needs every correct signer of the fleet's highest certificate C_max to hold a
certificate ≥ C_max − 1. A member that entered a view through the weak-sync join holds none: the join installs no
QC or TC (n42-rs `crates/n42/h2-consensus/src/protocol/timeout.rs` 126-160, `weak_sync_target` 176-185), the member
then times the view out at once (AM33(b)), and its Timeout signs `base(4, view)` only (56 bytes, n42-rs
`h2-primitives/src/consensus/h2_v4.rs`; `TimeoutMessage` carries a HighQC but no certificate of the view,
`h2-primitives/src/consensus/messages.rs` 180-190). Its signature fills a TC of that view while its highest
certificate stays old. Counterexample, n = 5, f = 1, quorum 4: k enters v − 1 with a certificate only k holds and
times out; faulty x times out in v − 1; c1 and c2 see f + 1 Timeouts, join v − 1 and time out; TC(v − 1) =
{k, x, c1, c2} reaches only k; k enters v, votes, and is wiped. k's responders c1, c3 and x all report an old
certificate u, so the floor is u + 2 < v and k can vote in v again.

**The weak-sync join target (MUST, all clients; n42-58, final).** A member that holds verified Timeouts from f + 1
distinct senders for views above its current view joins the **(f+1)-th highest** of those views (each sender
counted at its highest such view), and times that view out at once (AM33(b)). The f + 1 senders at or above the
target include a correct one, so the join is safe, and it is strictly more live than joining only on f + 1 Timeouts
of one exact view, which left members restarted at scattered views stalled for good (audit R2-C1,
`docs/audit/2026-10-5m/ROUND2.md` lines 22 and 54; n42-rs test
`scattered_future_timeouts_join_the_f_plus_first_highest_view`, `state_machine.rs` 7345). gov5 (`handleFutureViewTimeout`)
and n42-rs follow it; n42-26 joins only on f + 1 Timeouts of exactly w and aligns as a v1.4 item (not a testnet
blocker). An exact-view join is the special case where every view_i of the JC is equal. Liveness gate, the **J
bound**: after members restart at scattered views, the first new commit comes at most **3 × T** after the last restarted member is up,
where T is the longest view timeout in force among the members at that moment (n42-90, 2026-12-01). T follows the
survivors' backoff: members that stayed up through the outage time out with no TC (fewer than a quorum up), their
consecutive-timeout count grows and resets only on a commit QC or a QC jump (AM33), so T can be anything from the
base timeout to maxTimeout (72 s to 288 s on the 8 s P1 genesis, 24 s / 96 s). The round computes the bound from its
own logs: each member's timeout in force at that moment is quoted from its log, and the pass line states the computed
bound beside the measured time. A measured time above 3 × the logged T fails even when it is under 3 × maxTimeout.
No commit within 10 minutes is a stall, and the leg fails. (Gate, JC amendment leg)

*Join target and tenure windows (tenure amendment).* The target is a raw view, and at tenure > 1 it can lie in the
middle of a window (members inside a window move by QCs, one view at a time, and time out wherever they are). That
is legal and **not normalised**: the leader of every view is the pure function `⌊view / T⌋ mod n` in all three
clients, so a joiner and the fleet agree on the leader of the joined view; the joiner times it out at once
(AM33(b)) and the TC of that view moves everyone to the next window start. Rounding down to the window start gains
nothing (the joiner would sit below the f + 1 Timeouts); rounding up to the next window start enters a view no
correct member is known to have reached, which point 1 of the proof forbids (a JC would then not be bounded by a
correct member's view). gov5 (`handleFutureViewTimeout`, `timeout.go` 491-623, `views[threshold-1]`) and n42-rs
(`weak_sync_target`, `timeout.rs` 176-185) join the raw target; n42-26 joins an exact view. Vectors
`accept_jc_mid_window` / `refuse_jc_mid_window_bound` pin it.

**Definition.** A JC is f + 1 entries `(signer_i, view_i)`, the signers distinct members of the set, each with its
Timeout signature at view_i, every view_i ≥ w ≥ 1, combined into **one** aggregate signature. `JC.view = min(view_i) − 1`.
The member that joins w forms it from the f + 1 Timeouts it joined on (the top f + 1 senders, so `min(view_i) = w`
and `JC.view = w − 1`). It counts toward W0 like any certificate, `enter(JC) = min(view_i)`, and check 5 applies to
it unchanged.

**Verification** (`jc_aggregate`). The aggregate is a canonical compressed G2 point in the subgroup. It is checked with BLS
**AggregateVerify** (POP ciphersuite, the H2-v4 DST) over the pairs `(pk_signer_i, base(4, view_i))`; an
implementation sums the keys of the signers that share a view and pairs once per **distinct** view message (plus
one), which is the same predicate. Repeated messages are sound here because every key is a proof-of-possession key,
as for the QC and TC aggregates. The Timeout signatures the member received are aggregated as they are: no member
signs anything new for a JC.

**Encoding `jc_ssz` (one encoding, canonical, MUST; n42-58).** Integers little-endian, as in the H2 codec; the signer
index is u16 (the bitmap count is u16, and the codec caps the set at 4,096). There is no form byte: kind 4 is always
this grouped layout.

| Field | Size | Content |
|---|---|---|
| g | 2 | u16 group count, g ≥ 1 |
| per group | 10 + 2·count | view u64 ‖ u16 count ≥ 1 ‖ count × signer u16 |
| aggregate | 96 | the aggregate signature, no length prefix; nothing follows it |

Rules, each with its check id: g ≥ 1 (`jc_no_group`); every count ≥ 1 (`jc_empty_group`); group views strictly
ascending (`jc_view_order`); signers strictly ascending within a group (`jc_signer_order`); no signer in two groups,
so each (signer, view) pair appears once (`jc_duplicate`); exactly f + 1 entries in total, where f = ⌊(n − 1)/3⌋ of
the set (f + 1 = 2 at n = 4 and 5; 1,366 at 4,096) (`jc_count`); every signer < n (`jc_non_member`); every view ≥ 1
(`jc_view_zero`); the layout complete and no trailing bytes (`jc_length`). The layout follows from the
entries alone, so one JC has one encoding. Size: 2 + 10·g + 2·(f+1) + 96 bytes. At n = 4 a one-view JC is 112 bytes
and a two-view JC 122; at 4,096 a one-view JC is 2,842 bytes and the largest, with 1,366 distinct views, is
2 + 1,366 × 12 + 96 = **16,490** bytes, which sets the response cap.

**Invariant (all clients, MUST; tenure amendment).** For every view w in which a correct member signs anything (a
vote of either phase, a Timeout, a proposal or a NewView), it holds a QC, TC or JC with **`enter(cert) ≥ w`**, and it
holds it across a restart with its journal intact. (Before the tenure amendment: "of view ≥ w − 1", the same at
tenure 1 and false for a TC entry at tenure > 1, where TC(t) enters VAT(t) up to t + tenure.) Entering w by a
certificate C with `enter(C) = w` (a NewView, a TC formed locally or embedded, a QC jump, a Decide) satisfies it;
the weak-sync join satisfies it with the JC above. The AM33(b') early time-out of
the **current** view on f + 1 Timeouts (n42-rs `timeout.rs` 613-625) enters no view, so the member already holds
the certificate it entered by; it MAY also keep the JC of those Timeouts but needs none. A journal-less member is
bound too: it times out only the view it is in, reached by the normal rules (erratum to AM43 rule 3 below).

**Durability (MUST, all clients; AM38 item 9; n42-58).** Before a member sends anything signed in view w, its
journal durably holds a QC, TC or JC with `enter(cert) ≥ w`. A QC entry is already covered: the lock is durable before any
signature (AM35, E7a), and AM38 item 1 adopts every verified QC above it, so the QC a member entered by is its lock
or below a lock it holds. The new journal records are therefore two:
- **entered by TC**: the TC of view t with `VAT(t) = w` (t = w − 1 at tenure 1), written with the view entry
  (`record_view`) when the member enters w on it;
- **entered by JC**: the JC, written with the view entry when the member joins w, and before the E7a Timeout(w)
  record (n42-26's proposal), both before the Timeout is sent.

On restart the journalled certificate counts as held: it is what V14-1 reports, and it keeps the invariant. Only
the certificate with the **maximal `enter()`** needs keeping (ties as the responder's), and the kept value never
goes down; a journal that keeps "the highest view" instead loses a TC entry as soon as a QC of a later view but a
lower `enter()` arrives.

*n42-rs today (main `ec9a175d5`):* the journal persists the view number on entry and the lock, **not** the TC or the
join evidence. `VoteRecord` (`crates/n42/h2-node/src/persistence.rs` 409-422) holds the two vote watermarks,
`locked_qc` and `current_view`; `record_view` (persistence.rs 755-764, called from `advance_to_view`,
`crates/n42/h2-consensus/src/protocol/state_machine.rs` 2285, before anything is done in the view) writes the view
alone; the locked QC is written with `record_vote` / `record_timeout` (persistence.rs 734-753); the checkpoint
(persistence.rs 107-120) holds `locked_qc` and `last_committed_qc` only; the highest TC is memory-only (`high_tc`,
`timeout.rs` 400-404); the f + 1 Timeout signatures live in the in-memory `future_timeout_collectors`
(`timeout.rs` 101-110). So an rs member restarted after entering a view by a TC or by the join holds only its lock,
possibly ≤ w − 2: **rs needs a code change** (the entry TC or JC in the `record_view` record; the record is written
by temp file and rename, so its size, up to 1,292 + 16,490 bytes at 4,096, costs only the write). The in-memory
`high_tc` is kept by view (`timeout.rs` 400-404), which is also enter() order among TCs (VAT is non-decreasing),
but the lock and the report compare QCs and TCs by view; the record must keep the maximal-`enter()` certificate. n42-26 reports the
same gap (its two join paths install no certificate, the signatures are dropped on view change and never persisted).

### Safety and liveness

*Rewritten by the JC amendment, and again by the tenure amendment (n42-58 final).* The proof rests on the
invariant above and on two properties of VAT for t ≥ 1: VAT(t) ≥ t + 1 and VAT non-decreasing. Write V for the
wiped key's last signed view and C for the certificate it held when it signed there, so `enter(C) ≥ V`.

1. **C reduces to a quorum certificate Q with `V ≤ enter(Q) ≤ VAT(Q.view)`.** If C is a QC or TC, take Q = C:
   `enter(QC q) = q + 1 ≤ VAT(q)` and `enter(TC t) = VAT(t)`. If C is a JC, let x = enter(C) = min(view_i) ≥ V. Its
   f + 1 signers include a correct one, at a view ≥ x. Order the correct members' view entries in time: the first
   correct entry into any view ≥ x cannot be a weak-sync join (that needs an earlier correct Timeout at a view
   ≥ x, under the AM43 rule-3 erratum), so it is by a QC or TC Q with `enter(Q) ≥ x ≥ V`.
2. **A correct signer of Q is counted and reports `enter ≥ Q.view`.** Q has n − f signers, at least n − f − 1 other
   than the wiped key; any 2f + 1 responders among the n − 1 others share at least f + 1 members with them, so a
   correct signer s of Q answers. s signed in Q.view, so by the invariant (durable across its own restarts) it holds
   D with `enter(D) ≥ Q.view`, and it reports its **maximal-`enter()`** certificate E, so
   `enter(E) ≥ enter(D) ≥ Q.view`, with `v_m = min(view, enter(E))`, which check 5 accepts. Hence **N0 ≥ Q.view**.
   A signer that joined Q.view by the weak-sync join holds the JC of that join, `enter = Q.view` (that closes the
   JC counterexample: c1 reports JC(v − 2), enter v − 1, N0 ≥ v − 1, floor VAT(v − 1) ≥ v).
3. **So `V ≤ VAT(Q.view) ≤ VAT(N0)`** (VAT non-decreasing, both arguments ≥ 1), and the floor (no vote, no proposal
   at or below `VAT(N0)`) forbids a second signature in V. At tenure 1 this is the schema-3 chain
   `W0 + 2 ≥ C_max + 1 ≥ V`.
4. **A JC cannot inflate N0 unboundedly or hide V.** By point 1 a JC's `enter()` is at most the `enter()` of a
   quorum certificate that exists; faulty signers can only raise min(view_i) up to the correct signer's view, which
   costs liveness (a higher floor), never safety.

**The tenure counterexample (gov5, n42-58; why the responder reports by `enter()`).** n = 5, f = 1, quorum 4,
tenure 8, epoch 200; k is wiped, x faulty, c1-c3 correct; everyone holds QC(7) and is in view 8. In view 8, x and
c1-c3 vote and enter 9 by QC(8); k times out 8. In view 9 they vote (QC(9) forms), then time out; TC(9), whose
HighQC is QC(9), moves them to VAT(9) = 16. They vote in 16; QC(16) reaches only k, which enters 17 and votes. k's
responders c1, c3 and x: by highest **view** c1 and c3 report QC(9) (a tie with TC(9), the QC first), enter 10, and
x reports the genesis QC, so W0 = 9 and the schema-3 floor W0 + 2 = 11, and even `VAT(N0)` with N0 = 10 is only 16:
k can vote in 17 again. By maximal `enter()` they report TC(9), N0 = 16, floor VAT(16) = 24 ≥ 17. A second shape
needs the VAT in the floor, not `N0 + 1`: TC(9) reaching only k (which enters 16 and signs) while its signers are
still in 9 holding QC(8): N0 = 9 and the floor must be VAT(9) = 16, where N0 + 1 = 10 would not do.

V14-1 makes the intersecting member's report **current** (its signature covers a nonce drawn after the requester
started, so it is not a replay) and **intact** (it covers the kind, changes_hash and certificate digest, so a
relaying peer cannot swap in a lower certificate). Faulty members can only raise W0 with a genuine higher
certificate, which costs views, never safety. Liveness: as AM43 (2f+1 other members reachable; at n = 4 that is all
three others, at the testnet's n = 5 three of the four), and the rollout condition above.

**Counting (n42-58, 2026-12-01).** f = ⌊(n − 1)/3⌋. A quorum certificate (QC, TC) carries **n − f** signatures (4 at
n = 5). The V14-1 floor counts replies from at least **2f + 1** distinct other members (3 at n = 5): that is what proof
step 2 needs for any n, since (n − f − 1) + (2f + 1) − (n − 1) = f + 1. A client may wait for more (the runbook's hand
rule reads n − f = 4 as a margin), never fewer. The JC carries exactly f + 1 entries.

*Embedded TC.* gov5's Timeouts may carry a TC (`processEmbeddedTC`; STANDARD AM33(b'), "a TC (also one embedded in a
Timeout)"), and n42-rs adopts an inbound `high_tc` (`adopt_embedded_tc`, `timeout.rs` 718-746). When a joiner
receives one with `enter() ≥ w` it enters by a real certificate and holds it. But it is optional and not covered by
the Timeout's signature (a relay can strip it), so the joiner cannot count on it: the JC is still required.

*Before the JC amendment* the proof (AM43 rule 2) claimed that every correct signer of C_max holds a QC or TC
≥ C_max − 1; the counterexample under "Join certificate" refutes that for a signer that joined by the weak-sync join.
*Before the tenure amendment* it used "view ≥ w − 1" and `W0 + 2`, true only at tenure 1.

### AM43 erratum (n42-58 round 1, all three points agreed; tag renamed after gov5's review)

AM43 rule 1 writes the preimage as `"N42H2V4" ‖ "N42P1VIEW" ‖ nonce ‖ v_m (8 bytes BE)`. The erratum replaces it with
the preimage above, which:
1. uses `base(7, v_m)`: the chain identity every other H2-v4 signature carries, and its own phase byte;
2. writes the view **little-endian**, as every other H2-v4 domain;
3. binds the certificate (with its kind and changes_hash) by digest, so a relay cannot replace it;
4. uses the tag `"N42VIEWRPT"` instead of `"N42P1VIEW"`, because the protocol is not meant to be tied to one profile's name (gov5 point 14; Profile 2 may reuse it).

AM43 rule 1's "an added optional field" on the status message is replaced by the separate protocol, and its
acceptance check by checks 1-5 above (TC and genesis certificates included).

AM43 rule 2's premise "a correct node can only have voted in a view it entered through a certificate" and "that
signer ... holds a certificate ≥ C_max − 1" are replaced by the invariant of "Join certificate" (QC, TC **or JC**,
with `enter(cert) ≥ w`), with its durability rule (amendments 2026-12-01).

**Erratum to AM43 rule 3 (n42-58, on the JC amendment).** Rule 3's "MAY send Timeouts for any view ≥ W0" is narrowed:
a journal-less member times out only the view it is in, a view it reached by the normal rules (a QC, a TC or the
weak-sync join, with the certificate the invariant requires). It never signs a Timeout for a view it has not
entered. Otherwise its Timeout could seed a JC above any quorum certificate (point 1 of the proof assumes every correct Timeout at w
comes from a member holding a certificate with `enter() ≥ w`). Under rotation the view a journal-less member is in
is the one its certificate entered (a TC of t puts it at VAT(t), never in between), so the erratum needs no
change for tenure > 1.

### Vectors (`item1_view_report` in the JSON; nonce `keccak256("n42-v14-vector-nonce")`)

Each entry carries the reply body, the preimage, the signature and the computed result with its reason and, for a
refusal, its check id (`result.check`, schema 5; "What must match").

| Entry | Content | Result |
|---|---|---|
| `accept_qc` | m = 2, v_m 41, kind 1, QC view 40 on `keccak256("n42-v14-vector-block-40")`, signers {0,1,2}; body 297 bytes | accept, W0 candidate 40 |
| `refuse_wrong_nonce` | `accept_qc` checked against `keccak256("n42-v14-vector-other-nonce")` | refuse: signature (check `signature`) |
| `refuse_other_member` | `accept_qc`'s preimage signed by sk_1, sent as m = 2 | refuse: signature (check `signature`) |
| `refuse_swapped_cert` | `accept_qc` with its cert replaced by a genuine QC at view 39 ({0,1,3}), m's original signature | refuse: signature (check `["bound", "signature"]`) |
| `refuse_low_qc` | m = 2 signs a reply carrying the view-39 QC, v_m 41 | refuse: bound 39 + 1 < 41 (check `bound`) |
| `accept_tc` | m = 1, v_m 41, kind 3, TC view 40 ({0,2,3}) with HighQC = the view-39 QC; body 416 bytes | accept, 40 |
| `refuse_tc_vote_high_qc_nonzero_changes_hash_v4` | `accept_tc`'s TC (Vote-domain HighQC, which would verify) carried with changes_hash `keccak256("n42-v14-vector-changes-40")` (signed by m) | refuse: H2-v4 refuses a non-zero changes_hash on kind 3 whatever the HighQC's domain, before any pairing (check `changes_hash`; added on gov5's input, 2026-12-05) |
| `refuse_tc_relabelled_as_qc` | `accept_tc` with cert_kind changed to 1 | refuse: signature (kind is signed) (check `["cert_encoding", "signature"]`) |
| `refuse_low_tc` | genuine TC view 39 (HighQC 38) under v_m 41 | refuse: bound (check `bound`) |
| `refuse_tc_view_0` | m = 3, v_m 1, kind 3, a genuine TC of view 0 ({1,2,3} over `base(4, 0)`) whose HighQC is the genesis QC (n42-90, 2026-12-01) | refuse: `TC HighQC` (check `tc_high_qc`; gov5, n42-26 and n42-rs all fire this check) |
| `accept_genesis_qc` | m = 0, v_m 0, kind 1, the genesis QC (52 bytes); body 198 bytes | accept, 0 |
| `refuse_genesis_qc_v_m_2` | the same with v_m 2 | refuse: bound 0 + 1 < 2 (check `bound`) |
| `accept_tc_with_genesis_high_qc` | m = 3, v_m 4, TC view 3 ({1,2,3}) whose HighQC is the genesis QC | accept, 3 |
| `refuse_commit_qc_nonzero_changes_hash_v4` | m = 3, kind 2, Commit-domain QC view 40 signed and carried with changes_hash `keccak256("n42-v14-vector-changes-40")` (bytes unchanged; was `accept_commit_qc_with_changes_hash`, accept 40, until n42-b2's ruling of 2026-12-05) | refuse: H2-v4 signs the Commit domain over zero only (check `changes_hash`) |
| `refuse_commit_qc_wrong_changes_hash` | the same cert under another changes_hash (signed by m) | refuse (check `changes_hash`; `qc_aggregate` until n42-b2's ruling of 2026-12-05: the carried hash is non-zero, which H2-v4 refuses before any pairing) |
| `refuse_kind1_nonzero_changes_hash` | kind 1 with a non-zero changes_hash | refuse (check `changes_hash`) |
| `refuse_unknown_kind` | cert_kind 4 carrying `accept_qc`'s QC (bytes unchanged since schema 1) | refuse; since the JC amendment at the JC decode (schema 3: `JC: empty group`), before it as an unknown kind (check `["jc_duplicate", "jc_empty_group", "jc_length", "jc_non_member", "jc_signer_order"]`) |
| `refuse_unknown_kind_5` | cert_kind 5 | refuse: unknown kind (check `unknown_kind`) |
| `refuse_version_2`, `refuse_truncated`, `refuse_trailing_byte` | `accept_qc`'s body with version 2, one byte short, one byte extra | refuse at decode (check `version`, `body_length`, `body_length`) |
| `refuse_over_cap` | a 16,637-byte body (schema 3; 1,439 bytes under schema 1) | refuse before decompression (check `over_cap`) |
| `refuse_bitmap_padding_bit` | a signed reply whose QC bitmap has padding bit 7 set | refuse: non-canonical bitmap (check `cert_encoding`) |

JC entries (schema 3): m = 2, v_m 41, kind 4, changes_hash zero; f + 1 = 2 at n = 4; each entry's signature is
sk_signer over `base(4, view)`.

| Entry | JC | Result |
|---|---|---|
| `accept_jc_mixed_views` | groups (41: {1}), (43: {3}) (122 bytes); body 268 bytes | accept, 40 |
| `accept_jc_one_view` | group (41: {0, 3}) (112 bytes; the exact-view case) | accept, 40 |
| `refuse_jc_f_signers` | group (41: {1}): f entries | refuse: `JC: 1 entries, needs f+1 = 2` (check `jc_count`) |
| `refuse_jc_duplicate_signer` | groups (41: {1}), (43: {1}), valid aggregate | refuse: `JC: duplicate signer` (check `jc_duplicate`) |
| `refuse_jc_non_ascending_signers` | group (41: {3, 1}), valid aggregate | refuse: `JC: signers not ascending` (check `jc_signer_order`) |
| `refuse_jc_views_not_ascending` | groups (43: {3}), (41: {1}), valid aggregate | refuse: `JC: views not ascending` (check `jc_view_order`) |
| `refuse_jc_empty_group` | groups (41: {1, 3}), (43: {}) | refuse: `JC: empty group` (check `jc_empty_group`) |
| `refuse_jc_bound` | groups (40: {1}), (42: {3}): JC.view 39 under v_m 41 | refuse: bound 39 + 1 < 41 (check `bound`) |
| `refuse_jc_bad_aggregate` | groups (41: {1}), (43: {3}) with sk_3's part signed at 42 | refuse: `JC aggregate` (check `jc_aggregate`) |
| `refuse_jc_view_0` | group (0: {0, 3}) with `accept_jc_one_view`'s aggregate (gov5 `TestJCCodec`) | refuse: `JC: view 0` (check `["bound", "jc_aggregate", "jc_view_zero"]`) |
| `refuse_jc_signer_not_a_member` | group (41: {0, 4}) at n = 4, the same aggregate (gov5 `TestJCCodec`) | refuse: `JC: signer not a member` (check `jc_non_member`) |

Tenure-8 entries (schema 4, `item1_view_report_tenure8`: `leader_tenure` 8, `epoch_length` 200, rotation from view
0; nonce as above; accepted results carry `enter`). A client that ignores the tenure, the epoch clamp, or reports by
view fails at least one of them:

| Entry | Content | Result |
|---|---|---|
| `accept_tc_rotated` | m = 1, `accept_tc`'s TC(40) under v_m 48 | accept, cert_view 40, enter VAT(40) = 48 (refused at tenure 1) |
| `refuse_tc_rotated_bound` | the same TC under v_m 49 | refuse: `bound: enter 48 < 49` (check `bound`) |
| `refuse_qc_not_rotated` | m = 2, `accept_qc`'s QC(40) under v_m 48 | refuse: `bound: 40 + 1 < 48` (a QC is never rotated) (check `bound`) |
| `accept_tc_epoch_clamp` | m = 3, TC(200) ({0,2,3}, HighQC a view-199 QC) under v_m 201 | accept, enter 201 (the boundary, not the window start 208) |
| `refuse_tc_epoch_clamp_bound` | the same under v_m 202 | refuse: `bound: 200 + 1 < 202` (check `bound`) |
| `accept_jc_mid_window` | m = 2, JC groups (43: {1}), (45: {3}) under v_m 43 | accept, cert_view 42, enter 43 (mid-window, not rounded) |
| `refuse_jc_mid_window_bound` | the same under v_m 44 | refuse: `bound: 42 + 1 < 44` (check `bound`) |
| `responder` | three cases, each with the held certificates, the current view (48), the expected choice, v_m, `floor_if_highest` = VAT(enter), the highest-view choice for contrast, and the signed report: `max_enter_is_not_max_view` (TC(40) enter 48 vs QC(41) enter 42: report TC(40)), `same_view_qc_and_tc` (QC(40) enter 41 vs TC(40) enter 48: report TC(40)), `enter_tie_goes_to_the_higher_view` (TC(40) and QC(47), both enter 48: report QC(47)) | each report accepted |

The bound reason keeps the schema-3 text `bound: <cert.view> + 1 < <v_m>` whenever `enter(cert) = cert.view + 1`,
and reads `bound: enter <enter> < <v_m>` otherwise.

`view_after_timeout` (schema 4): the rule in words; `standard_10_4`, the sync standard's 16 tuples
(`[tc_view, tenure, epoch_length, rotate, result]`, the same tuples gov5 `TestViewAfterTimeoutVectors`, n42-26
`view_after_tc_matches_the_standard_vectors` and n42-rs `view_after_timeout_vectors` already check); `tenure8_epoch200`,
`[t, VAT(t)]` for t in 1-17, 38-49 and 190-210; `tenure1`, t in 1-10. Every client checks its function against all
three tables and runs the monotonicity sweep above.

Scenario test (n42-rs): `crates/n42/h2-wire/tests/v14_join_certificate.rs`, a model of this section's rules
(join target, `enter()`, invariant, maximal-`enter()` responder, check 5, N0, floor VAT(N0)):
`jc_closes_the_weak_sync_counterexample` (the n = 5 JC counterexample at tenure 1),
`max_enter_report_closes_the_rotation_counterexample` and `vat_floor_closes_the_tc_entry_counterexample` (the two
tenure-8 shapes above), and `floor_and_view_after_timeout_match_the_vectors` (its VAT against the schema-4 tables,
VAT(N0) = W0 + 2 at tenure 1, the three responder cases). Mutations checked by hand, not committed: kind 4 not
reportable fails the JC test; a responder choosing by view fails the rotation test and the responder cases; a floor
of N0 + 1 fails the TC-entry test.

Quoted for a first check:

| Item | Value |
|---|---|
| `accept_qc` preimage | `0x4e3432483256340777040000000000002b4229290acbac5180ee92ef71213de8535057a3053d14f7291c3440931e3a3229000000000000004e3432564945575250549c7d51d341025e206fe20afb83670a05c007c601da958fb41a334a4a2fb30775a70044d70347cde7a8b075a5967843a955710a23ea0387512a8d5e068285925f` |
| `accept_qc` signature (sk_2) | `0x95a693f797818a9b080a65f672751d7615d9b7385611ea61b7d4b572754a89819b869e1ec46e619a757186e06d2daece0e6873ded61574a4b8a2501a12177fa9109e66e25d7977e2c69be8332474f70ddce15fbfbdf03dc182c6332346af5e21` |
| `accept_genesis_qc` signature (sk_0) | `0x8496e9191e404f0b04164b1eda5469351adecabf59def1c02b565a759fa9e1f7eb9cd9775784010ac257982a2596b0d211745c2079fed18733e3fcd9b2598f39e197aa7123f4adcbaf4f31da8e19b2221930193e1ae8a93dc7c8d72172a28e59` |
| `accept_tc` signature (sk_1) | `0xa5470c71ca6d80ede2c43594317392837fbbe29ee67a31ca0f9b842c091c1facb91d6d6106ae99afec5583480107541608140e211038a9f97f26a85f5ff1f370ad7d74a9142d190feb03a34381e5ad48bed60b3191bf81e013b073446b04f941` |
| `refuse_commit_qc_nonzero_changes_hash_v4` signature (sk_3; the reply is signed, its certificate refused) | `0x81e2845f09d2ea4a6db9cb24a90e547df963a435846dedefb1972bf91902436b0823d6b31129db77e6308b8bb79ecc8e18dc9344e434be7f1f47e540a7238b4502738fcf3cc116f1f266bc639f01a665099154dd93278256df24272039d0a87f` |

---

## V14-2: the proposer signs the justify

### Motivation

AM44 item 3: "the proposer's signature does not cover the justify, so a relay could otherwise substitute another
genuine QC and withhold the vote". AM44 fixes the repeat case, but the residual is in STATUS 860-862: a relay that
races the leader's copy and arrives **first** attaches another valid QC and costs the view.

What is signed today (n42-rs `proposal_signing_message`, gov5 `H2V4ProposalSigningMessage`, byte-equal):
`base(1, view) ‖ block_hash ‖ changes_hash` (120 bytes). The kind-1 payload (`H2Proposal`) is `view ‖ block_hash ‖
justify_qc ‖ proposer ‖ signature ‖ prepare_qc (optional) ‖ tx_root_hash`; `justify_qc`, `prepare_qc` and
`tx_root_hash` are unsigned. The block hash binds the parent but not the view of the certificate on it: a parent
certified in two views (AM38's re-proposal edge) has two genuine QCs, and a relay that attaches the older one makes
followers fail the rank rule or AM38 item 6's range `justify.view < header.view <= view`, so they do not vote.

### Wire and semantics

Message **kind 8, ProposalV2** (Profile 2 only): the kind-1 payload, unchanged field by field, followed by one more
field, `justify_changes_hash` (u32-LE-prefixed, 32 bytes, like the other hashes of the codec): the changes_hash of
the justify's Commit domain, zero when the justify is Vote-domain or genesis (n42-58 round 2: no implicit fields).
The envelope is the H2 one (kind u8 ‖ u32 LE payload length ‖ payload). A v1.3 decoder refuses kind 8
(`UnknownMessageKind`), and on a Profile-2 chain kind 1 is refused, so no proposal is ever read under the wrong rule.

ProposalV2 preimage (296 bytes):

| Offset | Size | Field |
|---|---|---|
| 0 | 56 | `base(6, view)` |
| 56 | 8 | epoch (u64 LE): AM40's set epoch, Profile 2 only (ruling 3); 0 until the set-change amendment defines it |
| 64 | 32 | block_hash |
| 96 | 32 | changes_hash (the proposal's own, carried in the H2-v4 envelope as today; AM40) |
| 128 | 8 | justify_qc.view (u64 LE) |
| 136 | 32 | justify_qc.block_hash |
| 168 | 32 | justify_changes_hash |
| 200 | 32 | keccak256(qc_ssz(justify_qc)) |
| 232 | 32 | keccak256(qc_ssz(prepare_qc)), or 32 zero bytes when absent |
| 264 | 32 | tx_root_hash |

Follower order: decode (canonical; `pv2_decode`, also a kind 8 on a non-Profile-2 chain or a kind 1 on a Profile-2
chain); leader check (`pv2_leader`); the proposer signature over the V2 preimage built from the **received** fields
(one pairing; `pv2_signature`); then the QC checks (justify: genesis, Vote, or Commit with `justify_changes_hash`,
`pv2_justify`; prepare_qc: Vote, `pv2_prepare_qc`).

| Check id | Refused when |
|---|---|
| `pv2_decode` | the kind-8 message does not decode canonically, or the kind does not match the chain's profile |
| `pv2_leader` | the proposer is not the view's leader |
| `pv2_signature` | the proposer's signature fails over the V2 preimage built from the received fields |
| `pv2_justify` | the justify is not the genesis QC and verifies in neither the Vote domain nor the Commit domain with `justify_changes_hash` |
| `pv2_prepare_qc` | a present prepare_qc fails in the Vote domain | A copy with any field replaced fails the signature and is refused as forged: it is not leader
equivocation, does not occupy the view's proposal slot and carries no adoption duty (its QC was never verified). Two
copies that pass are equal in every signed field, so AM44 item 3's repeat rule holds trivially.

Leader: signs after its justify, prepare_qc and tx_root are final (AM38 item 6 already requires the justify to be
the one it sends). gov5 (review point 12) never mutates them after signing but signs before reading
`previousPrepareQC`; it reorders that (easy). A rebuild (AM38 item 6) is a new block and a new signature.

**Equivocation** (gov5 point 12): two valid V2 proposals of one leader in one view with different `block_hash` are
equivocation, as today (gov5 keys it on blockHash). Two valid V2 proposals with the same `block_hash` and a different
justify, prepare_qc or tx_root are **not** equivocation (n42-58 round 3, item D): votes bind the block hash, so they
cannot split a quorum. A follower keeps the first copy, with no evidence and no penalty, as in AM44 item 3.

Activation: **Profile 2 only.** V14-2 activates only with Profile 2; legacy (non-Profile-1) geneses are out of scope
and keep the v1.3 proposal. A v1.3 binary must refuse a Profile-2 genesis so no chain mixes the rules; n42-58 ruled
that each client proves that with a test:

| Client | Test | Commit | Result |
|---|---|---|---|
| n42-rs | `n42-qmdb-reth` `profile1_digest::tests::a_profile_2_genesis_is_refused` | `6a3967dd1` on branch `test/am39-refuse-profile2` (from main `a328a0100`) | PASS (`cargo test -p n42-qmdb-reth --lib a_profile_2_genesis_is_refused`) |
| gov5 | tests on gov5 branch `review/v14-spec-draft` | `c3c9c71d..7657f717` | PASS: refused at parse (`n42Profile 2 is not implemented`) and at start; a Profile-1 config under a version-2 digest refused as `not the configDigest 0x062330ca...` |
| n42-26 | proven by test | `8e4f285` on branch `test/v14-draft-vectors` | PASS (n42-26 review, 2026-11-30) |

What the tests show, in all three clients: the refusal comes from the `n42Profile` value, not from reading the
digest's version byte. The version byte exists only inside the hashed preimage, so no client can read it from a
genesis; a node recomputes the digest under the one version it implements and compares. gov5 states the caveat
explicitly: its digest checks are gated on `IsProfile1`, so only the profile number blocks Profile 2, and its tests
pin that. n42-rs is the same (`check_genesis_config_digest` runs only on a Profile-1 genesis; `profile1::profile1`
refuses any other `n42Profile`).

### Safety and liveness

Safety is unchanged: vote, lock and commit rules are the same; V2 only removes inputs a relay could choose. Liveness
improves: a follower's vote depends only on what the leader chose. The leader's extra cost is two keccak256 over its
QCs, each at most 662 bytes at 4,096 validators.

### Vectors (`item2_proposal_v2`)

Leader 3, view 12, block `keccak256("n42-v14-vector-block-12")`, tx_root `keccak256("n42-v14-vector-txroot-12")`,
no prepare_qc. Parent `keccak256("n42-v14-vector-block-11")` has two genuine view-11 Vote-domain QCs: A ({0,1,2},
bitmap `0x040007`) and B ({1,2,3}, `0x04000e`), unchanged from schema 0.

| Item | Value |
|---|---|
| keccak256(qc_ssz(A)) | `0xe3034fcb8d2c16d2171e1c3b967fad88245672c85149cc61d17c869d6d893d64` |
| keccak256(qc_ssz(B)) | `0xcb0ed31d987fd0ef1d82ac83459fad58947821285e301cee28e2c87c6481c6f8` |
| V2 preimage with A (epoch 0, changes 0, justify_changes 0) | `json: v2_preimage` (296 bytes) |
| V2 signature (sk_3) | `0xb06f222ead749c4139b51d3fb5be11981994f667c86aad13a5343305a1b714f198751b4693e2f9c2abd1e9376befb8be0968e82f532f641e2cf8313456056aa1d686307db54b8cb9feeeb77f3449ebd544f31b553ced1e92f668e5ff3a53381d` |
| kind-8 message | `json: proposal_v2_wire_kind8` (begins `0x08 7b010000`) |

Expected (computed): A and B both verify; the V2 signature verifies with A and is refused with B; a v1.3 signature
over the original, checked against the v1.3 preimage **rebuilt from the swapped proposal's own fields**
(`v13_preimage_rebuilt_from_swapped_proposal`), still verifies (the residual, reproduced as v1.3 defines it); a v1.3
signature does not verify under V2.

Profile-2 case (`profile2_commit_justify`): epoch 1, changes_hash `keccak256("n42-v14-vector-changes-12")`, justify a
Commit-domain QC ({0,2,3}) with `justify_changes_hash = keccak256("n42-v14-vector-changes-11")`. The justify fails
the Vote domain, verifies in the Commit domain with the carried hash and fails with a zero hash; the V2 signature
(`0xa624f6f399380e335ebe0fc30eb95a6821b7e6635ad604a67741c20945ffb29d5e1ebc7f3cb187d8aec15074826a974b15b40714b5d6be6d3e75e7de51c46e947a05a1ec1fa13984271c7394659cb67ee812587782255602a4921c22dac71abb`)
verifies, and is refused when the message carries another `justify_changes_hash`.

### Non-issues (ruled by n42-58, 2026-11-30; do not "fix")

The TC carried in a NewView and the HighQC carried in a Timeout are not covered by their sender's signature
(NewView signs `base(5, view)`, Timeout `base(4, view)`). This is not a gap. Per the HotStuff-2 paper both are
self-certifying: each is an aggregate of a quorum, n − f signatures (2f+1 at n = 3f+1) and is verified on its own (AM38 item 1), so whoever relays
it, it proves what it says, and the sender's signature would add no safety. The one exception is the proposal's
justify (V14-2): there the signature binds the proposer to the content it chose, and a follower's vote depends on that
choice.

### Resolved

- Epoch slot: tied to AM40, Profile 2 only (n42-58 round 1).
- tx_root_hash and prepare_qc are bound; gov5 confirmed it never mutates them after signing (point 12, with the
  `previousPrepareQC` reorder above).
- Activation: Profile 2 only; no fork time on Profile 1.

---

## V14-3: cache failed aggregate checks

### Motivation

AM44 item 2 makes it a MUST to verify and adopt every QC above the lock on every path. A QC above the lock is cheap to
forge (any view, a valid bitmap, any G2 point) and one forged QC can be embedded in many messages (a justify or
prepare_qc, a Timeout's HighQC, a high_tc, a NewView's TC, a Decide). GossipSub's message-id de-duplication does not
help, because the enclosing messages differ, and each copy costs an aggregate pairing check plus the public-key
aggregation over the bitmap. STATUS 860-862 asks for a cache of failed checks.

### Rule (SHOULD; local)

A node keeps an in-memory cache of aggregate checks that **failed**, each entry `(key, view)`:

```
key = keccak256("N42V14QCFAIL" ‖ set_id ‖ u32 LE len(msg) ‖ msg ‖ aggregate_signature ‖ signers_bitmap)
```

- `msg` is the exact signing message the aggregate was checked against, so the domain (Vote, Commit with its
  changes_hash, Timeout), chain identity, view and block are in the key. An embedded QC tried in two domains gives
  two entries; it is refused only when every admissible domain failed (cached or computed);
- `aggregate_signature` and `signers_bitmap` are the canonical wire bytes (canonical encoding is a MUST);
- `set_id` = keccak256 of the 48-byte public keys, in index order, of the set the bitmap was resolved against. That
  one definition covers every mode: Profile 1 and legacy HotStuff chains resolve against their configured (genesis)
  set; Profile 2 against the set of the certificate's epoch (AM40), so a failure in epoch e never blocks epoch e+1;
- `view` is stored with the key so entries at or below the lock can be dropped.

A hit means "invalid" with no BLS work; a computed failure is inserted. The key format is informative: another
client may key differently if it keys on at least the signing message, the aggregate, the bitmap and the set.

What is cached: only an aggregate check that returned false on canonical input whose bitmap resolved completely
against a known, final set. TC aggregates are cached the same way (message `base(4, tc.view)`; n42-58 round 3, item F).

What must NOT be cached:
1. a failure that depends on a set not yet known or not final (Profile 2: before the epoch-change proof);
2. a failure from a local fault (a public-key cache miss, a worker pool error, a timeout, a memory guard);
3. a QC when only the **enclosing** message failed (bad sender signature, wrong leader, equivocation);
4. successes: a positive cache, if any (n42-rs memoizes verified header QCs in the sync prescreen), is separate; a
   hit here never means "valid".

Cheap refusals (decode, non-canonical bytes, bitmap count, fewer than quorum signers, a point off the subgroup) are
not inserted. Bound and eviction: capacity is a configuration constant, default 4,096 entries (~160 KiB with views;
round 3, item F), FIFO or LRU, plus dropping entries at or below the lock. In memory only, cleared on restart.

**What a node does with a failed QC** (n42-58 round 2, covering gov5 point 10 and n42-26's review):
- it MUST never act on it (no adoption, no vote, no view entry, no commit, no W0);
- against a known, final set it SHOULD `Reject` the carrying message at gossip (GossipSub P4 penalty). `Ignore` plus an
  out-of-band penalty on the source peer is explicitly allowed: gov5's gossip validator is decode-only with no BLS
  before forwarding (AM36 item 2) and checks aggregates after Accept, in batches; n42-26 checks aggregates in the
  engine only today and moves the check to gossip in v1.5. A req/resp reply carrying one counts against the peer;
- against an unknown set (a future epoch) it is `Ignore` without penalty: the peer may be ahead, not faulty.

The cache removes the cost of **replays** of one junk QC; fresh junk (a new random aggregate per message) is bounded
by the peer penalty, not the cache.

### Wire and semantic contract

No wire change, no activation. The cache is a memo of a deterministic predicate over canonical inputs against a
fixed set, so it never changes an accept/refuse outcome; a hit counts as "not verified" for AM44 item 2.

### Safety and liveness

The key holds every input of the predicate, so a hit returns what a recomputation would; a valid QC is refused only on
a keccak256 collision with a failed one. A valid QC that shares view, block or even bitmap with a junk one has a
different aggregate, hence a different key (vectors), and is checked normally. Excluding set-dependent failures keeps
an early arrival from being refused for good.

### Vector (`item3_failed_aggregate_cache`, unchanged from schema 0)

View 20, block `keccak256("n42-v14-vector-block-20")`, set_id as above, Vote domain.

| QC | Bitmap | Aggregate over | aggregate_ok | cache key |
|---|---|---|---|---|
| bad | `0x040007` {0,1,2} | `keccak256("n42-v14-vector-junk")` | false | `0x1eb155adf42f9724e5ece290ae81d727e4106fc887cafaafe4a2d0398616d27e` |
| good_other_bitmap | `0x04000e` {1,2,3} | the block | true | `0x3b01a4e2c78594f287f335755e7dad88b538e3724f010b7f7829f96a778f4124` |
| good_same_bitmap | `0x040007` {0,1,2} | the block | true | `0x547350945a16b71c97d8b1a6766e744da51f028ee33c275e17d3ad971efbc707` |

Unit test per client (count BLS calls): (1) `bad` as a HighQC: miss, one check, false, insert; (2) `bad` inside another
message: hit, zero checks; (3) `good_other_bitmap`: miss, one check, true, not inserted; (4) `good_same_bitmap`: miss,
one check, true; (5) after a restart, `bad`: one check.

---

## V14-4: Profile-1 environment allowlist (n42-58, 2026-12-01)

### Motivation

AM44 (and rs's AM10) refuse a named list of `N42_*` variables on a Profile-1 start. The audit of gov5's testnet pin
(`9d2c521a`, `devnet/gov5-pin-9d2c521a-forbidden-modes.md`) found that list to be a **denylist**: siblings of
refused modes were accepted silently on P1, among them a state-read routing with a known reader/eviction race
(`N42_STATE_READ_QMDB`), an irreversible state-write routing, an asynchronous leader write, a push of blocks before
the leader's own write, and a separate vote-safety journal. A denylist misses every mode added after it was
written; on Profile 1 the default has to be refusal.

### Rule (MUST, every client, Profile 1)

1. At every start of every process that runs on a Profile-1 chain (validator, follower, RPC-only node; the
   execution node and the consensus process where a client has two), the node enumerates its environment and
   **refuses to start** if any variable whose name begins with `N42_` is not in that client's **allowed set**.
   The refusal names the variable and does not print its value.
2. A name in the allowed set may further restrict its values (gov5: `N42_SYNC_ANCHOR` only `enforce`,
   `N42_MDBX_SYNC` only `durable`); a disallowed value is refused like a disallowed name. A client may allow a
   name without restricting its value, but its published set says which names carry value restrictions.
3. A variable the binary sets for itself at start (a profile default applied inside the process) is not part of
   the operator's environment and is not checked; the check runs on the environment as the process received it.
4. The allowed set is **published per client** in its release notes and in this spec's table below, each name
   with a one-line reason. Adding a name is a reviewed change (coordinator approval), like a wire change.
5. Test hooks and bench switches are never in the allowed set; a release build refuses them on Profile 1
   whatever other gate (such as a bench-unsafe flag) is set.
6. Flags and config keys follow the same principle where a client has experimental ones: on Profile 1 an
   experimental or unsafe flag or config key is refused at start, not silently honoured. Each client publishes
   its refused set beside its allowed env set.

### Allowed sets (to be completed from each client's pin audit)

| Client | Allowed `N42_*` | Source |
|---|---|---|
| gov5 | `N42_SYNC_ANCHOR=enforce`, `N42_MDBX_SYNC=durable` | gov5 pin audit (above) |
| n42-rs | `N42_SYNC_ANCHOR=enforce`, `N42_SETTLEMENT_TAGS=split` (both the defaults); `N42_PROFILE` refused on P1 before it is applied; the binary's own memory defaults are set in-process and exempt (rule 3) | rs pin audit `devnet/rs-pin-cc2b119c3-forbidden-modes.md` (its check at the pin is a denylist too) |
| n42-26 | `N42_VALIDATOR_KEY` (hex or @file), `N42_KEYSTORE_PATH` / `N42_KEYSTORE_PASSWORD`, `N42_P2P_KEY`, `N42_FOLLOWER_MODE`, `N42_DATA_DIR`, `N42_CONSENSUS_VOTE_FLOOR`, transport only (`N42_TRUSTED_PEERS`, `N42_CONSENSUS_PORT`, `N42_STARHUB_PORT`, `N42_LISTEN_IP`, `N42_ENABLE_MDNS`, `N42_ENABLE_DHT`, `N42_NO_AUTO_CONNECT`, `N42_H2_IDENTIFY_PRIVATE`), `N42_ENABLE_HTTP_RPC`, `N42_MEM_LOG_SECS`, `TWIG_NO_SIMD` (byte-identical scalar twig hashes). Byte match on names, values not checked; every other `N42_*` or `TWIG_*` refuses a P1 start. Left out: `N42_ALLOW_DETERMINISTIC_P2P`, `N42_ADMIN_TOKEN`, `N42_OBSERVER_MODE`, `N42_BLOCK_JOURNAL`. | n42-26 `PROFILE1_ALLOWED_ENV`, PR #96 at `1616ae9`; the check runs in every `node` mode, before every datadir-opening command, and in `n42-init-snapshot` |

### Until v1.4 is deployed

The v1.3 testnet keeps the clients' current denylists. The runbook closes the gap operationally: after every start
and restart of every member and follower process, the operator reads `/proc/<pid>/environ` and stops if any `N42_*`
name lies outside that client's allowed set (one S check and one post-restart check, n42-58 ruling 1).

### Gate

Per client: a start with an allowed name succeeds; a start with an unknown `N42_*` name (for example
`N42_V14_4_PROBE=1`) is refused on Profile 1 and accepted off Profile 1; a disallowed value of an allowed name is
refused; the refusal message names the variable without its value.

---

## AM40 list (for the Profile-2 set-change amendment)

Items the AM40 amendment must carry, collected from this draft:
1. **changes_hash travels with every Commit-domain QC on Profile 2** (n42-58 round 3, item E, consistent with round-2
   ruling 3): wherever a Commit-domain QC is embedded (a Timeout's HighQC, a Vote's or Timeout's high_tc HighQC, a
   NewView's TC HighQC, a Decide, a header), the message carries its changes_hash explicitly, as V14-1 and V14-2 already
   do. No implicit field and no domain switching: a receiver verifies in the domain the message names, with the hash it
   carries.
2. The epoch number for ProposalV2's epoch slot (V14-2) and for set_id (V14-3).
3. The Profile-2 validator set that V14-3's set_id resolves against, and whether V14-1 applies on Profile 2 (with the
   epoch's set for its membership check).

---

## v1.5 items

1. **Legacy fresh-datadir floor** (owner decision): on a legacy (non-Profile-1) genesis a journal-less validator may
   vote at floor 0 today (n42-26's fresh legacy datadir). That is the same double-vote risk as the round-3
   counterexample above (a key that voted at view V restarts below V). Out of scope for v1.4 by c3.
2. **View-report membership proof** (gov5 and n42-rs converged, 2026-12-01; not in v1.4 by n42-90's decision). Only
   if a global serve limit is ever needed: the requester appends `member index (u16) || BLS signature (96)` (+98
   bytes) over `"n42/v14-vr-member/1" || chainId || genesis hash || requester libp2p peer id`. The domain is distinct
   from every consensus prefix and from the direct-vote hello (`"n42/vote-hello/1"`). No nonce: Noise authenticates
   the peer id, so only that key's holder can present the proof, which is therefore static per (member, peer id) and
   cacheable on both sides. The server verifies it against the validator set current at serve time (a proof stops
   counting when the member leaves the set), serves members from a reserved per-member budget and everyone else
   from a global bucket.
3. **Phone (mobile) validator rewards after Profile 1: direction** (owner, 2026-12-01, relayed by n42-90; recorded,
   not work yet). They follow the Ethereum staking model: in principle only staked validators earn rewards, and
   inactivity ("lazy") is **not** penalised; provable misbehaviour, for example double signing, **is** slashed
   (owner addition, 2026-12-01). Profile 1 is unchanged by this (AM20: phone rewards, staking and slashing are a later
   profile change; the dev reward and the faucet are a testnet mechanism). Open, undecided: the stake size; the reward
   source and rate; exits; the slash amount.

---

## Gate (proposal, after adoption)

Per client: every V14-1 entry (accept, refusals and decode cases, round-tripping the body), the JC entries included,
and the counterexample scenario (floor ≥ v); a restart test that a member which entered a view by a TC or by the
join reports that certificate (or one higher) after a restart with its journal; V14-2 accept, swap refusal,
the Profile-2 commit-justify case, and a relay-first test where the follower still votes on the leader's copy; V14-3
the five-step sequence. Then one mixed round: V14-1 as an AM37 leg with one member's journal deleted between kill and
restart and **no** operator floor (the fleet resumes within the stall bound; the member logs
`journal missing, vote floor <VAT(N0)> (N0 from <k> members)`; `<W0+2>` at tenure 1), and V14-2 on the first Profile-2 genesis with a relay
proxy (Matrix group C) that re-sends proposals with the other genuine justify ahead of the leader's copy.
JC amendment leg (5 members, v1.4 on all): restart 3 of the 5 members so that they come back at three different
views (journals intact); they must reach a common view through the (f+1)-th-highest join and the fleet must commit
again within the J bound. **J bound (n42-58; corrected by n42-90 2026-12-01 for AM33 backoff):** the first new commit comes at most **3 × T** after the last restarted member is up,
where T is the longest view timeout in force among the members at that moment (n42-90, 2026-12-01). T follows the
survivors' backoff: members that stayed up through the outage time out with no TC (fewer than a quorum up), their
consecutive-timeout count grows and resets only on a commit QC or a QC jump (AM33), so T can be anything from the
base timeout to maxTimeout (72 s to 288 s on the 8 s P1 genesis, 24 s / 96 s). The round computes the bound from its
own logs: each member's timeout in force at that moment is quoted from its log, and the pass line states the computed
bound beside the measured time. A measured time above 3 × the logged T fails even when it is under 3 × maxTimeout.
No commit within 10 minutes is a stall, and the leg fails.
The V14-1 leg runs only with the rollout condition met (≥ 2f+1 other members on v1.4).
