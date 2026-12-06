# Light client proof v1 (N42 Profile-1, H2-v4) -- APPROVED 2026-12-06 (draft 3)

Status: APPROVED 2026-12-06 (draft 3). Draft 2 (sha256 bbed95aa…0e7a) APPROVED as text by n42-b2 on 2026-12-06, with the required "What v1 does not
give" paragraph (§4, after step 8) and the §5.3 defence-in-depth note added in this draft 3. Draft 1 (sha256 095a8d74…25b8) was reviewed by gov5 (fcbea55b) and n42-26 (fd34c9d9,
`light-client-proof-v1-review-n42-26.md`); every open question is now resolved (see "Resolutions" at the end).
rs paths are at n42-rs `origin/main` 6ce77d6f0.

## 1. Scope

The proof shows that a header is **final** on a Profile-1 chain, and optionally that some account or storage values
are in the state the header commits to. Validator-set changes and execution validity are out of scope: a light client
trusts that a final header's `stateRoot` is correct. The verifier pins `chain_id`, the genesis hash `G`, and the
genesis validator set (n BLS12-381 G1 keys, 48 bytes each, in genesis order). On Profile 1 the set is fixed;
`f = floor((n-1)/3)` and `q = n - f` (`h2-consensus/src/validator/set.rs:29, 110-113`).

**Trust assumption.** Every pinned genesis key was generated honestly. v1 checks no proof of possession of the
genesis keys, as consensus does not; so a rogue key in the genesis set (one chosen as a function of the others)
could forge a QC alone, whatever f. The assumption is therefore stronger than "at most f faulty". (n42-b2 ruling
(i), 2026-12-06, from the rs independent review.)

## 2. Commit rule this proof relies on

A block B is committed by a CommitQC on `(view, hash(B))`, formed from Round-2 commit votes
(`h2-consensus/src/protocol/voting.rs:524-620`). The QC's view is the view of the proposal that carried B. It may be
later than the view written in B's header: a leader may re-propose its locked block in a later view (AM38 item 6), and
the header, hence the hash, is unchanged. A CommitQC for a descendant D also commits every ancestor of D. A proof for
target T is therefore a CommitQC for some block D with `number(D) >= number(T)`, plus the headers from D down to T.

Deferred execution is at depth 1 on Profile 1: header N carries block N-1's `stateRoot`, `receiptsRoot`, `logsBloom`
and `gasUsed` (`docs/PHASE_D_DEFERRED_EXECUTION.md:30-31`). So the result of executing block N is committed by
header N+1.

## 3. Encoding

Framing integers are little-endian. RLP and the QMDB proof bytes keep their own encodings (big-endian inside, as
defined there); a storage slot value is 32 bytes big-endian.

```
LightClientProofV1 :=
  magic "N42L" (4) ‖ scheme u8 (= 0x01) ‖ chain_id u64 ‖ genesis_hash 32
  ‖ changes_hash 32                                  -- MUST be zero in scheme 1 (Rule A)
  ‖ chain := the SYNC §5.2 commit_qc/1 payload:
       qc_len u32 ‖ qc ‖ header_count u16 ‖ header_count × (len u32 ‖ RLP(N42Header))
  ‖ state_count u16 ‖ state_count × StateEntry
StateEntry := anchor u16 (an index into chain.headers) ‖ kind u8 (1 = account, 2 = storage)
  ‖ address 20 ‖ [slot 32, if kind = 2] ‖ proof_len u32 ‖ proof (gov5 QMDB v2 proof bytes)
```

- The magic names the container; `scheme` versions what is inside: 0x01 = BLS12-381 min-pk, the H2-v4 POP
  ciphersuite, the fixed genesis set. 0x00 is reserved as invalid. A verifier MUST refuse any scheme it does not know.
  v2 (set changes, a state-root binding, a post-quantum scheme) takes a new byte.
- `qc` is the H2 wire QC (`h2-wire/src/h2_wire.rs:514-523`): `view u64 ‖ len u32 ‖ block_hash 32 ‖ len u32 ‖
  aggregate (96 bytes, compressed G2) ‖ len u32 ‖ bitmap`.
- `bitmap` is `count u16 ‖ ceil(count/8) bytes`, validator i at bit `i % 8` of byte `2 + i/8` (LSB first);
  `count == n` and padding bits zero (`h2_wire.rs:586-608`).
- `1 <= header_count <= 256` (the wire cap; n42-26 `MAX_COMMIT_QC_HEADERS`). A bare QC proves nothing about T and is
  refused. Every Profile-1 header embeds the leader's last CommitQC, so a prover always finds one within 256 headers.
- `chain.headers[0]` is D; each later header is the parent of the header before it; the last header is T. The layout
  is byte-for-byte the `commit_qc/1` reply and the CP1 `commit-qc.bin` (`h2-net/src/sync_v11/commit_qc.rs:8-12,
  112-140`). The header is the 24-element Profile-1 `N42Header`; extra data is `"N42H" ‖ view u64 ‖ [QC wire] ‖ seal
  96` (`h2-consensus/src/header_profile.rs:12-15, 61-68, 188-215`).

## 4. Verification (all steps MUST pass, in this order)

1. `magic`, `scheme == 1`, `chain_id` and `genesis_hash` match the pinned values.
2. **Rule A:** `changes_hash == 0`, checked before any pairing (`quorum.rs:99-112`). The H2-v4 commit message signs
   zero whatever hash it is given, so this check MUST stay in front of it.
3. Decode strictly: no trailing bytes, canonical bitmap with no bit at or beyond n (a bitmap with no bit set is
   refused as `quorum`), a 96-byte
   signature that decompresses, is not the identity and passes the subgroup check, `1 <= qc.view < 2^64-1`
   (`quorum.rs:613-640`), and `qc.block_hash != 0`.
4. **Header chain:** `keccak256(RLP(headers[0])) == qc.block_hash`. For every `i > 0`:
   `headers[i].number + 1 == headers[i-1].number` and `headers[i-1].parentHash == keccak256(RLP(headers[i]))`
   (`commit_qc.rs:331-370`). The view in `headers[0]`'s extra data MUST be `<= qc.view` (equality would make a
   re-proposed final block unprovable; honest nodes never certify a header whose view is above the QC's).
5. **Quorum:** `popcount(bitmap) >= q`.
6. **Signed bytes:** the 120-byte Commit-domain preimage (`h2-primitives/src/consensus/h2_v4.rs:24-32, 54-64`):
   ```
   "N42H2V4" ‖ 0x03 ‖ chain_id u64 ‖ G 32 ‖ qc.view u64 ‖ qc.block_hash 32 ‖ changes_hash 32 (zero)
   ```
7. **Aggregate check:** `FastAggregateVerify(pk_i for set bits in index order, msg, sig)` with DST
   `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` (`h2-primitives/src/bls/mod.rs:13`, `bls/aggregate.rs:61-72`). The
   genesis keys are trusted, so no proof of possession is checked here. A QC that verifies only in the Vote domain
   (phase 0x02, an 88-byte preimage) is a PrepareQC, **not** finality: it is refused with its own error, and a verifier
   MUST NOT fall back to it.
8. On success every header in `chain.headers` is final.

   **What v1 does not give.** (i) No freshness: a verified proof shows that a header is final, not that it is the
   tip. A client MUST NOT treat it as the latest block without another source of recency. A phone under §5 is safe
   regardless, because it only ever signs a block proven final. (ii) How the app obtains the pinned `chain_id`, `G`
   and the genesis set is out of scope. They MUST come from a channel the user trusts (the app build), never from the
   node being queried.
9. **State:** each `StateEntry` has `anchor < header_count` and is checked against
   `root = headers[anchor].stateRoot`, which is the state **after** block `headers[anchor].number - 1`. The key is
   `Blake3(address)` or `Blake3(address ‖ slot)` (`twig-core/src/qmdb_compat.rs:45-56`). The proof must decode (codec
   0x02, twig height 11, its leaf's active bit set) and `QmdbProof::verify_for_key(root, key)` must hold
   (`qmdb_compat.rs:816-896`). The value is gov5's `MarshalV2` account encoding or the 32-byte slot value. Sources:
   rs and gov5 `n42_getProof`, rs `mobile_getProof`, n42-26 `n42_qmdbArchiveProof` (keyed by the executed block's hash,
   so its anchor is that block + 1). QMDB proves membership only, and some nodes cannot prove keys in sealed twigs:
   a light client MUST treat "no proof" as **unknown**, never as zero or absent.

## 5. Phone-signing rules (MOBILEVERIFY v3, "mining v3"). Normative for every SDK.

**Receipt format (decided, n42-b2 2026-12-06).** Profile 1 has one receipt format, gov5's and rs's: a BLS12-381
min-pk signature with DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` over the 72-byte message
`hash 32 ‖ number u64 little-endian ‖ receiptsRoot 32`; `timestamp_ms` is carried but not signed. n42-26 (NUL DST
today) adopts it in its phone step 3. The phone vector set carries one cross-client receipt vector: a fixed key, a
fixed message, and the expected signature.

A phone that signs a receipt for block H (the 72-byte message `hash 32 ‖ number u64 little-endian ‖ receiptsRoot 32`;
`timestamp_ms` is not signed. Confirmed in code by gov5 main 537a2b92 `cmd/evmsdk/verification_receipt.go:46` and
`internal/mobileverify/receipt.go:51`, and by n42-26 main 35b99e77 `crates/n42-mobile/src/receipt.rs:46`) MUST, in this order:

1. **Check finality first.** The packet for H carries a `LightClientProofV1` whose target is **H+1** (a CommitQC
   naming `hash(H+1)`, or a later block plus headers down to H+1), with `changes_hash` zero. The phone runs §4 on it,
   then checks `header(H+1).parentHash == packet.block_hash == keccak256(RLP(header H))`, and takes `number` from
   header H, never from a separate packet field. A proof whose target is H itself is refused: only header H+1 carries
   H's results.
2. **Bind the transactions, re-execute H, then compare the receipts root.** Before re-executing H the phone
   recomputes the transactions root from the packet's transaction list, each transaction taken as its canonical
   EIP-2718 bytes, and requires it to equal `header(H).transactionsRoot`; it signs nothing otherwise. (With rule 1
   header H is final, so this binds the re-executed transactions to the final block; the pre-state read log stays
   unauthenticated in v1, as stated below. n42-b2 ruling 2026-12-06, from gov5's finding that its packets carried
   transactions in a client-internal encoding that was lossy for type 4.) The computed receipts root MUST equal
   `header(H+1).receiptsRoot` (deferred depth 1); the phone signs nothing otherwise. **The post-state root is not
   checked in v1**: the phone replays a positional read log and holds no QMDB tree. No SDK may claim a state-root
   check under scheme 1; it comes with a QMDB update witness in v2. Against a final H+1, a matching receipts root is a
   strong check even though the read log is not authenticated.
3. **No equivocation.** The phone keeps a durable, monotonic record per `(chain_id, G)`: the hash it signed at each
   height above `signed_floor`. The write is durable (fsync or the platform equivalent) **before** the signature
   leaves the device. It MUST refuse a different hash at a height it has signed, and every height `<= signed_floor`;
   re-signing the same hash is allowed. It MAY prune entries below the last height it verified final, minus one
   epoch of margin, by raising `signed_floor` to that point. A key restored or installed without its record sets
   `signed_floor` **once**, at restore time, to the highest final height it can verify then, and signs only above it.
   This rule is defence in depth: under rule 1 a phone signs only a block whose child is final, so two different
   hashes at one height would already need a consensus safety failure.

## 6. Shared test vectors (byte-exact, compared by SHA-256 of raw bytes)

`crates/n42/h2-consensus/testdata/light_client_proof_v1.json`, schema `n42-light-client-proof-v1`, with `SHA256SUMS`,
generated by one program and checked by all three clients. Common fields: `chain_id`, `genesis_hash`,
`validator_public_keys` (n = 4, f = 1, q = 3; plus an n = 6 set, q = 5), derived seeds. Each case: `proof_hex`,
`expect` (`ok` or an error tag), and for `ok` the `final_hashes[]` and decoded state values.

Error tags are defined only for single-defect proofs; every vector has one defect. A proof with several defects
MUST be refused, with any one of the applicable tags (clients check in different orders). (n42-b2 ruling (ii).)
rs's file at main `4aaa1f957` has 48 proof cases (sha256 `a6343619…5ae7`) and 8 phone cases (`8ab2e389…8525`).

| case | expect |
| --- | --- |
| `valid_direct` (D = T, 3 of 4), `valid_chain` (D = T+3), `valid_state` (account + slot at T+1) | ok |
| `header_view_below_qc_view` (a re-proposed header) | ok |
| `header_view_above_qc_view` | `link` |
| `wrong_domain_vote` (same QC signed in phase 0x02) | `prepare_domain` |
| `preimage_wrong_chain_id`, `preimage_wrong_genesis` (proof fields match the pins; the signature does not) | `bad_signature` |
| `other_set_same_size` (a valid QC from a different 4-key set) | `bad_signature` |
| `wrong_chain_id`, `wrong_genesis` (proof fields), `unknown_scheme` (0x02), `scheme_zero`, `trailing_bytes` | `format` |
| `qc_view_zero`, `qc_view_max`, `zero_block_hash`, `zero_headers`, `header_23_fields` | `format` |
| `under_quorum` (2 of 4), `n6_four_of_six` (4 of 6), `bitmap_all_zero` | `quorum` |
| `bitmap_count_mismatch`, `bitmap_padding_bit`, `bitmap_bit_beyond_n` | `bitmap` |
| `sig_identity`, `sig_not_in_subgroup`, `sig_non_canonical` | `format` |
| `nonzero_changes_hash` (a valid signature over a non-zero hash) | `rule_a` |
| `broken_parent_link`, `first_header_not_qc_block`, `number_gap` | `link` |
| `bad_state_proof`, `state_key_mismatch`, `wrong_anchor_root`, `anchor_out_of_range`, `inactive_leaf` | `state` |

Phone vectors (`light_client_phone_v1.json`): a packet for H with a proof for H+1 (ok); a proof for H+2 with headers
down to H+1 (ok); a proof whose target is H (refuse); `parentHash != hash(H)` (refuse); a receipts root that matches
header H but not header H+1 (refuse); the same hash re-signed (ok); a second hash at a signed height after a
simulated restart (refuse); a restored key at or below its `signed_floor` (refuse).

---

## Appendix A. What the clients do today

**rs (origin/main 6ce77d6f0).**
- Point 1 (verify before signing): rs has no production phone signer. `mobileverify::DeviceKey::sign_receipt`
  (`crates/n42/mobileverify/src/keys.rs:59-61`) and `mobile_verify::sign_receipt` (`mobile-verify/src/receipt.rs:99-115`)
  are called only from tests; phones on rs fleets run gov5's Go SDK. The node gives the phone nothing to verify:
  `StreamPacket` (`mobileverify/src/packet/stream.rs:33-44`) carries no QC and no next header, and
  `/mobileverify/latest` (`http.rs:445`) reports the node's own committed head.
- Point 2 (per-height record): missing. The node's `Collector` keeps one receipt per device, latest wins
  (`collector.rs:6, 68, 179`): a second, different signature silently replaces the first, with no evidence and no alarm.
- The v1 verifier's parts exist: `verify_h2_v4_decide` (`h2_finality.rs:96`), `check_commit_qc_capped`
  (`commit_qc.rs:331`), `header_qc` (`commit_qc.rs:185`), `QmdbProof::verify_for_key`, `n42_getProof`. `check_commit_qc`
  does not check the header view against the QC view today; §4.4's bound is to be added.

**gov5 (fcbea55b).**
- `cmd/evmsdk` has no CommitQC check and does not import hotstuff. The miner's `m.last`
  (`mobileverify_miner.go:366-367`) is in memory, by number only, and lost on restart. `/mobileverify/latest` is the
  node's own head, the same trust gap as rs.
- Deferred receipts root: the phone compares with `header(H).ReceiptHash` (`cmd/evmsdk/verify_v2_exec.go:166`), but on a
  deferred chain header H carries the parent's results (`miner/worker.go:2982-2994`). Of the two packet producers, the
  standalone builder (`streamverify/packetd/build.go:59-63`) refuses deferred blocks; the leader's in-build path
  (`miner/mobile_packet.go`, `worker.go:3028-3030`) has no such guard, so on a Profile-1 chain phones would reject
  nearly every non-empty block. v3 rounds can only have passed on non-deferred chains. §5.2 is the fix.

**n42-26 (fd34c9d9).**
- `n42_verify_and_send` (`crates/n42-mobile-ffi/src/lib.rs:315`) has two branches, V2 `verify_block_stream` (:346) and
  legacy V1 `verify_block` (:382); both reach `sign_receipt` (:413). No QC, finality or H+1 check, no height record.
- It checks keccak(header) against the packet hash and re-executes on node-supplied, unauthenticated pre-state; the
  computed receipts root is compared by the node, not the phone. It signs with the NUL DST (not POP) over
  `hash ‖ number LE ‖ computed receipts root` (`receipt.rs:39-49`); V1 takes `number` from a packet field.
- It decodes a plain alloy `Header`, not the 24-element Profile-1 header, so it appears to be native-chain only
  (inferred from code, not tested).

All three SDKs need both §5 rules, and the gov5 and n42-26 phones need the H+1 comparison.

## Resolutions of draft 1's open questions

- OQ-1: magic first, scheme second (gov5, n42-26). 0x00 reserved.
- OQ-2: 1 to 256 headers (gov5, n42-26).
- OQ-3: `view(D) <= qc.view`, not equality (n42-26: AM38 item 6 re-proposals). gov5 had asked for equality; equality
  would make such final blocks unprovable. gov5 to confirm the bound.
- OQ-4: "no proof" is unknown (both).
- OQ-5: v1 binds finality, the parent link and the receipts root against header(H+1); no state root (both).
- OQ-6: `signed_floor`, pruning behind the last verified final height minus an epoch; restored-key floor set once
  (gov5's pruning, n42-26's fix of the draft-1 contradiction).
- OQ-7: answered by gov5 (Appendix A).
