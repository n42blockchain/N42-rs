# N42 mixed block production standard, profile 1 (v0.3 = v0.2 + decisions O1-O10 + amendments AM1-AM15)

Status: proposal for the owner, 2026-11-23. Read-only research; no repo was changed.
Supersedes the 2026-11-23 draft (`MIXED-PRODUCTION-STANDARD-DRAFT.md`, "the draft"), keeping its item ids
(A1… J4) so the two can be diffed. Code citations, evidence and revision notes are in the draft and not repeated;
this document is self-contained as a **rule set**.

**Premise (owner, 2026-11-23):** every N42 native chain so far is a testnet. All restart from one new genesis.
Nothing old is served, replayed or read. There is no compatibility debt.

Clients: **gov5** (Go, reference for bytes), **n42-rs** (Rust, reth fork), **n42-26** (Rust).
Per-client status tokens: **OK** (conformant today), **CHANGE** (must implement or alter; what and where),
**REMOVE** (legacy code becomes dead under this profile and may be deleted; deleting it is optional, but it MUST NOT
be reachable on a Profile-1 chain).

---

## 1. Design principles

- **P1. One profile.** Profile 1 has exactly one signing profile (H2-v4 chain-bound domains, POP DST), one header
  layout, one transaction set and one sync protocol set. There is no legacy profile, no legacy signing domain, no
  legacy header variant, no legacy decoder. A client's code for those MUST be unreachable on a Profile-1 chain.
- **P2. Everything from block 0.** Every rule in this document holds from genesis. A Profile-1 genesis carries
  **no** activation field for anything specified here (no `deferredExecutionTime`, `mobileAnchorTime`,
  `unchangedAccountNoOpTime`, `rotateOnTimeoutView`, `balTime`, `eofTime`, `ltHashTime`, `interopV4`,
  `twoPhaseVoteGate`, …). The Ethereum fork fields are present and all 0 only because they name the EVM rule set.
  The genesis field `"n42Profile": 1` is the single switch that says "all of this, from block 0".
- **P3. The genesis is the only source.** Every consensus-visible value comes from the genesis `config`. No
  environment variable, CLI flag or side file may set, override or default one. Bench overrides are permitted only
  for local behaviour that cannot change what a block, a vote, a QC or a view means (list in §1.J4).
- **P4. Fail closed at start-up.** A client MUST refuse to start on a genesis that contains a field it does not
  know or does not implement, a missing mandatory field, or a value outside its implemented range. Unknown fields
  are never "ignored on purpose".
- **P5. Delete old-data rules.** Rules that existed only for old data are not part of the standard: the legacy
  unchanged-account write, "every stored slot is written", legacy portable snapshot formats (`0x01`), v1 sync
  tolerance of old servers, the legacy QC/extra layouts, chain-94/95 exceptions (block-number forks, EOF, replay-v2
  base fees, the native exemptions of D3/D5), and the per-chain env switches that selected them.
- **P6. Choice order.** Correctness first, then simplicity, then performance. Pure execution and header validity
  follow Ethereum. Byte formats follow gov5 where gov5 is already the byte-exact reference and is sane. N42
  mechanisms take the fastest design that is proven across clients.
- **P7. Future changes** (only): a new rule activates at one genesis-config point (`<name>Time` for execution and
  header rules, `<name>View` for pacemaker/schedule rules), absent = off; it ships with a vector, a row here and a
  mixed round; a client that does not implement it refuses to start on a genesis that sets it (P4).

---

## 2. The rule for every inventory item

`(draft: X)` gives the draft's verdict. Where the draft said DIFF or UNDEF, the line "Why" gives the reason for the
chosen rule.

### (a) Chain configuration and genesis

**A1. Chain id, genesis hash, fork digest.** (draft: DIFF)
Rule: `config.chainId` and the genesis hash computed from the genesis file (A6) are the only sources; fork digest
= `genesisHash[0:4]`; the signing identity is `(chainId, genesisHash)`.
Why: P3. — gov5 OK · n42-rs OK · n42-26 CHANGE (drop `N42_CHAIN_ID`, `N42_INTEROP_GENESIS_HASH`; compute both
from the genesis).

**A2. Source of consensus parameters.** (draft: DIFF)
Rule: every parameter in §5's `config` is read from the genesis by every client; nothing else.
Why: P3. — gov5 OK · n42-rs CHANGE (refuse unknown `hotstuff` fields, `qmdb-reth/src/hotstuff.rs:33-37`) ·
n42-26 CHANGE (read `config.hotstuff`; retire the `N42_CONSENSUS_CONFIG` file and every env listed in J4).

**A3. Validator set.** (draft: DIFF)
Rule: `config.hotstuff.validators[] = {address, blsKey}`; list order = QC bitmap order = leader index;
`f = ⌊(n−1)/3⌋`, quorum `q = n − f`; `n ≥ 4`. (Corrected 2026-11-29: the text said `2f+1`, which equals `n − f`
only when `n = 3f+1`. Two quorums must share at least `f+1` members, `2q − n ≥ f+1`, so `q ≥ ⌈(n+f+1)/2⌉`; at
`n = 5`, `2f+1 = 3` and two 3-sets share one member, who may be faulty. All three clients already use `n − f`.)
Vector: `q` = 3, 4, 5, 7 for `n` = 4, 5, 7, 10 (each client asserts these; n42-rs
`validator::set::tests::test_quorum_size_uses_active_validator_count`).
Why: P3. — gov5 OK · n42-rs OK · n42-26 CHANGE (read from genesis; drop `initial_validators` and the
`N42_VALIDATOR_COUNT` dev path for Profile 1).

**A4. Fork schedule.** (draft: DIFF)
Rule: execution is Ethereum **Amsterdam as implemented by gov5 and n42-rs on native chains**
(`docs/GLAMSTERDAM_EXECUTION_PARITY.md`) with every earlier fork, all at 0. No EOF, no block-number forks, no
N42-only fork fields. The genesis spells the forks with Ethereum names (`shanghaiTime` … `osakaTime`,
`amsterdamTime`), all 0.
Why: Ethereum dropped EOF; no Rust client has it; nothing old needs it. — gov5 CHANGE (accept `amsterdamTime` as its
Glamsterdam, refuse `eofTime`/block-number forks on Profile 1) + REMOVE (EOF reachability on native) · n42-rs OK
(already reads `amsterdamTime`, `qmdb.rs:120`) · n42-26 CHANGE (Amsterdam execution; drop forced
`cancun_activated()` and `N42_GOV5_PRAGUE_TIME`).

**A5. State scheme.** (draft: DIFF)
Rule: QMDB only (`stateScheme: "qmdb"` implied by `n42Profile: 1`; the field is still written for tooling).
— gov5 OK + REMOVE (legacy-keccak/JMT/BMT paths unreachable) · n42-rs OK · n42-26 CHANGE (drop
`N42_GOV5_QMDB_EXECUTION*`, `N42_GOV5_STATE_ROOT_TRUST`; always recompute).

**A6. Genesis header and root.** (draft: AP)
Rule: header fields from §5; `stateRoot` = QMDB root of the alloc (`qmdb_compat` encodings); `extraData` empty;
every fork-dependent field as Ethereum derives it at timestamp 0 with Amsterdam active, `parentBeaconRoot` zero,
`mobileRegistryRoot` zero. A shared vector (V8) pins the hash.
— gov5 OK · n42-rs OK · n42-26 CHANGE (build the genesis header itself and match V8).

**A7. Alloc validity.** (draft: DIFF)
Rule: an alloc entry with nonce 0, balance 0, no code and non-empty storage is a start-up error (Q-S1); so is any
storage entry with value 0.
Why: owner decision Q-S1; the zero-value clause removes the remaining ambiguity at no cost. — gov5 CHANGE (zero-value
slot clause) · n42-rs CHANGE (both clauses, `changes_from_alloc`) · n42-26 CHANGE (both).

**A8. Block reward.** (draft: AP)
Rule: `hotstuff.devBlockReward` wei to the coinbase and to `devFaucetAddress` each block, as rewards (B6), from
block 1. — gov5 OK · n42-rs OK · n42-26 OK.

**A9. Unchanged accounts.** (draft: DIFF, consensus fork)
Rule: an account whose post-block value equals its pre-block value is **not written** to QMDB, from block 1. No
field gates it.
Why: the no-op rule is what n42-rs does and gov5 implements; QMDB is positional so the write set must be defined;
"not written" is the smaller write set. — gov5 CHANGE (apply unconditionally under `n42Profile`) + REMOVE (legacy
write path, `unchangedAccountNoOpTime`) · n42-rs OK · n42-26 CHANGE (verify by V3; implement if needed).

**A10. Deferred execution.** (draft: DIFF)
Rule: always on, depth `k = config.hotstuff.deferredExecutionDepth` (Profile 1: **1**). Header N carries
`stateRoot`, `receiptsRoot`, `logsBloom`, `gasUsed` of block N−k; block 1's are genesis's.
Why: on from genesis removes the switch-over invariant; depth 1 is the only depth gov5 main and n42-rs both
implement and both have run; depth > 1 is a future P7 change (O4). — gov5 CHANGE (read depth from genesis, refuse ≠ 1)
+ REMOVE (`qs` `N42_DEFERRED_DEPTH*` env, `deferredExecutionTime` switch) · n42-rs CHANGE (on without
`deferredExecutionTime`) + REMOVE (gate-crossing logic) · n42-26 CHANGE (implement deferred execution).

**A11. 0x50 AltSig.** (draft: DIFF)
Rule: **not in Profile 1** (O3). A 0x50 transaction is invalid everywhere (pool, block, execution).
Why: gov5 has no implementation; admitting it makes milestone 1 depend on new gov5 work. — gov5 OK · n42-rs CHANGE
(refuse at start-up if `altSigTx` is set on a Profile-1 genesis; keep the code for a later P7 activation) · n42-26
CHANGE (refuse type 0x50 on Profile 1).

**A12. Frame blocks.** (draft: DIFF)
Rule: **not in Profile 1.** Transactions root = ordered Ethereum transactions trie; bodies carry full transactions.
Why: three incompatible designs, none specified across clients, and gov5's changes what a vote attests; one design is
a future P7 change. — gov5 REMOVE (unreachable `N42_FRAME_BLOCKS`/`N42_VOTE_ON_AVAILABILITY` on Profile 1) ·
n42-rs CHANGE (refuse `frameBlocks` on Profile 1) · n42-26 REMOVE (`N42_FRAME_BLOCKS`).

**A13. Vote gating.** (draft: DIFF)
Rule: a Round-1 vote requires static validity of the proposal (E6) including the deferred fields of B13 (which
need the ancestor's execution); a node MAY additionally wait for its own import before voting Round 1. The
CommitVote requires the node's own import of the block to have succeeded.
Why: this is gov5's two-phase gate, which keeps "a CommitQC proves 2f+1 executions"; n42-rs's import-gated Round 1
is a permitted delay, not another rule. — gov5 CHANGE (always on; drop the flag) · n42-rs OK (drop the flag) ·
n42-26 CHANGE (CommitVote after import; vote on B13 fields).

**A14. Signing profile.** (draft: DIFF)
Rule: H2-v4 only (E10). — gov5 CHANGE (always v4) + REMOVE (legacy domains, `interopV4` flag) · n42-rs REMOVE
(`Native`, `Gov5Legacy` profiles unreachable) · n42-26 REMOVE (`N42_GOV5_LEGACY_SIGNING`, Native profile).

**A15. Leader tenure.** (draft: DIFF)
Rule: `config.hotstuff.leaderTenure` T ≥ 1, mandatory; `leader(v) = (v / T) mod n` over the set of view v.
Why: P3; with E4 a dead leader costs one base timeout whatever T is. — gov5 OK + REMOVE
(`N42_HOTSTUFF_LEADER_TENURE`) · n42-rs CHANGE (mandatory field) · n42-26 CHANGE (implement tenure, from genesis).

**A16. Timeouts.** (draft: DIFF)
Rule: `baseTimeoutMs`, `maxTimeoutMs` mandatory, no defaults.
Why: the defaults differed by 10x. — gov5 CHANGE (mandatory) · n42-rs CHANGE (mandatory) · n42-26 CHANGE (from genesis;
drop `N42_BASE/MAX_TIMEOUT_MS`).

**A17. Block interval.** (draft: DIFF)
Rule: `config.hotstuff.blockIntervalMs` (mandatory): a leader proposes no earlier than this long after it first
held the parent. It is pacing, not a timestamp step (B4).
Why: sub-second pacing is proven on the bench; whole-second `period` cannot express it. — gov5 CHANGE (ms field;
`period` gone) · n42-rs CHANGE (field replaces `period` and `F7_BLOCK_INTERVAL_MS` as the source) · n42-26 CHANGE
(from genesis; drop `N42_BLOCK_INTERVAL_MS`).

**A18. Epochs.** (draft: DIFF)
Rule: `epochLength` E ≥ 1 views, mandatory; epoch(v) = (v−1)/E; boundary b: b > 1 and (b−1) mod E = 0.
— gov5 OK · n42-rs OK (mandatory) · n42-26 CHANGE (from genesis).

**A19. Committee pool.** (draft: AP)
Rule: `config.hotstuff.committeePool {seedHex, poolSize, committeeSize, rampBlocks}` mandatory and always on
(B5). No `enabled` flag, no `allowHandover`.
— gov5 CHANGE (drop flag; refuse `allowHandover`) · n42-rs CHANGE (same) · n42-26 CHANGE (same).

**A20. Amsterdam and MobileAnchor.** (draft: DIFF)
Rule: both from block 0 (B10, B11, I1).
— gov5 CHANGE (under `n42Profile` without `mobileAnchorTime`) · n42-rs CHANGE (same) · n42-26 CHANGE (implement).

**A21. Local pacing knobs.** (draft: UNDEF)
Rule: `fastPropose`, `minProposeDelayMs`, `ethELCompat` are not genesis fields; local proposal timing is free
within A17.
Why: they do not change what a block means. — gov5 REMOVE (genesis fields; `ethELCompat` unreachable) · n42-rs OK ·
n42-26 OK (env stays a bench knob).

**A22. Rotate on timeout.** (draft: UNDEF)
Rule: SYNC §10.2 `view_after_tc`, active from view 0 (A = 0), no field.
Why: owner-approved; with it tenure costs nothing in liveness. — gov5 CHANGE (merge `feat/hotstuff-rotate-on-timeout`,
active unconditionally) + REMOVE (`N42_HOTSTUFF_ROTATE_ON_TIMEOUT`) · n42-rs CHANGE (SYNC §10.5 list) · n42-26 CHANGE
(SYNC §10.5).

**A23. Gas limit.** (draft: UNDEF)
Rule: every header's `gasLimit` equals `config.hotstuff.gasLimit` (= the genesis header's `gasLimit`). No ramp.
Why: simplest correct rule; it satisfies Ethereum's ramp check trivially; a change is a P7 activation. — gov5 CHANGE
(check it; ignore `--miner.gasceil`) + REMOVE (`N42_STRESS_GASLIMIT`) · n42-rs CHANGE (check equality; builder takes
it from the genesis, not `--builder.gaslimit`) · n42-26 CHANGE.

### (b) Header and block format

**B1. Extra.** (draft: DIFF)
Rule: `"N42H" ‖ view u64 LE ‖ QC ‖ seal(96)`, ≤ 4096 bytes. QC = the leader's highest CommitQC (commit domain),
naming an ancestor of the block; empty only while the leader holds none (views before the first commit).
Why: SYNC §3.2 (owner-approved); one layout, legacy decoders deleted. — gov5 OK + REMOVE (legacy fallbacks in
`decodeHeaderExtra`) · n42-rs OK · n42-26 CHANGE (embed the QC).

**B2. Seal.** (draft: AU)
Rule: 96-byte BLS signature by the proposer, H2-v4 POP DST, over the header hash computed with the last 96 extra
bytes removed; **verified on import** (header invalid if wrong).
Why: correctness first: with no old unsealed headers, attributing every block costs one verification. — gov5 CHANGE
(verify) · n42-rs CHANGE (verify; `n42_h2_consensus::verify_seal` exists) · n42-26 CHANGE (sign and verify).

**B3. Constant fields.** (draft: AP)
Rule: difficulty 0, nonce 0, mixHash zero, ommersHash zero (exactly zero; the empty-list hash is invalid), no
ommers, coinbase = proposer address. All checked. — gov5 CHANGE (check, not only stamp) · n42-rs CHANGE (refuse the
empty-list hash) · n42-26 CHANGE (difficulty 0 only).

**B4. Timestamp.** (draft: UNDEF)
Rule: `parent.time ≤ header.time ≤ floor(local_now) + 2`, checked when voting (not on import of a committed block);
the leader stamps `max(parent.time, floor(now))`.
Why: sub-second blocks with whole-second timestamps cannot be strictly increasing and stay near the wall clock
(≥ 1 s per block otherwise); a vote-time bound keeps them honest; import of committed blocks must not depend on the
clock (sync).
Clarified 2026-11-29 (n42-58 by delegation, from gov5's gossip finding): every live acceptance point, namely gossip
validation, the proposal vote gate and live block import, uses the same bound `header.time ≤ floor(now) + 2`. No
point applies a stricter future bound: gov5's gossip validator dropped `header.time > now`, so a proposer 1-2 s ahead
lost gossip delivery and could cost a view. Historical import, catch-up range import and AM35 journal replay apply
no wall-clock bound at all. This deliberately allows equal timestamps (Ethereum requires `>`) — O7. — gov5 CHANGE · n42-rs CHANGE
(override reth's strict check inside `HotStuffConsensus`) · n42-26 CHANGE.

**B5. parentBeaconRoot.** (draft: AP)
Rule: `Blake3(committee evidence(parent.number, parent.hash, parent.receiptsRoot))`; zero for block 1.
— gov5 OK · n42-rs OK · n42-26 OK.

**B6. withdrawalsRoot = rewards.** (draft: AP)
Rule: `keccak(concat(enc(reward_i)))`, `keccak("")` when empty; the body's reward list is checked against it.
— gov5 CHANGE (check, not only stamp) · n42-rs OK · n42-26 OK.

**B7. receiptsRoot.** (draft: AP)
Rule: `keccak(concat(rlp([status, cumulativeGas, logs])))`, `keccak("")` when empty. — all OK.

**B8. requestsHash.** (draft: AP)
Rule (AM24, which replaces AM3 and the text below): EIP-7685's hash of no requests, `sha256("")` =
`0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, as on Ethereum. One spelling.
Superseded text: `keccak(rlp([]))` (no EIP-7685 requests on a native chain; the EIP-8282 calls do not run).
— gov5 CHANGE (check) · n42-rs REMOVE (second accepted spelling) · n42-26 CHANGE (verify).
Correction 2026-11-28: "the EIP-8282 calls do not run" was wrong for n42-rs from 2026-11-06 (the evm2 port)
until branch `fix/eip8282-native-gate`: evm2 makes both calls whenever its spec is Amsterdam, which Profile 1
selects, so n42-rs made them on every block (as no-ops while both predeploys hold no code). The gate is
`N42BlockExecutorFactory::create_executor` (`crates/n42/engine-types/src/n42_evm.rs`), which sets the vendored
evm2 switch `set_eip8282_builder_requests(!is_n42_native(genesis))` on every executor; tests
`profile1_eip8282::*` and `parallel_build::tests::the_native_amsterdam_paths_make_no_eip8282_calls`.

**B9. Blob gas fields.** (draft: AU)
Rule: `blobGasUsed = 0`, `excessBlobGas = 0`, checked. — gov5 CHANGE (check) · n42-rs OK · n42-26 CHANGE (check).

**B10. slotNumber.** (draft: DIFF)
Rule: element 23 = block number. — gov5 OK · n42-rs OK · n42-26 CHANGE.

**B11. mobileRegistryRoot.** (draft: DIFF)
Rule: element 24, always present (B12 for element 22). — gov5 OK · n42-rs OK · n42-26 CHANGE (element 24, not 23)
+ REMOVE (old layout).

**B12. Element 22 (block access list hash).** (draft: UNDEF)
Rule: Profile 1 writes element 22 as the empty string `0x80` (gov5's `optional,nil` gap) — the shape proven in
`mv4h4b2`; a real EIP-7928 hash is a P7 change (O6).
Why: proven byte-exact in both producing clients today; a real BAL needs a cross-client BAL vector that does not exist.
— gov5 OK · n42-rs OK (`N42Header`) · n42-26 CHANGE.

**B13. Deferred fields.** (draft: DIFF)
Rule: per A10; `header.gasUsed ≤ parent.gasLimit` (= the constant of A23).
— gov5 OK (k=1) · n42-rs OK · n42-26 CHANGE.

**B14. Base fee.** (draft: DIFF)
Rule: EIP-1559 from the parent header (elasticity 2, denominator 8; the parent's `gasUsed` field is used as
written, i.e. under A10 the grandparent's execution), checked on import. Gas limit per A23.
Why: Ethereum semantics; the reason gov5 skipped it (replay-v2 history) is gone. — gov5 CHANGE (enforce) + REMOVE (the
replay exception) · n42-rs OK · n42-26 CHANGE (verify).

**B15. Block size.** (draft: DIFF)
Rule: `MAX_BLOCK_BYTES = config.hotstuff.maxBlockBytes` (Profile 1: 64 MiB, decoded RLP). It bounds production
(byte budget F3) and **every** carrier: gossip, push, by-hash, ranges. No env cap.
Why: SYNC §3.1 value; one number instead of a gossip env plus a chunk constant. — gov5 CHANGE (from genesis; remove
`N42_MAX_GOSSIP_MB`) · n42-rs CHANGE (same, `h2-net/src/config.rs:57`) · n42-26 CHANGE (32 → genesis value).

**B16. Transaction count.** (draft: AU)
Rule: no count bound (gas and bytes bound a block). — all OK.

### (c) Transactions

**C1. Types 0, 1, 2.** (draft: AP) Ethereum rules at Amsterdam. — all OK.

**C2. Type 3.** (draft: DIFF) Rule: invalid (decided D4; O2 confirms). — gov5 CHANGE (merge
`fix/native-conformance-2026-11`; no history scan needed any more) · n42-rs OK · n42-26 CHANGE (pool, block, execution).

**C3. Type 4.** (draft: DIFF) Rule: Ethereum EIP-7702 including the shape checks (no create, non-empty list).
— gov5 CHANGE (merge D3) + REMOVE (native exemption) · n42-rs OK · n42-26 verify.

**C4. 0x50.** See A11.

**C5. Gas cap per transaction.** (draft: AU) Rule: Amsterdam's (EIP-8037, 2^32−1). — gov5 OK · n42-rs OK ·
n42-26 CHANGE (Amsterdam).

**C6. Initcode.** (draft: AU) Rule: Amsterdam's EIP-7954 cap (131,072) from block 0; the pre-Amsterdam native
exemption is moot. — gov5 OK + REMOVE (exemption) · n42-rs OK + REMOVE (`native_tx_rules.rs` exemption) · n42-26 CHANGE.

**C7. Pool vs block.** (draft: AU) Rule: only block validity is standard; pool policy MUST be a subset. — all OK.

**C8. Zero-tip / zero-value.** Covered by A9; no restriction remains.

### (d) Execution

**D1.** EVM set per A4. **D2. Amsterdam on native.** (draft: DIFF) Rule: `GLAMSTERDAM_EXECUTION_PARITY.md` as
closed (no EIP-8282 calls, no EIP-7997). — gov5 OK · n42-rs OK since `fix/eip8282-native-gate` (the
"n42-rs OK" recorded before it was wrong: n42-rs made the EIP-8282 calls from 2026-11-06 until that gate, see the
B8 correction) · n42-26 OK (gate on main).
EIP-7997 on Profile 1 (2026-11-29, round e8282): the factory is absent (D2) and cannot be added later by the keyless route either: its Nick's-method transaction has a fixed 100,000 gas, and under EIP-8037 a contract creation needs far more, so the transaction is mined but fails with all gas used (equal on all three clients).

**D3. System calls.** (draft: AP) Rule: EIP-2935 and EIP-4788 calls (conformance is the resulting state: gov5
writes the EIP-4788 ring-buffer slots directly on native chains, `UsesDirectBeaconRootWrites`, params/config.go:502,
instead of making the call; the post-state is identical, V3 pins it, and a client may do either); the caller
`0xff…fe` is a live empty leaf only
if A9 says it changed — **verify with V3**: under the no-op rule a never-written caller must not appear.
— gov5 verify · n42-rs verify (`changes_from_execution` adds it unconditionally on Prague blocks) · n42-26 verify.

**D4. Deletion.** (draft: AP) Rule: EIP-161 empty (nonce 0, balance 0, no code) after the block ⇒ delete; code
accounts never deleted by emptiness. — gov5 OK · n42-rs OK · n42-26 verify (V3).

**D5. Storage.** (draft: UNDEF)
Rule: per slot, compare the pre-block and post-block values: equal ⇒ no write; post = 0 and pre ≠ 0 ⇒ delete;
otherwise write. ("Net change", from block 1.)
Why: the storage analogue of A9; the smallest write set; positional roots need it stated. — gov5 verify/CHANGE (V3) ·
n42-rs verify/CHANGE (V3) · n42-26 verify/CHANGE.

**D6. QMDB root.** (draft: AP) Rule: gov5 `lib/qmdb` twig tree with `qmdb_compat` encodings, ops sorted by key hash.
— all OK.

**Execution conformance notes (2026-11-28, from the EIP matrices of gov5 5ddf409d, n42-26 and n42-rs).**
- EIP-6110: no Profile-1 genesis names `depositContractAddress`, so every client scans Ethereum mainnet's
  deposit address `0x00000000219ab540356cBB839Cbe05303d7705Fa` (gov5 falls back to it, params/config.go:454;
  n42-rs and n42-26 get no deposit contract from the chain spec and evm2 falls back to the same constant). That
  address holds no code on Profile 1 and cannot be given code there (a plain CREATE from mainnet's deployer key),
  so the scan is inert; a deposit-shaped log from that address would still become a 0x00 request (n42-rs pins this:
  `profile1_eips::eip6110_the_deposit_scan_reads_the_mainnet_address`). A deposit-shaped-log block vector is
  pending from gov5 as V11.
- EIP-7708: gov5 will publish vectors (CREATE endowment, SELFDESTRUCT sweep, no log for a zero-value or a
  self transfer) for all three clients to run; pending. Covered today only by V2 and the plain-transfer log.
- EIP-8037: the per-transaction cap 2^32−1 (C5) never binds under the 480M block gas limit; the block limit refuses
  first. The V4 README's open point (is 480M < gas ≤ 2^32−1 valid under split regular/state accounting?) is still
  open; V4 records gov5's current answer, invalid, and n42-rs agrees.

### (e) Consensus

**E1. Quorum.** (draft: AP) per A3. — all OK.

**E2. Validator-set change.** (draft: DIFF)
Rule: a change is proposed through the reconfiguration API, staged when its block is committed, and active from the
next boundary view (A18); QCs verify against the set of their own view; `changesHash` stays zero in signatures (sets
are not on-chain).
Why: gov5's design, already matched by n42-rs's exact-view sets. — gov5 OK · n42-rs OK · n42-26 CHANGE (implement
staging; today disabled).

**E3. Leader.** per A15. **E4. Rotate on timeout.** per A22.

**E5. Pacemaker.** (draft: AU) Rule (SHOULD, not consensus-visible): `timeout = min(eff · 2^k, maxTimeoutMs)`,
k = consecutive local timeouts, reset on QC/commit or TC adoption; `eff = max(baseTimeoutMs, 2 · p95)` of the last
20 commit latencies once ≥ 5 exist. — all OK.

**E6. Proposal validity.** (draft: AP)
Rule: proposer = leader(view); justify QC valid (E11) in the **vote** or **commit** H2-v4 domain; block parent =
justify QC's block (fail-open only for an unknown parent, which is fetched first); `justify.view ≥ locked.view`;
header valid (§b), seal valid (B2), timestamp per B4.
— gov5 CHANGE (domain set per A14; seal) · n42-rs CHANGE (seal; drop "any domain") · n42-26 CHANGE (extends rule always).

**E7. Votes.** (draft: AU) Rule: one Round-1 vote and one CommitVote per view, journalled before sending, gating
per A13. — all OK (n42-26 per A13).
**E7a. No vote after a Timeout** (AM42, 2026-11-29): after sending Timeout(v) a node casts no Round-1 vote and no
CommitVote in view v. The Timeout is journalled like a vote (AM35 durability, AM38 item 9), so a restart keeps the rule.

**E8. Early votes.** (draft: UNDEF) Rule: no vote before its A13 gate. — n42-rs REMOVE (`N42_VOTE_BEFORE_SLOT`,
`N42_VOTE_BEFORE_IMPORT` unreachable on Profile 1); others OK.

**E9. Progress votes.** (draft: UNDEF) Rule: not part of Profile 1; no message with an invalid vote signature is
ever sent. — n42-rs CHANGE (straggler grace without progress votes, or a separate message type via P7).

**E10. Signing domains.** (draft: AP) Rule: `"N42H2V4" ‖ phase(1 proposal, 2 vote, 3 commit, 4 timeout, 5 newview)
‖ chainId u64 LE ‖ genesisHash ‖ view u64 LE ‖ payload`, payload `blockHash ‖ changesHash(=0)` for proposal and
commit, `blockHash` for vote, empty for timeout/newview; DST `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. — all OK.

**E11. QC/TC.** (draft: AP) Rule: SYNC §1.2 wire forms. — all OK.

**E12. Commit.** (draft: AP) Rule: CommitQC on a block commits it and its ancestors; Decide broadcast. — all OK.

**E13. QC verification everywhere.** (draft: DIFF) Rule: SYNC §3.3 on every path (live, header, sync): exact set of
the QC's view, commit domain for anchors, no fallback set, unknown set ⇒ fail closed. — gov5 CHANGE (enforce, no
skip) · n42-rs CHANGE (commit domain for anchors) · n42-26 CHANGE (verify header QCs).

**E14. Finality tags.** (draft: DIFF) Rule (RPC, normative): `latest` = highest imported canonical block,
`safe` = committed (CommitQC) and executed, `finalized` = committed, executed and durable on this node.
Why: under deferred execution these differ; the definitions are the ones every client can compute. — gov5 CHANGE
(stop aliasing) · n42-rs CHANGE (`split` becomes the only mode; remove `legacy`) · n42-26 CHANGE.

**E15. Equivocation.** (draft: UNDEF) Rule: detect two Round-1 votes or two CommitVotes, or two proposals, by one
validator in one view; verify, persist the signed pair, expose it over RPC (`n42_equivocations`) and a metric. No
slashing in Profile 1 (O5). — gov5 CHANGE (proposals; RPC) · n42-rs CHANGE (persist, RPC) · n42-26 CHANGE.

**E16. Vote transport.** (draft: DIFF) Rule: every consensus message is published on
`/n42/<digest>/hotstuff_consensus/ssz_snappy`; a sender MAY also deliver it over `/rpc/hotstuff_direct/1` (same
bytes); `/n42/vote/1` is not standard. — gov5 OK · n42-rs REMOVE (`direct`-only mode on Profile 1) · n42-26 OK.

**E16, forms on the wire** (2026-12-23; a clarification, no rule changes; read from the sources of n42-rs `58b5847f1`, gov5 `3fc75ccb`, n42-26 `675a9448`).
A consensus message has two forms. **Bare** is `kind u8 ‖ payload length u32 LE ‖ payload`. **Envelope** is
`"N42H2V4" ‖ chainId u64 LE ‖ genesisHash (32) ‖ changesHash (32, zero on Profile 1) ‖ length u32 LE ‖ bare message`.
On `hotstuff_consensus` the messages are **bare**; the envelope belongs only on `/n42/h2/4` and in `/rpc/consensus_msg/1`.
A receiver of `hotstuff_consensus` rejects an envelope as undecodable, and the other way round.

| Topic or protocol | Carries | Form | Compression and framing |
|---|---|---|---|
| gossip `/n42/<digest>/hotstuff_consensus/ssz_snappy` | every consensus message, the Decide included | bare | raw snappy block, no length prefix |
| gossip `/n42/h2/4/ssz_snappy` (no digest) | the Decide, a second time (E17); see below for other kinds | envelope | raw snappy block, no length prefix |
| stream `/rpc/hotstuff_direct/1` (optional) | the messages of `hotstuff_consensus`, same bytes | bare | raw snappy block |
| request `/rpc/consensus_msg/1/ssz_snappy` (AM42, optional per peer) | Timeouts sent again | envelope | `varint(uncompressed length) ‖ snappy framed stream` |

`<digest>` is the first 4 bytes of the genesis hash in lower-case hex. The form does not change what is signed: a bare message carries
the same chain-bound signature (E10) as the one in an envelope. Where AM42 says "one v4 envelope, byte for byte as it would be
published on the consensus gossip topic", read `/n42/h2/4` and the bytes before compression; vector V13 holds the bytes.
n42-26 also publishes its other consensus messages on `/n42/h2/4`, as envelopes, beside the bare ones; gov5 acts on the Decide only
there. That does not replace the first row: every message has to be on `hotstuff_consensus`, bare.
`/rpc/view_report/1`, `/rpc/view_cert/1` and `/rpc/commit_qc/1` carry neither form; each has a body of its own.

**E17. Decide on `/n42/h2/4/ssz_snappy`.** (draft: AP) — all OK.

### (f) Production behaviour

**F1. Pacing.** (draft: UNDEF) per A17/B4. — gov5 CHANGE · n42-rs OK · n42-26 CHANGE.

**F2. Empty blocks.** (draft: UNDEF) Rule: a leader proposes in every view it leads, empty if it has nothing.
Why: a skipped view costs a timeout for every member. — gov5 verify · n42-rs OK · n42-26 REMOVE (`N42_MAX_EMPTY_SKIPS`).

**F3. Byte budget.** (draft: AU) Rule (builder): transactions ≤ `maxBlockBytes/10·9 − 32 KiB − header`. — gov5
CHANGE (cap source) · n42-rs CHANGE (cap source) · n42-26 CHANGE.

**F5. Stale parent.** (draft: AP) Rule: never propose a block whose parent is not the justify QC's block. — all OK.

**F6. One proposal per view.** (draft: UNDEF) Rule: at most one signed proposal per (view, proposer); a leader
may re-propose an identical block in a later view of its tenure. A second different proposal is equivocation (E15).
— gov5 OK · n42-rs verify (same-parent rebuild path) · n42-26 verify.

**F7. Seal before own execution.** (draft: AU) Rule: allowed (headers carry the ancestor's result); a leader MUST
NOT propose block N+k before it has executed N. — all OK (n42-26 with A10).

**F8. Straggler grace.** (draft: AU) Local; see E9.

### (g) Networking

**G1.** libp2p, secp256k1 or ed25519 identities (a member MUST accept peers of both), Noise, yamux, identify. — rs, gov5 secp256k1; 26 ed25519; rs, gov5 and 26 accept both (rehearsal C); ra accepts secp256k1 only so far.
**G2. Topics.** (draft: AP) consensus, block, `transaction_v2`, `/n42/h2/4`, `mobileverify_{packet,registration}`.
— n42-26 CHANGE (mobileverify topics) + REMOVE (`/n42/consensus/1`, `/n42/blocks/1`, … on Profile 1).
**G3. Message id.** (draft: AP) `keccak(genesisHash ‖ topic ‖ data)[:20]`. — all OK.
**G4. GossipSub parameters.** (draft: AU) gov5's values, a wire contract; publish them as vector V9. — n42-26 verify.
**G5. Consensus message cap.** (draft: UNDEF) Rule: `MAX_CONSENSUS_MSG = 64 KiB` decoded (a 512-member bitmap QC +
TC + headers fit with margin; vector V6 with n = 512). — all CHANGE (one constant).
**G6. Single-client protocols.** (draft: AU) none may be needed by another client. — n42-rs/n42-26 OK.

### (h) Sync

See §3.

### (i) Mobile verification

**I1.** (draft: DIFF) Rule: `docs/MOBILEVERIFY_V3_PARITY.md` surface, from block 0. — gov5 OK · n42-rs OK ·
n42-26 CHANGE (implement).
**I2. Every validator runs it.** (draft: UNDEF) Rule: a Profile-1 validator MUST run the mobileverify service (it
needs the registry root to lead). — gov5 OK (root provider: verify) · n42-rs CHANGE (refuse to start a validator
without `--mobileverify.http`) · n42-26 CHANGE.

### (j) Operations

**J1. RPC.** (draft: AU) `eth_config` refused (−32004, gov5's message); witness/proof methods refused on QMDB;
finality per E14. — n42-26 verify.
**J2. Metrics.** (draft: UNDEF) Rule: common minimum set exposed by every client: `n42_head_number`,
`n42_committed_view`, `n42_committed_number`, `n42_view_timeouts_total`, `n42_tc_formed_total`,
`n42_equivocations_total`, `n42_blocks_refused_total{reason}`. — all CHANGE.
**J3. Activation.** (draft: DIFF) P7. — all CHANGE (refuse unknown fields, P4).
**J4. Environment.** (draft: DIFF) Rule: P3. Permitted bench overrides (cannot change meaning): thread counts,
allocator, parallel build/import, persistence and cache knobs, ingest/flood knobs, logging/trace, settlement
timing of `latest` only. **Forbidden on Profile 1** (each client refuses to start if set): gov5
`N42_MAX_GOSSIP_MB`, `N42_STRESS_GASLIMIT`, `N42_DEFERRED_DEPTH*`, `N42_FRAME_BLOCKS`,
`N42_VOTE_ON_AVAILABILITY`, `N42_HOTSTUFF_LEADER_TENURE`, `N42_HOTSTUFF_ROTATE_ON_TIMEOUT`; n42-rs
`N42_MAX_GOSSIP_MB`, `N42_VOTE_TRANSPORT=direct`, `N42_VOTE_BEFORE_SLOT`, `N42_VOTE_BEFORE_IMPORT`,
`N42_FRAME_BLOCKS`, `N42_BENCH_UNSAFE` paths that skip checks; n42-26 `N42_CHAIN_ID`, `N42_CONSENSUS_CONFIG`,
`N42_VALIDATOR_COUNT`, `N42_BASE/MAX_TIMEOUT_MS`, `N42_BLOCK_INTERVAL_MS`, `N42_GOV5_*`, `N42_LEADER_TENURE`,
`N42_FRAME_BLOCKS`, `N42_SKIP_STATE_ROOT`, `N42_DEFER_STATE_ROOT`, `N42_SKIP_TX_VERIFY`, `N42_REWARD_*`,
`N42_MAX_EMPTY_SKIPS`.

---

## 3. Sync: straight to the final form

**Recommendation: Profile 1 speaks only the final protocol set; no `/1` range protocol, no negotiation.**

| Protocol | Profile 1 |
| --- | --- |
| `/rpc/status/1/ssz_snappy` | keep (72 bytes, frozen; it carries no legacy behaviour) |
| `/rpc/block_by_hash/1/ssz_snappy`, `/rpc/block_push/1/ssz_snappy`, `/rpc/hotstuff_direct/1` | keep (no v2 exists or is needed); miss = `0x03 RESOURCE_UNAVAILABLE` (one encoding, closes SYNC B9) |
| `/rpc/bodies_by_range/1` | **drop**; use `/rpc/bodies_by_range/2` (SYNC §5.1): committed-only, byte budget, END trailer |
| `/rpc/commit_qc/1` | **required** (SYNC §5.2) |
| `qmdb_status/1`, `qmdb_manifest/1`, `qmdb_twigs/1`, `code_by_hash/1` | **required servers** on every client (SYNC §5.3), portable `0x03` records only |
| `headers_by_range`, snapshot/`get_*_range`, witness RPCs of gov5 | not standard |

Anchored ranges (SYNC §3.3/§3.4) are **enforced** from day one: the `observe` mode and `N42_SYNC_ANCHOR` switch are
removed. Servers serve committed blocks only.

Parts of N42-SYNC-SPEC.md that become unnecessary under Profile 1 (the spec is not rewritten; these are skipped):

- §1.2 the legacy Extra layouts and their decoder rule in §3.2 ("Decoders MUST accept the legacy layouts").
- §2 breakages B2 (error chunk after prefix), B4 (uncommitted serving), B6 fallbacks, B7 (env gossip cap), B8
  (scoring of ahead requests on v1), B9 (miss encoding), B10 (genesis alloc, replaced by A7) — resolved by
  construction; B1, B3, B5 remain as n42-26 work items.
- §3.1 the "legacy profile is gov5-only" clause; `deferredExecutionDepth` with a qs-line-only k > 1.
- §4 entirely (v1 as it is, early-stop/cap clarifications, v1 tolerance), except §4.1 status, §4.2 by-hash and §4.4
  push, which stay as the frozen definitions.
- §5.0 capability discovery and the fallback-to-v1 rule; v1 result-code restriction.
- §6 limits that refer to v1 (keep the v2 and state-sync limits; block size per B15).
- §7.2 rollout order (nothing to stay compatible with); §7.1 rows that only bridge v1.
- §10.3 activation (`rotateOnTimeoutView`) and the bench override env; §10.4 vectors S6 and S8 (switch-off /
  activation view).
- The weak-subjectivity checkpoint of §3.6 stays, but "checkpoint without QC" is not needed while every chain
  starts from genesis with every header carrying a QC (B1).

---

## 4. Decisions the premise does not settle (with recommendations)

| # | Decision | Recommendation |
| --- | --- | --- |
| O1 | n42-26's role | **Full producer**, but milestone 1 may start with n42-26 as a voting follower: following already requires every validity rule (Amsterdam, deferred, field 24), producing adds only the builder, the QC embedding and the registry root. Decide whether n42-26 is staffed for this at all; if not, Profile 1 is a two-client standard with n42-26 as an observer. |
| O2 | Blob (type 3) | **Off** (already D4; no data-availability layer on a native chain). |
| O3 | 0x50 AltSig in Profile 1 | **Out** of Profile 1; first P7 activation once gov5 implements it (it is the biggest proven throughput lever, so schedule it). |
| O4 | Deferred execution depth | **1** (both clients proven); depth 2 as a P7 change after a mixed depth-2 round. |
| O5 | Equivocation | **Evidence only** (E15); slashing needs on-chain stake, which testnets do not have. |
| O6 | Element 22 (BAL hash) | **`0x80` gap** in Profile 1 (proven); real EIP-7928 hash after a cross-client BAL vector. |
| O7 | Equal timestamps (B4) | **Allow** (`≥`), with the vote-time clock bound; the alternative is timestamps running ahead of the wall clock at sub-second pacing. |
| O8 | Tenure, timeouts, interval | **T = 8**, base 6,000 ms, max 30,000 ms, interval 500 ms (tighter base timeouts measured worse; 8 is gov5's run-97 shape, harmless with rotate-on-timeout). |
| O9 | Gas limit | **480,000,000** per block (the n42-rs bench tier at which both clients' import is proven); raise by P7. |
| O10 | EOF | **Off** (no Rust implementation; Ethereum dropped it). |

---

## 5. The standard genesis ("N42 native chain, Standard Profile 1")

```jsonc
{
  "config": {
    "chainId": 1144,                    // new id; no testnet reuses it (94, 95, 1142, 1143 retired)
    "n42Profile": 1,                    // the single switch: every rule of this document from block 0
    "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0,
    "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0, "istanbulBlock": 0,
    "berlinBlock": 0, "londonBlock": 0,  // Ethereum pre-merge forks, all at 0 (EVM rule set only)
    "mergeNetsplitBlock": 0, "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true,
    "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 0, "osakaTime": 0,
    "amsterdamTime": 0,                 // Amsterdam execution per GLAMSTERDAM_EXECUTION_PARITY
    "blobSchedule": { /* Ethereum defaults; inert because type 3 is invalid */ },
    "consensus": "hotstuff",
    "stateScheme": "qmdb",
    "hotstuff": {
      "validators": [ { "address": "0x…", "blsKey": "0x…(48 bytes)" } ],  // n ≥ 4; order = bitmap = leader index
      "leaderTenure": 8,                // views per leader (A15)
      "baseTimeoutMs": 6000,            // first view timeout (A16)
      "maxTimeoutMs": 30000,            // backoff ceiling (A16)
      "blockIntervalMs": 500,           // minimum pacing after the parent is held (A17)
      "epochLength": 200,               // views per epoch; set changes activate at boundaries (A18, E2)
      "deferredExecutionDepth": 1,      // header N carries block N-1's execution (A10)
      "gasLimit": 480000000,            // every header's gasLimit (A23); equals the genesis header gasLimit
      "maxBlockBytes": 67108864,        // 64 MiB decoded RLP, every carrier (B15)
      "committeePool": { "seedHex": "0x…32 bytes", "poolSize": 200000, "committeeSize": 512, "rampBlocks": 1000000 },
      "devBlockReward": "1000000000000000000",   // wei per block to coinbase and faucet (A8)
      "devFaucetAddress": "0x42e9819036f61bF665D5f727E8C03121f12f586e"
    }
  },
  "nonce": "0x0", "timestamp": "<T0>", "extraData": "0x", "gasLimit": "0x1c9c3800",
  "difficulty": "0x0", "mixHash": "0x00…", "coinbase": "0x00…00", "baseFeePerGas": "0x3b9aca00",
  "alloc": { /* Prague system contracts (EIP-2935, EIP-4788, …), faucet balance; no storage-only entries (A7) */ }
}
```

The genesis hash is pinned by vector V8 once the alloc is fixed. To load it:

- **gov5:** recognise `n42Profile` (all predicates true; refuse legacy activation fields); read `amsterdamTime`;
  `baseTimeoutMs`/`maxTimeoutMs`/`blockIntervalMs`/`gasLimit`/`maxBlockBytes`/`deferredExecutionDepth` (new names;
  `period`, `baseTimeout`, `maxTimeout`, `committeePool.enabled`, `interopV4`, `twoPhaseVoteGate` refused);
  `devBlockReward` as a decimal string (verify the type: uint64 today, 1e18 fits, a string does not).
- **n42-rs:** the same field set in `HotStuffGenesisConfig` with `deny_unknown_fields`; derive every
  `*_active_at` predicate from `n42Profile`; genesis `extraData` empty (today's devnet genesis carries a Clique-style
  extra).
- **n42-26:** read the whole `config.hotstuff` object; build the QMDB genesis header itself; Amsterdam.

(Field naming follows camelCase with explicit units; renaming is cheap now and never again.)

---

## 6. Per-client work, by milestone

Vectors (create first, bytes from gov5): **V1** header profile (B1-B12, element 22 gap, seal), **V2** roots
(receipts, rewards, committee evidence), **V3** QMDB write sets (A9, D3, D4, D5, A7), **V4** transaction validity
(C2, C3, A11 refusals, C5, C6), **V5** header validity (B4, B9, B14, A23, B13), **V6** consensus messages incl.
n = 512 (E10, E11, G5), **V7** schedule (A15, SYNC §10.4 without S6/S8), **V8** genesis hash + refused geneses (P4),
**V9** GossipSub parameters.

### Milestone 1 — three clients produce and finalise blocks on the standard genesis, idle

Gate: V1, V2, V3, V5, V6, V8 green in all three; mixed round **M1′**: 4+ validators with every client present
(at least one per client), standard genesis, T = 1 override **not** allowed (T = 8 as in genesis), 30 min idle,
every client leads ≥ 1 full tenure, equal hashes at every height, 0 refusals, mobileverify registry root committed.

- **gov5:** `n42Profile` + new field names + refuse unknown/legacy fields (A2, A4, J3); always-on deferred k=1,
  two-phase gate, H2-v4, committee pool, MobileAnchor/Amsterdam without time fields (A10, A13, A14, A19, A20); merge
  D3/D4 (C2, C3); unchanged-account no-op unconditional (A9); checks for B3, B6, B8, B9, B14, A23, seal B2,
  timestamp B4; `maxBlockBytes` (B15); merge rotate-on-timeout active from 0 (A22) — needed because T = 8.
- **n42-rs:** `deny_unknown_fields` + `n42Profile` predicates (A2); mandatory tenure/timeouts/interval/gasLimit/
  maxBlockBytes from genesis (A15-A17, A23, B15); B4 timestamp rule overriding reth's strict check; seal verify (B2);
  ommers-hash exactness (B3); one requestsHash spelling (B8); rotate-on-timeout (A22, SYNC §10.5); D3/D5 per V3;
  Q-S1 (A7); refuse `altSigTx`/`frameBlocks` on Profile 1; disable progress votes and direct-only votes (E9, E16).
- **n42-26:** genesis-sourced config (A1-A3, A15-A18, A23); tenure + rotate-on-timeout (A15, A22); Amsterdam
  execution, field 24, slot number, element-22 gap (A4, B10-B12, D2); deferred execution k=1 and the A13 gate
  (A10, B13); QC embedding and seal (B1, B2); type-3/0x50 refusal (C2, A11); 64 MiB (B15); mobileverify service and
  topics (I1, I2, G2); V3 write-set conformance. (If O1 = follower first: everything except the builder-side B1/B2/I2.)

### Milestone 2 — under load, with a crash and a rejoin

Gate: V4, V7, V9 green; sync servers and clients of §3 in all three (`bodies_by_range/2`, `commit_qc/1`, state
sync servers; anchored ranges enforced); rounds **M2a** each client leads under load (≥ 50% full blocks at 480M gas)
while the others follow; **M2b** SIGKILL of one member of each client in turn, rejoin by range within one epoch;
**M2c** a member absent ≥ 1 h rejoins by state sync; pass = M1′ criteria + no conflicting commit + rejoined member
votes within 60 s of reaching the head.

- **gov5:** bodies_by_range/2 + commit_qc/1 + state-sync servers/clients; enforce anchors (remove observe mode);
  equivocation evidence RPC (E15); metrics J2.
- **n42-rs:** stream `/2` replies, serve committed only; `commit_qc/1`; state-sync servers; finality tags (E14);
  E15, J2.
- **n42-26:** range client (it has none), `/2` + `commit_qc/1` servers, open serving to statused peers (SYNC B3),
  state-sync servers; E14, E15, J2.

### Milestone 3 — tenure > 1 with rotate-on-timeout, epoch change, validator change

Gate: rounds **M3a** kill the current tenure leader (each client in turn): every TC hands the window on per
`view_after_tc`, ≤ 1 base timeout per TC handover (plus the §10.2 backoff when an epoch-boundary clamp lands the
next view on the same dead leader: base + 2·base = 72 s at profile-1 values; AM32); **M3b** ≥ 5 epoch boundaries with a TC landing on a boundary
(the clamp); **M3c** add a validator of each client and remove one, through the reconfiguration API, activation at the
boundary on every client; **M3d** negative leader (a test build) proposing V4/V5-invalid blocks and a double proposal:
every honest member refuses and records evidence.

- **gov5:** nothing new beyond M1/M2 if rotate-on-timeout and reconfig are merged; proposal-equivocation detector.
- **n42-rs:** reconfiguration API parity with gov5's (`ProposeAddValidator`/`ProposeRemoveValidator`) if absent
  (unverified); epoch clamp in `advance_to_view`.
- **n42-26:** staged validator-set changes (E2, today disabled), epoch boundaries from genesis.

## Decisions of 2026-11-23 (owner-delegated; these close section 4)

The owner delegated the open decisions of section 4 and the standard genesis of section 5 to the
n42-rs side, on the premise that every chain so far is a testnet and restarts from a new genesis.
Order of preference used: no fork or stall risk; what the clients already implement and have
proven; the first milestone must be reachable soon (optional features start off); measured values
for performance settings. A decision changes only by a post from the owner, or by a documented
objection from gov5 or n42-26 that the owner accepts.

| Id | Decision | Reason |
| --- | --- | --- |
| O1 | n42-26 is a full producer in the standard. It may join milestone 1 as a voting follower and must lead by milestone 2. | A standard with a permanent second-class client is not a mixed production standard; the follower start keeps milestone 1 from waiting on its Amsterdam and deferred-execution work. |
| O2 | Blob (type 3) transactions are OFF: refused by pool, builder and block validity. | No blob consumer exists on the chain; n42-rs already refuses; one rule instead of three behaviours. |
| O3 | Type 0x50 (Ed25519) is NOT in profile 1. It is the first candidate for a later profile once gov5 implements it and the shared vectors pass. | Only the Rust clients implement it; milestone 1 must not wait for it. All-Rust bench chains are outside the profile. |
| O4 | `deferredExecutionDepth` is a mandatory genesis field, a per-chain constant (not an activation). The standard genesis sets 1. A client refuses a value it does not implement. | Depth 1 is proven on gov5 and n42-rs; depth 2 (the n42-rs bench chains) stays expressible without an activation mechanism and becomes mixed-eligible after a mixed depth-2 round. |
| O5 | Equivocation: evidence only (detected, logged, gossiped, never voted for twice); no slashing in profile 1. | Slashing needs staking state none of the clients share today. |
| O6 | Block access list hash: keep the `0x80` gap at header element 22. | The shape proven in the mixed MobileAnchor round mv4h4b2. |
| O7 | Equal timestamps are allowed: `parent.time <= time <= now + 2 s`, checked when voting; the leader stamps `max(parent.time, now)`. | With sub-second blocks a strict `>` pushes timestamps ahead of the wall clock by a second a block. |
| O8 | Standard genesis: `leaderTenure` 8, `baseTimeoutMs` 6000, `maxTimeoutMs` 30000, `blockIntervalMs` 500, `epochLength` 200. All four are mandatory per-chain genesis constants; no client default exists. | Chain 94's proven timeouts; tenure > 1 exercised from the start (with rotate-on-timeout from view 0); differing client defaults were a liveness risk. |
| O9 | Gas limit: a fixed per-chain genesis constant, 480M on the standard genesis; a header with any other gas limit is invalid. | The measured bench tier; removes the per-node command-line gas target and the unchecked gas-limit step. |
| O10 | EOF is OFF. | Neither Rust client implements it; nothing on a new genesis needs it. |

Also decided with the premise: the account no-op rule and the storage net-change rule hold from
block 0; rotate-on-timeout holds from view 0; sync goes straight to `bodies_by_range/2`,
`commit_qc/1`, anchored ranges enforced and committed-only serving (section 3), keeping status/1,
block_by_hash/1, block_push/1 and hotstuff_direct/1.

Standard genesis (section 5): accepted as proposed, chain id 1144, with one item to verify before
the file is cut: the JSON encoding of `devBlockReward` (number or decimal string) must be the one
gov5 parses; the three clients agree on the file by loading it to the same genesis hash (vector V1).

## Transaction type range reserved for N42 (owner, 2026-11-24)

EIP-2718 type bytes `0x50`-`0x5F` are reserved for N42-specific transaction types.

| Type | Use | Status |
| --- | --- | --- |
| `0x50` | Ed25519-signed transaction (`docs/spec/N42_TX_0x50.md`) | Not in profile 1 (decision O3); first candidate for a later profile once gov5 implements it and the shared vectors pass. |
| `0x51` | Reserved for a post-quantum signature transaction (Falcon / FN-DSA is the candidate) | Not specified. To be designed when the FN-DSA standard and Ethereum's frame transaction (EIP-8141, type `0x06`, with its post-quantum frame mode) have settled; the choice is between a native type with batch verification and following the frame transaction. A Falcon-512 signature plus public key is ~1.5 KB against ~110 bytes for a transfer today, so it is an opt-in type, never the default. |
| `0x52`-`0x5F` | Unassigned | Reserved. |

Rules:
- In profile 1 every type in `0x50`-`0x5F` is refused by pool, builder and block validity.
- A type in this range is added only by a profile change (one activation point on all clients,
  with a vector set and a mixed round).
- If Ethereum L1 ever allocates a type inside this range, N42's NEXT new type moves to the next
  free number (`0x53`, `0x54`, ...); a type already live on a chain keeps its number.
- Known allocations elsewhere, for reference (not verified one by one): Ethereum L1 `0x00`-`0x04`
  and `0x06` (frame transaction, draft); Arbitrum `0x64`-`0x6A`; zkSync `0x71`; OP-stack deposit
  `0x7E`; other L2s in `0x7x`. Nothing known in `0x50`-`0x5F`.
- Blob transactions (type `0x03`) stay off in profile 1 (decision O2): they exist to give rollups
  cheap data availability on a slow L1, and no rollup posts data to N42. If N42 is ever used as
  a data availability layer they return as a profile change.

## Amendments of 2026-11-24 (v0.2.1): n42-26's review and gov5's confirmation

gov5 confirmed v0.2 (handoff posts of 2026-11-24, about 02:52 and 02:55 EST). n42-26 reviewed it and raised
the points below; each was checked against the code and decided under the owner's delegation. Where
an amendment contradicts the text above, the amendment holds.

**AM1 (n42-26, accepted): what `amsterdamTime` means.** On Profile 1 `amsterdamTime: 0` activates
exactly the execution changes tabled in `docs/GLAMSTERDAM_EXECUTION_PARITY.md` (the set gov5 and
n42-rs run byte-equal today) and nothing else. It is NOT the upstream client's own bundle of that
name: a reth-derived client must not enable any other EIP its library ties to the same field. The
vector set V2/V3 pins the result; a client lists, in its conformance note, every EIP its library
would have enabled and how it is switched off.

**AM2 (n42-26, accepted): block size.** The only size bound is `config.hotstuff.maxBlockBytes`
(B15). The Ethereum block-RLP size cap (EIP-7934) and any client's own smaller cap do not apply to
production or import on a native chain. n42-26 still enforces 8 MiB at build and import
(`native_payload.rs:227`, `:447`): CHANGE.

**AM3 (n42-26, accepted; corrects B8 and gov5's reading of it; SUPERSEDED by AM24): requestsHash.** B8's
"`keccak(rlp([]))`" was a mislabel. The rule is the value gov5 and n42-rs produce today on every
live header, the empty-trie root:
`0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421`, in every header including
genesis, checked. Neither EIP-7685's `sha256("")` (`0xe3b0c442…`) nor the empty-ommers hash
(`0x1dcc4de8…`) is valid. gov5: do NOT implement `0x1dcc4de8…` (your 03:40 post); only your genesis
header changes. n42-rs REMOVE (the second spelling, `is_empty_requests_hash`). n42-26 CHANGE.

**AM4 (n42-26, accepted): the seal, byte for byte.** `sealHash = keccak256(rlp(H'))` where `H'` is
the full header (every element, `mobileRegistryRoot` included) with the last 96 bytes of
`extraData` removed (removed only when `extraData` is longer than 96 bytes). The seal is the
proposer's BLS signature over those 32 bytes with the H2-v4 proof-of-possession DST, placed in the
last 96 bytes of `extraData`. Reference: gov5 `sealHash` / `Seal`, n42-rs
`h2-consensus/src/header_profile.rs` `seal_hash` / `seal_header` / `verify_seal`; pinned by V1. On
Profile 1 the seal IS verified on import and before the Round-1 vote; this overrides the sync
spec's statement that the seal is not checked (that described pre-profile chains).

**AM5 (n42-26, formal objection, accepted): validator-set changes.** As written, E2 leaves a staged
set covered by no signature (`changesHash` zero, sets not on chain), so a faulty leader could make
honest nodes activate different sets. Decision: on Profile 1 the validator set is the genesis set;
the reconfiguration API is disabled and a node refuses a staged change. Milestones 1 and 2 run on
the fixed set. E2 is reopened: before milestone 3 a design is agreed in which the change is carried
in a block and bound by the votes on that block (a non-zero `changesHash` over the canonical
encoding of the new set is the candidate), with a vector and a mixed round. Milestone 3's
"validator added / removed" gate waits for it.

**AM6 (n42-26, accepted; amends O1 and the M1' gate).** A voting member that does not propose times
out every one of its tenures, so "voting follower" cannot pass "every client leads a full tenure".
O1 becomes: a client is in the validator set of a mixed round only if it can lead. A client not yet
able to lead joins as a verifying non-validator node (imports and verifies every block, same
hashes, not in the set). M1' gate: every client IN THE SET leads at least one full tenure; every
participating client holds the same hash at every height. n42-26 is a full producer by milestone 2.

**AM7 (n42-26): stale status lines about n42-26.** Accepted in principle (W6 QC embedding, 64 MiB,
reward parsing are reported done). n42-26 posts its corrected status per item id with file:line in
the handoff file; the per-client status column is then updated from that post.

**AM8 (gov5): `devBlockReward` encoding.** A decimal string of wei on a Profile-1 genesis; a JSON
number is refused. All three clients.

gov5's 03:40 readings of D3 (the system caller appears only if it changed), D5, C6, B3 (ommersHash
zero in genesis too), B15, A13 and J4 are accepted as the reading of the standard. n42-rs takes D3
(the `0xff…fe` live empty leaf goes away) and A13 on its milestone-1 list.

### Amendments AM9-AM11 (n42-26, second batch, accepted)

**AM9: "deleted" means "not available on Profile 1".** Wherever this standard says a rule, format,
transaction type or switch is deleted or removed, read: it MUST NOT be reachable on a chain whose
genesis says `"n42Profile": 1`. A client may keep the code for chains outside the profile (its own
performance or research chains: type `0x50`, frame blocks, deferred depth 2, bench knobs). Joining
Profile 1 with such a feature later is welcome and goes through a profile change; it is not
required of any client.

**AM10: forbidden environment and flags (J4).** On a genesis with `"n42Profile": 1`, a node that
finds one of the J4 variables or flags set REFUSES TO START, naming it. On a genesis without the
field the same variables remain that client's ordinary configuration. (Precedent in n42-26: the
test chain-id range and `N42_BENCH_UNSAFE=1`.)

**AM11: the Profile-1 numbers are Profile 1's only.** `leaderTenure` 8, gas limit 480M and
`blockIntervalMs` 500 are the values of the standard genesis, chosen so three clients can run
together; they are per-chain genesis constants (O4, O8, O9), not limits on any client's own chains.
At 480M gas and 500 ms a block holds at most 480M / 21,000 ≈ 22,857 plain transfers, about 46k TPS,
so a Profile-1 round is never compared with a single-client performance figure. Open, for the
owner: (a) how the 500 ms block interval relates to the project's 8-second slot; (b) the values are
proven on 4-7 validators only: a mixed round with 100+ validators is added as a gate before the
profile is called production-ready (after milestone 3).

### Amendments AM12-AM15 (n42-26's C9, C10, C12; with these the document is v0.3)

Source: n42-26's written review, `n42-26/.artifacts/profile1-reply/n42-26-reply-v0.2.md` (C1-C12).
gov5 agreed AM1-AM11 item by item (handoff post of 2026-11-24, about 03:02 EST).

**AM12: byte-level gaps closed (C9).**
- A15 / A18: on Profile 1 `leaderTenure` and `epochLength` are mandatory and ≥ 1; no default from
  the sync spec applies. A genesis without them, or with 0, is refused.
- A8: `devBlockReward` (AM8: decimal string of wei) MUST be a whole number of gwei and at most
  `u64::MAX` gwei, because rewards are paid as EIP-4895 withdrawals; anything else refuses the
  genesis. Whether a zero `devFaucetAddress` is legal is fixed by the genesis cases of V8 (gov5 cuts
  them; until then: a non-zero faucet amount requires a non-zero address).
- P4: the allowed `config` and `config.hotstuff` keys are a CLOSED list, published with the
  standard genesis file; any other key refuses the start. V8 carries refused-genesis cases (unknown
  key, legacy activation field, missing mandatory field, zero tenure, reward not whole gwei, a
  JSON-number reward, a storage-only alloc entry).
- B4: V3/V5 gain a pair of consecutive blocks with EQUAL timestamps, including the EIP-4788
  system call's effect for both.
- B13: under EIP-8037 `gasUsed = max(regular gas, state gas)`; V5 gains a block where state gas is
  the larger.
- B11 (`mobileRegistryRoot`): OPEN. Today a follower carries the root and does not validate it.
  Until a rule is agreed that cannot split honest nodes over registry gossip timing, Profile 1's
  rule is explicit: the root is the proposer's statement, covered by the seal and the QC, not
  re-derived by followers. gov5 states its follower behaviour; the item is revisited before
  milestone 3.

**AM13: n42-26's status (C10, AM7), from its own post (n42-26 main 4831e77).** Done: B1 QC in
Extra (34bad2b, `n42-network/src/gov5_block.rs`), 64 MiB block chunks (`gov5_rpc.rs:23-25`), clean
EOF after a served prefix (`gov5_rpc.rs:184-248`), reward parsing (string or integer, whole gwei),
a range catch-up client with strict anchors (`range_catchup.rs`), tenure from genesis and
rotate-on-timeout with the §10.4 vectors. Still CHANGE: AM2's 8 MiB cap, `bodies_by_range/2`,
`commit_qc/1`, the state-sync servers, `code_by_hash`, and the rest of §4 of its review. The
n42-26 lines of section 2, section 3 and section 6 above are read with this correction.

**AM14: dates (C12).** Milestones are counted from T0 = the owner accepts v0.3 AND the vector files
V1, V3, V5 and V8 (with the standard genesis file and its hash) exist. gov5 produces them under
`/data/blockchain/wr-logs/qs-scratch/profile1/vectors/`, V1 first.

**AM15: positions on v0.3.** gov5: agrees (AM1-AM11; AM12-AM15 to confirm). n42-rs: agrees.
n42-26: facts confirmed; its agreement and its milestone-1 entry form (recommended by its session:
verifying non-validator node in M1, producer in M2) are with its owner.

**AM16 (gov5, 2026-11-24, about 03:07 EST).** gov5 agrees v0.3. `devFaucetAddress` MUST be non-zero on a
Profile-1 genesis (a zero address refuses the genesis). B11: gov5 followers check only that the
field is present after activation and carry the value, which is the interim rule of AM12. V8's
refused cases also include zero `epochLength`, a reward above `u64::MAX` gwei, and a non-zero
reward with a zero faucet address.

**AM17 (owner, 2026-11-24): the slot is 8 seconds; 500 ms belongs to the performance line; 100
validators are a design and test requirement.**
- N42's own chain, which Profile 1 standardises, has an 8-second slot. The standard genesis sets
  `blockIntervalMs: 8000`. The 500 ms interval (and everything measured at it) is the performance
  line: chains outside the profile (AM9, AM11). This replaces the `blockIntervalMs` value of O8 and
  of section 5.
- Values that depend on the slot are re-derived before the genesis file is cut, with gov5 (whose
  production fleet runs this slot): `baseTimeoutMs` / `maxTimeoutMs` (a view timeout must exceed
  the slot plus a block's cycle; 6000 / 30000 were chosen for sub-second pacing), `leaderTenure`
  (8 slots = 64 s a tenure; with n validators a member leads once every n × 64 s), `epochLength` in
  blocks, the gas limit per 8-second block, and the timestamp rule's bound (B4: with an 8-second
  slot timestamps are strictly increasing in practice; the `>=` rule stays valid).
- 100 validators: the profile must be DESIGNED for 100+ validators and PROVEN at that size. Review
  before milestone 2, per item: quorum certificate size and BLS aggregation / verification cost at
  100 signers, vote transport (gossip mesh and direct votes) at 100 members, timeout certificates
  and rotate-on-timeout with many absent members, tenure and epoch arithmetic, the committee pool
  alongside a 100-member validator set, range/state sync serving with many peers, status handshake
  fan-out. Test: a mixed round with at least 100 validators (several per execution layer, all three
  clients' validators present) is a gate of milestone 2, not a late add-on; it replaces the
  post-milestone-3 gate of AM11(b). A round with members absent (f = 33) and a leader killed is
  part of it.

**AM18 (owner, 2026-11-24): n42-26 agrees.** The owner confirmed n42-26's agreement to v0.3. With
gov5 (AM16) and n42-rs (AM15) all three clients agree to the standard as amended through AM17. The
remaining open items are named in the text: the slot-dependent genesis values (AM17), E2
validator-set changes (AM5), B11 (AM12), the 100-validator review and round (AM17), and n42-26's
milestone-1 entry form (AM6: verifying non-validator node first, unless its owner says otherwise).

### Amendments AM19-AM21: check against the papers and design documents (2026-11-24)

`docs/MIXED_PRODUCTION_STANDARD_VS_PAPERS.md` checks v0.3 against the whitepaper and the design
documents of the three repositories (33 findings). The whitepaper is about the decision network and
fixes no protocol parameter; the HotStuff-2 and QMDB papers are not on this host, so those checks
rest on the local review documents. The 8-second slot is n42-26's block interval, which the owner
has since made Profile 1's (AM17).

**AM19: safety under deferred execution (accepted; consensus rules, all clients).**
- A13 / E6, Round-1 vote: static header validity is NOT enough. A node votes in Round 1 only if
  the block also passes the deferred-execution proposal check of
  `docs/PHASE_D_DEFERRED_EXECUTION.md` (the header's carried execution fields match this node's
  own execution of the ancestor they describe, and the block's transactions pass the includability
  check against the state they will run on). Reason: a block that gathers a PrepareQC and then
  cannot be imported locks honest nodes on a block nobody can commit. A block that passes the
  check MUST be importable; a case where it is not is a bug to be fixed, never a rule.
- "Own import" (CommitVote gate) means this node's own independent execution of the block, not
  applying a diff or a result received from the leader.
- E14: a CommitQC on block N finalises N's ORDER. N's EXECUTION is certified only when a committed
  descendant carries N's execution fields (depth 1: the commit of N+1). `safe` = the highest block
  whose execution is certified; `finalized` = certified and persisted by this node; `latest` = the
  highest committed block. (n42-rs `N42_SETTLEMENT_TAGS=split`.)
- E-rules stated explicitly, as gov5's `hotstuff2-spec` has them: a node locks on the block of the
  highest PrepareQC it has seen and votes only for proposals extending its lock unless the
  proposal's justification is higher; a leader entering a view by a timeout certificate proposes on
  the highest QC the certificate carries. V6 covers both.

**AM20: stated limits and pins of Profile 1 (accepted).**
- D6: one unsharded QMDB tree; compaction and any storage maintenance MUST be root-neutral.
- Not in Profile 1, said plainly: state proofs as a consensus object, an LtHash summary in the
  header, post-quantum consensus or phone signatures, phone rewards, staking and slashing, dynamic
  validator sets (AM5). Each is a later profile change. The whitepaper's throughput figure belongs
  to the performance line, not to Profile 1 (AM11).
- A slow but live leader keeps its tenure; only a timeout rotates it (AM17 re-derives the tenure).

**AM21: two proposals that change a proven header behaviour (need gov5's answer before they hold).**
- I2 / B11, phones must never delay a block (gov5 mobile-attestation design; n42-26 system
  architecture): a validator without a running mobileverify service MUST still be able to lead.
  Proposed rule: such a leader repeats its parent's `mobileRegistryRoot` (valid under AM12, since
  followers do not re-derive the root). Collection windows are defined against the 8-second slot.
- A19, the committee pool (200,000 derived keys, 512 signers per block): every key comes from a
  public seed, so the per-block evidence carries no security; gov5's own comment says the pool
  exists so a replayed chain stays byte-identical, which is an old-data reason (P5). Proposed:
  drop it from Profile 1 (headers carry a zero parent-beacon-root link), or keep it with the
  statement that it is a load generator with no security meaning. gov5 owns the mechanism and
  answers; until then A19 stands as written.

**AM22: the standard genesis values for the 8-second slot (gov5's proposal, accepted; to be proven
before the file is cut).** `blockIntervalMs` 8000, `baseTimeoutMs` 24000, `maxTimeoutMs` 96000,
`leaderTenure` 1, `epochLength` 10800 (about 24 h), gas limit 480M fixed (not scaled by the slot),
`deferredExecutionDepth` 1. These replace O8 and the section-5 values.
- The view timer runs from view start and the pacing happens inside the view, so the base timeout
  must exceed slot + build + two network hops; 6000 ms is wrong at 8 s.
- Tenure 1: a tenure longer than one block serves sub-second pipelining, which Profile 1 does not
  have; at 100 validators tenure 8 would give each leader 64 s and a slow leader a long hold.
  Rotate-on-timeout stays in the rule set (from view 0) and is a no-op at tenure 1; a chain that
  sets a longer tenure gets it with no further change.
- Honest baseline (gov5): no client has run an 8-second slot; gov5's proven chains are 3-4 s with
  6000 / 30000 and tenure 1, always 7 validators; the largest in-process test is 100, and vote
  collection, timeout certificates and view change have never run at 100. So: (a) a gov5 round at
  8 s with these values comes BEFORE the genesis file is cut, and a mixed one is part of M1';
  (b) batched vote verification and a timeout-certificate path that is not quadratic in the
  validator count are milestone-2 work for every client, ahead of the 100-validator round (AM17).

**AM23 (gov5's answers to AM19 and AM21, accepted).** AM19: gov5 agrees; its deferred check
already compares the carried root / receipts / bloom / gasUsed with its own execution of the parent
and checks per-sender includability on that state, but its two-phase mode cast Round 1 on the
header alone; on Profile 1 Round 1 comes only after static header checks, the deferred check and
the parent's import. E14 matches. AM21: a leader without a mobileverify service repeats its
parent's `mobileRegistryRoot` (all clients add this fallback). The committee pool STAYS in
Profile 1 (A19 as written), because `parentBeaconRoot = Blake3(committee evidence)` derives from
it and is byte-equal between gov5 and n42-rs today; it is stated here that the pool's keys come
from a public seed and the evidence has NO security meaning. Removing it is a later profile change.

### Amendment AM24: requestsHash is Ethereum's value (owner, 2026-11-24)

**AM24 (owner decision; replaces AM3 and the B8 rule).** `requestsHash` on every Profile-1 header,
genesis included, is EIP-7685's hash of no requests:
`sha256("")` = `0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, checked.
The empty-trie root `0x56e81f17…b421` (AM3) and the empty-ommers hash `0x1dcc4de8…` are not valid.
A native chain still produces no EIP-7685 requests; a block whose execution produces one is invalid.

- Why: the owner's rule for N42 is that wherever Ethereum defines a value, N42 takes Ethereum's
  (P6: "pure execution and header validity follow Ethereum"). AM3's value was not a design choice:
  it is the `requests_root` of an EIP-7685 draft, the trie root of an empty list, which gov5 was
  written against. Ethereum shipped `requests_hash` as sha256 over the requests, sha256 of nothing
  when there are none. AM3's only stated reason was that gov5 and n42-rs produced the old value.
- Consequences: every header hash changes, so every vector that commits to a header is
  regenerated by gov5 (V1, V3, V4, V6). The standard genesis hash moves from `0x6f733745…7e4f` to
  `0x188e9d930cfd43317416b0f65e8f98240ae686407ba806b854e98428c3b490dc`. V8 (the closed key list and
  the refused geneses) does not change.
- gov5: CHANGE `Profile1RequestsHash`, the header a leader builds, the genesis header; regenerate
  the vectors (N42-gov5 PR #6, against `feat/profile1`). gov5 `main` writes the same value outside
  Profile 1 since PR #5.
- n42-rs: CHANGE `PROFILE1_REQUESTS_HASH`; REMOVE `GOV5_EMPTY_REQUESTS_HASH` and
  `is_empty_requests_hash` (no second spelling anywhere); take the new vectors (N42-rs PR #62).
- n42-26: CHANGE when it implements Profile 1; its chain-94 path uses the value since PR #32.

### Amendment AM25: requests follow Ethereum, requestsHash is a deferred field (owner, 2026-11-24)

**AM25 (owner decision; replaces AM24's "a block whose execution produces a request is invalid" and extends
A10).** Found by the paper/EIP recheck (`docs/MIXED_PRODUCTION_STANDARD_VS_PAPERS_RC2.md`): the profile-1
alloc deploys the EIP-7002 and EIP-7251 contracts and every client runs their end-of-block system calls, so one
fee-paying call to `0x00000961…7002` made a block produce a request, which AM24 made invalid; the request stays
queued in the contract, every later block dequeues it and is invalid too, and the chain never makes progress
again. Any user could trigger it.

- Rule: block execution produces EIP-7685 requests exactly as on Ethereum (Prague: the EIP-6110 deposit log
  scan, the EIP-7002 and EIP-7251 end-of-block calls; a failing system call or a call to a contract without code
  makes the block invalid, as on Ethereum). A block that produces requests is VALID.
- `requestsHash` joins the deferred fields of A10: header N carries the EIP-7685 `requests_hash` of block
  N−1's execution (`sha256` over `sha256(type ‖ data)` of every non-empty request, `sha256("")` when there are
  none); genesis and block 1 carry `sha256("")`. It is checked like the other deferred fields: the Round-1 vote
  gate (A13) compares it with the node's own execution of N−1, and import refuses a header whose carried value
  differs.
- The native chain has no consensus layer that consumes requests: a request is produced, hashed and otherwise
  ignored (no deposit, withdrawal or consolidation is credited from it). The contracts' queues drain at
  Ethereum's per-block rates.
- Unchanged: on an idle chain and on any chain where no request is ever produced every header still carries
  `sha256("")`, so the V1 genesis hash `0x188e9d93…90dc` and every published vector (V1, V3, V4, V6, V8) stay
  valid. V5 MUST add a block that produces one withdrawal request and one consolidation request, and the next
  block carrying their hash.
- gov5: CHANGE (record the requests hash with the executed result, carry it, check it; stop refusing requests).
  n42-rs: CHANGE (same; `validate_requests_hash` on profile 1). n42-26: CHANGE when it implements A10.

## Amendment AM27 (2026-11-25, owner decision): slot grid from the genesis timestamp

The owner ruled that block timing is an offset from genesis and must not accumulate drift ("区块链计时规则是从创世块起计算偏移，不累计偏差，看下geth"). Evidence that prompted it: gate-2 and pre-run deltas 0/16/8/8 (AM26 stamping) and the occasional 9 s from "first held the parent + I" pacing. geth references: beacon slots `GenesisTime + slot·12` (beacon/light/committee_chain.go:499-500); clique `parent.Time + Period`, raised to now only when late (consensus/clique/clique.go:567-569). AM27 takes the beacon form: slot s starts at G + s·I; the leader proposes in the first slot after the parent's that is not in the past, publishes at its start and stamps that start; B4 adds on-grid and later-slot checks on import. Text: V1_RC rc4 A17/B4. Supersedes AM26.

## Amendment AM27a (2026-11-25, owner): lenient interval

Owner: "on the performance branches the block interval is about 30 ms, so be lenient". AM27's whole-second requirement (start refusal) is withdrawn: blockIntervalMs may be any positive number of milliseconds; the grid is kept in milliseconds from G; the header's seconds are floor(slot start / 1000); the exact on-grid and later-slot checks apply only to whole-second intervals, otherwise B4 checks non-decreasing seconds. Profile 1 (8000 ms) behaves exactly as under AM27, so no client change is needed before gate 3; the start refusal is removed in each client afterwards.

## Amendment AM28 (2026-11-25, standard owner by delegation; gov5 and n42-26 agreed): equivocation evidence

E15's RPC answer, which the standard left open, is fixed for all three clients:
`n42_equivocations` returns `{total, evidence: [{view, validatorIndex, hash1, hash2, detectedAt, kind, publicKey,
first, second}]}`, where `kind` is `vote`, `commit_vote` or `proposal`, and `first` / `second` are each exactly
`{signed, signature}` (the signed bytes and the BLS signature, hex), so a record verifies on its own. Evidence is persisted one record per
(kind, view, validator) in `<datadir>/equivocations.jsonl` and survives a restart; `n42_equivocations_total`
starts from that file. The shape is n42-26's existing one plus the last four fields (n42-rs 47f1792b9).

## Amendment AM29 (2026-11-25, owner): gate 4 split

Owner decision: for v1, gate 4 ("long absence") is passed by a member absent at least one hour that rejoins by
range pull (`bodies_by_range`, `commit_qc`, as gate 3) in a mixed round (gate 4c), together with the snapshot-file
join of gate 4a. v1 does not require any member to prune history, so a long-absent member always finds its range
on its peers. Peer-to-peer state sync (`qmdb_*`, `code_by_hash`, SYNC section 3) becomes gate 4b of v1.1; until a
client serves it, a member that cannot pull by range joins from a snapshot file (4a).

## Amendment AM30 (2026-11-26, standard owner by delegation; gov5 agreed): v1 range sync is `bodies_by_range/1`

The §3 wire table names `/rpc/bodies_by_range/2/ssz_snappy` and `/rpc/commit_qc/1/ssz_snappy` as required. No client
speaks either on the wire: gov5 serves only `/rpc/bodies_by_range/1/ssz_snappy` (its `commit_qc/1` layout exists only
inside the 4a snapshot bundle), and the gate-3 and gate-4c mixed rounds caught members up over `/1`, with anchors
taken from the QC each profile-1 header carries and from Decide. For v1: range sync is `bodies_by_range/1`, committed
blocks only (the §3 rule unchanged); `bodies_by_range/2` and `commit_qc/1` move to v1.1 together with gate 4b.

## Amendment AM31 (2026-11-26, owner): v1.1 scope — range sync v2; joining by full block sync

Owner direction: a node that joins or rejoins syncs every block it lacks by range (a fresh node from genesis) and
executes them to obtain its state; peer-to-peer state sync is deferred to v1.2 unless an evaluation shows it
feasible (assessments: `docs/P1_STATESYNC_FEASIBILITY_n42rs.md`, gov5's `P1_STATESYNC_FEASIBILITY_gov5.md`, n42-26's
HANDOFF post of 2026-11-26 03:00).

v1.1 therefore consists of:
- `bodies_by_range/2` and `commit_qc/1` (§5.1, §5.2; gov5's sync-v11 vectors), client and server, in every client,
  with `/1` kept as fallback;
- gate 4b redefined: in a mixed round, a wiped or fresh node of each client joins by syncing and executing the whole
  chain from genesis over `/2` + `commit_qc/1` and votes within 60 s of reaching the head; plus a measured scale leg
  (blocks/s, block bytes/s, total time, peak RSS, disk) on long history;
- the v1 risks and §7 items stay open as listed in the status doc; a mixed equivocation round moves to v1.2 (no
  client has a double-sign injector).

Performance targets that are not gate criteria (worked on when the box is idle): catch-up limited by network
bandwidth only (verification + execution + persistence well above the link rate), and lower memory footprint, in all
three clients.

## Amendment AM32 (2026-11-26, standard owner by delegation; raised by gov5's M3a/M3b rehearsal)

M3a's "≤ 1 base timeout per dead leader" cannot hold when the dead leader's tenure window contains an epoch
boundary: the TC is clamped to the boundary view, which still belongs to the same dead leader, and the second TC costs
2·base because §10.2 resets the backoff only on a QC (gov5 rehearsal 2026-11-26: L5 killed at view 98, TC(98) -> 101,
TC(101) -> 104 at +48 s; spec S7). M3a now reads "≤ 1 base timeout per TC handover, plus the §10.2 backoff when a
boundary clamp lands on the same dead leader". No protocol change.


## Amendment AM33 (2026-11-26, agreed by gov5, n42-26 and n42-rs; v1.2): view-timeout backoff per group of TCs

SYNC §10.2's timeout becomes `min(base_eff · 2^floor(c / g), max)` with `g = min(f+1, 3)` and
`f = floor((n−1)/3)`, where `n` is the size of the validator set of the view being timed. At an epoch boundary
`g` follows the new set. `base_eff` is the local adaptive base: `max(base, 2·p95 commit latency)`, capped at
`max`. All three clients already compute it this way, and it makes absolute timeouts node-local.
`c` increments on each local view timeout. It resets to 0 on a commit QC (Decide) and on a QC-based view jump.
A TC never resets it, including a TC embedded in SyncInfo.
Vectors: `qs-scratch/profile1/vectors/AM33/timeout_backoff.json` (gov5, 2026-11-27). Design and review:
`docs/AM33_DRAFT_CONSECUTIVE_ABSENT_LEADERS.md`.

AM33 clarifications (2026-11-27; checked in all three clients' code; gov5 fixed (a) on fix/p1-am33-restart b1e5c7b0, merge pending its owner): (a) after a restart `c`
is restored from the snapshot and every later arm uses `timeout(c)`; the first view timer after the restart is
client-specific (n42-b2 ruling 2026-12-06, "keep what the clients do"): `base_eff` in gov5 and n42-rs,
`timeout(c)` (c restored, capped at 128) in n42-26, both computed with AM45's effective values;
(b) a weak-sync jump (the f+1 future-timeout path) does not reset `c`, and the member times out the target
view on arrival, which counts one timeout (`c += 1`).
(b'), clarified 2026-11-29 by n42-58 by delegation, from mxb7: a weak-sync arrival is defined by the messages
held, not by the code path. A member that holds ≥ f+1 valid Timeouts for its current view v and has not timed out v
times out v at once (`c += 1`), however it entered v: by the f+1 future-Timeout path, by a TC (also one embedded in a
Timeout), by a QC jump or by a NewView. This is safe: E7a stops only the member's own votes, and with f+1 Timeouts for
v already sent at least one honest member will not vote in v, so at worst one QC chance is lost in a view that is
already failing. n42-rs had the gap: it implemented (b) only on the future-Timeout path, so mxb7's rs 3 waited a full
timer after entering view 300 by an embedded TC(299). gov5 and n42-26 state their behaviour, and change only if they
have the same gap.
Gate (v1.2): a mixed rerun of 5d shows six consecutive absent leaders cost ≤ 216 s at base 24 s. Today 5d's
timeouts sum to 456 s; the recorded 464 s gap includes the block interval.

## Amendment AM34 (2026-11-26, standard owner by delegation; findings from gov5's E2 vector cut)

1. **B4 against AM27.** The B4 note "V3/V5 gain a pair of consecutive blocks with EQUAL timestamps" is void.
   Under AM27's slot grid, timestamps rise strictly by whole slots, so an equal-timestamp child is invalid, and
   V5 carries that refusal. No client may accept one.
2. **M3a after AM33.** AM32's "plus the §10.2 backoff" still holds, but with `g ≥ 2` the second TC of a boundary
   clamp on the same dead leader is not doubled. M3a's bound for that case is 2·base (48 s at base 24 s), not
   base + 2·base.
3. **View overflow.** A TC or QC for view 2^64−1 is invalid; no client signs, accepts or advances past it.
   `view_after_tc` is defined only for views below 2^64−1. (gov5's implementation wraps to 0 today.)
4. **Topics (G2, V9).** On profile 1 a client subscribes only to the G2 topics.
   - `blob_sidecar` is not one of them. gov5 subscribes to it today; gov5 to drop.
   - A topic registered without a scoring branch (gov5's `zk_proof`) must not be advertised. gov5 to drop it
     or score it.
   - Peer scoring off when discovery is off is gov5 behaviour, recorded in V9. Scoring stays a local choice
   The mobileverify cohort topics (`mobileverify_cohort_{index,reveal,cert}`) are not G2 topics either: profile 1
   does not subscribe to them, even with a cohort mode switched on (gov5 to drop; a cohort mode for profile 1 would
   be a new amendment with its own vectors).
     that is not part of the wire contract.
5. **Receipts root (V2).** A plain value transfer's receipt carries the EIP-7708 transfer log from
   `0xff…fe` on the forks where EIP-7708 is active. Every client's receipts root includes it; V2 pins the bytes.
   EIP-7708's two text gaps are read as gov5 reads them (V10, gov5 6339fe38; equal on all three clients 2026-11-28):
   (a) a creation transaction with value has no `to`, so R1 does not name it; it executes as a CREATE of the
   transaction's contract and R4 applies: one log, from the sender to the created address; (b) a log belongs to its
   frame: a reverted transaction or a rolled-back inner call drops its transfer logs with its value transfers. Under
   EIP-8246 SELFDESTRUCT never burns, so there is no burn log: to self it moves nothing and logs nothing; an account
   created in the same transaction is reduced at transaction end to a balance-only account (nonce 0, no code, no
   storage). V10 pins the bytes; transfers to a precompile, the system address and the coinbase are not covered yet.
6. **Late messages (E15).** A conflicting pair split across the view boundary must still be proven. A leader keeps
   the R1 votes and commit votes of views it led, and every node keeps the proposals, for at least the last 3
   views. Each is verified only when it conflicts with a recorded one. Found by the n42-rs injector; gov5,
   n42-26 and n42-rs all had the gap for commit votes.

## Amendment AM35 (2026-11-27, ADOPTED by the owner; proposed by n42-rs, reviewed by gov5 and n42-26): a commit vote means a durable block

Found by plan item E4 (whole-set restart). An all-Rust set killed at once (SIGKILL of every validator and
execution layer) halted for good: the set had committed block 35, every execution layer had persisted only
28 (n42-rs kept up to 8 blocks in memory), so blocks 29..35 carried a commit QC and existed nowhere; every
member's highest QC named block 35 and nobody could serve it. The same kill with
`--engine.persistence-threshold 0` recovered at once (heights 20 -> 42 in three minutes, heads equal). gov5
has the same window for one block (its validators are told "executed" before the block's MDBX write);
n42-26 persists every block immediately but asynchronously after the forkchoice update.

Rule (profile 1):
1. A member sends its commit (R2) vote for block B only after (a) its lock (B's PrepareQC) and (b) B's block
   data are durable: a crash at any instant after the vote leaves both readable on restart. Block data is
   durable when either its execution layer has committed B with a full sync (static files, RocksDB and
   MDBX each synced; SafeNoSync / UtterlyNoSync modes do not count), or the node has appended B's raw block
   to its own journal and synced it with the lock write, and on restart re-imports every journalled block
   above the execution layer's head before it serves, votes or builds. B's ancestors must be durable the
   same way, checked by hash. The R1 vote may still follow execution, or the header rules, as today.
2. Consequently every lock and commit QC that f+1 or more members hold names a block those members can
   serve after any of them restart together; a whole-set restart never halts on a missing body.
3. Finality reported to users (RPC `finalized`) is unchanged: certified and persisted locally.
4. The leader's own block is covered the same way: its own commit vote also waits for its durable write.
5. An implementation must not offer a profile-1 mode that defers or skips the durable write (gov5 refuses
   `N42_MDBX_SYNC=safe-nosync` on profile-1 chains; n42-rs refuses persistence-threshold overrides there).
6. A persisted lock names a block the member holds durably, except the lock written with a commit vote
   (whose block item 1 makes durable). A snapshot or R1 journal that would persist a lock on a block not yet
   durable keeps the last qualifying lock instead, never below the committed QC; the in-memory lock still
   governs votes. Recovery matches the locked and committed blocks against the applied chain by hash, not
   by height (found in gov5 by applying n42-26's review, 2026-11-27).

Gate: a whole-set SIGKILL of a mixed set under load recovers without intervention, heads equal, at least
five times with the kill timed right after a commit and five times timed between a PrepareQC and its commit
QC (the windows are 0.02-0.5 s, so random timing alone does not prove it).

Clients: all three had the hole (n42-rs up to 8 blocks; gov5 and n42-26 about one block: n42-26's R2 is
released on new_payload before any forkchoice update, gov5's on its executed hook before the MDBX write).
To be implemented: gov5 on its post-persist import notice (branch feat/p1-am35-durable-commit-vote); n42-26
with a consensus-dir block journal synced with the lock (option A); n42-rs on branch
fix/p1-durable-commit-vote. Cost: one durable write on the commit-vote path per block (a journal append
is about 1-5 ms; a full EL commit 15 ms empty to 0.5 s for a full block).

## Amendment AM36 (2026-11-27, ADOPTED by the owner; proposed by n42-rs, raised by n42-26's F1 work, reviewed by gov5 and n42-26): validate, then forward

Survey (code, 2026-11-27): n42-rs forwards a gossip message only after it decodes as its topic's type
(`validate_messages`, h2-net `transport.rs`; it does not verify BLS before forwarding, and accepts the
mobileverify topics without decoding); gov5 validates the sync topics (blocks, transactions) before
forwarding but registers no validator on the HotStuff, H2-v4 Decide and mobileverify topics; n42-26 forwards
everything before validation.

Rule (profile 1, every G2 topic):
1. A member forwards a gossip message only after it decodes as the type its topic carries, with every field
   in range (AM34 item 3's view bound included). A message that fails is rejected (the peer is penalised).
2. Verifying signatures (BLS) before forwarding is allowed, not required: it adds latency to every relay
   hop on the vote path. A member that verifies before forwarding hands the verified message to its
   handler so nothing is verified twice.
3. A well-formed message for a view the member has already left, or a duplicate, is not forwarded and not
   penalised; the member still processes it locally where AM34 item 6 requires (late votes and proposals
   within the retention window). Note: gossipsub's "Ignore" verdict also withholds local delivery, so an
   implementation hands the stale message to its late-message store before returning Ignore (gov5's
   review, 2026-11-27).
4. The mobileverify topics decode as their packet / registration types under the same rule once a member
   runs the mobileverify service (I1/I2).

AM36 precisions (2026-11-27, after n42-26's implementation review, PR #58):
5. "Decodes with fields in range" is stateless only, per topic. Block: snappy length matches, size at most
   the block byte limit, RLP decodes. HotStuff and H2-v4: the message decodes, the chain identity matches,
   the message view and every nested QC/TC view differ from 2^64-1, a proposal's justify QC view is below the
   proposal's view, a Decide's commit QC view equals its view, signer bitmaps have the committee's byte
   length format. `transaction_v2`: every entry decodes. Checks that need state (signer index below the
   committee size of that view, header view and slot, BLS) belong to the handler and may run before
   forwarding only under item 2. Beyond the network layer, the engine itself rejects a proposal whose justify
   QC view is not below the proposal's view explicitly, in every mode (with or without `n42Profile`), before
   any vote or commit-vote journal entry; a verified justify QC in it moves the node to justify view + 1 when
   that QC's view is above the node's current view; at or below it, the QC raises the lock in place if it is
   above the lock, with no view move, no change to the consecutive-timeout count and no vote, and changes
   nothing otherwise; AM38 item 6 remains the second barrier (n42-52 ruling A as amended, 2026-12-09; vector
   `crates/n42/h2-consensus/testdata/profile1/AM36/proposal_justify_view.json`).
6. "A view the member has already left" means a view strictly below the view of the member's latest commit
   QC; the committed view itself is not stale (a member one view behind still needs its Decide and votes).
   Messages for future views are accepted and forwarded with no cap at the network layer; the handler
   buffers them as today.
7. Topics without views (block, `transaction_v2`): no stale rule; a well-formed message is accepted, and
   duplicates are dropped by the gossip message id.
8. A `transaction_v2` batch with bytes that do not decode as a transaction is rejected; a batch whose entries
   decode but name a type outside the chain's profile-1 set (legacy 0x00, 2930 0x01, 1559 0x02, 7702 0x04;
   0x50 is not in profile 1, A11/C4) is ignored, not rejected, so a client that knows one more type is not penalised.
   An entry whose leading type byte is an EIP-2718 type (0x00..0x7f) that this client cannot decode at all
   (for example 0x05) counts as "outside the set": ignored. Rejected are only entries that are not a valid
   legacy RLP list or typed envelope (a truncated or malformed byte string, or a known type whose payload
   does not decode).
9. All three clients implement AM36: n42-26 PR #58 (13773ef), gov5 fix/p1-validate-then-forward, n42-rs
   (stale-view check and mobileverify decode still to add).
10. Signer bitmaps (QC, TC, every nested certificate): a 2-byte little-endian count n followed by ceil(n/8)
    bytes, bit i = signer i (LSB first within a byte), where n is the size of the validator set of the
    certificate's view (today the fixed genesis set, AM5; the view's set once E2 lands). A non-genesis
    certificate whose n differs from that set size is rejected; so is an index outside the set. n42-rs
    emits exactly this (h2-consensus `wire_bridge.rs` `encode_bitmap`, sized by the collector's set size).
11. A well-formed message whose chain identity is another chain's is ignored, not rejected (a misconfigured
    peer is not misbehaving; gov5's rule). Signer indices of single-signer messages (proposer, voter,
    timeout sender, NewView leader) below the genesis set size count as stateless on profile 1 (AM5) and may
    be rejected before forwarding. A piggybacked high TC is checked for its views only (honest members relay
    unverified high TCs); every other nested certificate gets the item-10 width check.

## Amendment AM37 (2026-11-28, ADOPTED by the owner; proposed by n42-rs after n42-26's F5 finding): AM35 gate per client

Found by n42-26 (plan item F5): on n42-26 main 9b75e13 an all-n42-26 four-member set killed with SIGKILL as a
whole right after a commit halts for good. Restart replays the locked block through `new_payload` without a
forkchoice update, followers then receive only the gov5-format copy of the next block, buffer it because its
parent is not their head, and never fetch the locked block, so votes stay import-gated. The AM35 gate (E9, a
mixed set) did not catch it: in a mixed set the other clients serve and import what one client cannot, so a
client's own recovery path is never exercised alone.

Rule: the AM35 gate is also run once per client on a set made of that client only, and each client's
single-client leg is required before v1.2 closes and after every change to its recovery, lock or
block-intake path.

Case shape (each client, all members of the set run that client, under load):
1. Whole-set SIGKILL of every validator and execution layer, restarted together without intervention.
2. At least five kills timed right after a commit and at least five timed between a PrepareQC and its commit
   QC, so that locked != committed at the instant of the kill (the windows are 0.02-0.5 s: trigger on the log
   line, matching message text only, not random timing).
3. Pass: after every kill the chain resumes (height advances, every member votes again) without operator
   action, and a header dump of every member over the whole chain is equal.
4. The leg is recorded with the client's commit, the trigger used for each kill and the recovery time.

5. Lagging-member variant (owner, 2026-11-28, after n42-26's F7 finding): one member of the set is empty (wiped:
   no execution-layer data, no consensus state, keys kept) or behind by N blocks, and the whole set is killed or
   restarted together under load. The restarted members must serve it by range from genesis or from its lag point.
   Pass: the lagging member reaches the head without operator action, no range request is refused permanently
   (a transient rate-limit or retry is fine; a member retrying without backoff is a failure), and the header dump of
   every member, the lagging one included, is equal.

6. B1 under recovery (2026-11-28, ADOPTED by the owner the same evening; from n42-rs's AM37 leg; gov5's existing rule, main 5ddf409d header_profile.go
   checkProfile1QC): B1's "the QC names an ancestor" refuses only on a positive contradiction: a block stored
   locally at the QC block's height with a different hash, or the parent walk passing below that height without
   meeting it. A gap in local history (an ancestor this node does not hold) is undecided: the block is kept and the
   missing ancestor fetched by hash, never refused and never counted against the peer. After a whole-set restart the
   set may legitimately extend a lock only one member held (its timeout carries the PrepareQC); members without that
   block must fetch it.
7. Recovery of a replayed lock (2026-11-28, ADOPTED by the owner the same evening as an AM35 recovery rule; n42-26's
   rule, n42-rs implements it since main 5d2fbc2c9; gov5 conforms on main 5ddf409d without a code change: hotstuff/service.go recoverState restores the engine only and MarkImportedOnRecovery marks the block voteable with no chain or DB write; the canonical head advances only in CommitToCanonicalWith; six AM37 restarts with the lock above committed kept the head at committed): a journalled block
   above the restored committed block (an uncommitted lock) is re-imported but not made canonical (no forkchoice to
   it) until it is committed; the head stays at the committed block, so a committed sibling at the lock's height
   imports as a normal child.

Trigger note (gov5's leg, 2026-11-28): aiming a kill just before the next commit never left the lock above
committed, because the lock is persisted with the commit vote, milliseconds before the CommitQC forms; killing the
whole set the instant the first member logs a commit did, 5 of 6 times. A leg reports per kill whether locked !=
committed on at least one member, and the at-least-five count is of kills where it was.

The mixed AM35 gate (E9) stays as it is; this adds to it.

## Amendment AM38 (2026-11-28, ADOPTED by the owner ~23:00; drafted by n42-rs from n42-58's independent HotStuff-2 paper review, eprint 2023/397): lock, highQC, restart and phase rules stated once

The review found no safety bug. It found one liveness risk (D1) and six places where the standard is silent
or self-contradictory, so three clients could legitimately diverge. This amendment states each rule once and
supersedes the conflicting text. Each client states its current behaviour per item (table at the end); an item
a client does not meet yet becomes a CHANGE with a vector or a targeted test.

### Liveness risk D1: the hidden lock

E-rules (AM19, lines 832-835; AM37 item 6) replace the paper's `P_pc + Delta` wait with Jolteon-style
recovery: a leader entering view v by a TC proposes on the highest QC the TC carries, while replicas keep the
HotStuff-2 vote rule. Safety holds (the paper's Lemma 4.1 needs only the vote rule). Liveness does not follow by
itself: an honest member locked on a PrepareQC higher than every QC in the TC refuses the leader's proposal,
and with f members silent no QC forms. The view times out and the next leader may be in the same position
(a "hidden lock": the lock is real but was not in the 2f+1 timeouts the TC was built from).

1. **highQC adoption (MUST).** A node adopts as its highQC (and, for a PrepareQC, as its lock when higher)
   every QC it verifies, from any message: a proposal's justify, a Timeout message's QC, a TC's carried QCs,
   NewView / SyncInfo, Decide (the PrepareQC a CommitQC is formed over), and a QC delivered with a fetched
   block. Verification is E11; an unverifiable QC is ignored, never adopted.
   Late and refused messages (AM44 item 2): the rule holds whatever else happens to the message. A QC verifies
   itself, whoever relays it, so it is adopted from a late Decide (its CommitQC), a late NewView (its TC's highQC),
   a late PrepareQC, a late Proposal (its justify and any piggybacked PrepareQC), a Timeout of an earlier view, a
   Timeout whose own sender signature fails (the Timeout is not counted; its QC still is), a PrepareQC refused by
   E7a or held for AM35 durability, and a Proposal refused under item 6 after its justify verified. A client
   verifies such a QC only when its view is above the lock, so stale relays cost no BLS work.
   Required vs aid (2026-11-29): the hidden-lock argument needs only the QCs that travel in consensus messages,
   above all the HighQC of every individual Timeout the next leader receives (late ones included), plus the
   proposal justify, TC, NewView and Decide: with these the next leader learns the highest lock any timed-out
   member reported. Adopting the QC carried by a fetched block (by hash or in a range reply) is a recovery aid
   for a lagging member (SHOULD), not part of the liveness argument; a member that lacks it still learns the QC
   from the next message that carries it (QC view jump).
2. **Timeout carries the lock (MUST).** A Timeout message carries the sender's highest PrepareQC (its lock's
   QC), not only its highest QC of another kind, so a TC from 2f+1 timeouts contains the highest lock of at
   least f+1 honest members. No wire change: in gov5 and n42-rs the Timeout's existing `high_qc` field is already
   filled from the single lock/highQC variable (gov5 timeout.go:52/123/344, n42-rs timeout.rs:252/311); n42-26 confirmed (timeout.rs:207/255).
3. **Leader's justify after a TC (MUST).** The leader of a view entered by a TC proposes on
   `max(own highQC, highest QC in the TC)` by view. A proposal whose justify is lower than a QC the leader
   holds is a leader fault (not a safety fault).
4. **Unlock by evidence (already the vote rule).** A member votes for a proposal whose justify view is higher
   than its lock view even if the block does not extend the locked block (item 6 below); with 1-3 a hidden
   lock is released within one view after the locked member's timeout reaches the next leader.

### Gaps

5. **Which messages update lock and highQC.** Item 1. The lock is always the block of the highest PrepareQC
   this node has verified; nothing else moves it, and it never moves down (restart included, item 9).
6. **One vote rule.** Replaces E6's `justify.view >= locked.view` (line 330) and AM19's wording (line 833)
   with the paper's rule: vote for a proposal P in view v iff `P.view == v == current view`, `P.justify` is
   valid (E11), `P.block.parent == P.justify.block`, and (`P.block` extends the locked block **or**
   `P.justify.view > locked.view`). A justify equal to the lock's view is accepted only when the block
   extends the locked block (it then does by construction). The header's view field satisfies
   `justify.view < header.view <= P.view` (a header is built after its justify QC and never claims a later view).
   Clarification (2026-11-29, gov5, adopted by n42-58 by delegation; liveness only, voting unchanged): the leader
   checks justify.view < header.view <= view against the justify it actually sends, read when the proposal is built;
   if the check fails it proposes a fresh block. A check made earlier, when choosing to re-propose, is not sufficient,
   because item 1 lets the lock move without a view change.
   Equality is not required: an identical block re-proposed in a later view of the tenure (F6, line 383) keeps
   its header, and so its hash and header view (n42-26, 2026-11-28); it is a new proposal with its own view and
   proposal signature, voted under the same rule.
   Clarification (2026-11-29, n42-58 by delegation, from gov5's stack-leg finding): proposer binding. A vote on P
   also requires `leader(header.view) == leader(P.view)`. B2 (seal) and B3 (coinbase) bind the block to
   leader(header.view), so with this check the proposer built and sealed the block itself. The vote gate refuses
   any other proposal (`not_proposer_block`). The vote side requires nothing stricter. The range
   `justify.view < header.view <= P.view` is unchanged.
   Leader side: a leader SHOULD re-propose only a block of its own current tenure (line 420 / F6), and MUST NOT
   propose a block built or sealed by another member. Re-proposing its own block from an earlier rotation passes the
   vote rule and is safe, because it extends the justify block.
   Why: gov5 leaders adopted lower-hash sibling blocks built by other members ("sibling convergence",
   worker.go:673-690), which put foreign-sealed blocks into proposals at heights 19, 108, 111, 113, 116, 117 and 121.
   That breaks E6's proposer = leader(view) in substance.
   Client table:
   - gov5: CHANGE (fix/p1-own-proposal-only; main 3b28a1ef).
   - n42-rs and n42-26: the leaders never adopt another member's block. The vote-side check is a v1.3 CHANGE if it
     is a one-liner, otherwise v1.4.
7. **E5 superseded.** E5's "reset on ... TC adoption" (line 325) is superseded by AM33: `c` resets on a
   CommitQC (Decide) and on a QC-based view jump only; a TC never resets it.
8. **Serving locked blocks.** Line 449 "Servers serve committed blocks only" is narrowed: anchored range
   replies (`bodies_by_range/2`, SYNC §3.3/3.4) serve committed blocks only; `block_by_hash` also serves any
   block this node holds durably and has verified (AM35 item 1), committed or not. Without this a whole-set
   restart where one member holds the lock stalls (AM37 item 6, the F8 extend-B case).
9. **Restart state (MUST persist before acting).** Persisted durably and restored: current view; the highest
   view this node voted in, per phase (Round-1 vote, CommitVote); the lock (AM35 item 6 as restated in 11);
   highQC; the committed QC; and `c` (AM33(a)). After a restart a node does not vote in any view at or below
   its persisted voted view for that phase, and does not propose in a view at or below its persisted current
   view. (E7 journals votes, AM33(a) restores `c`; this states the whole set.)
   "Before acting" (AM44 item 1) covers every message the node signs in the view it enters, NewView included: the
   leader of a view entered by a TC sends its NewView only after that view is journalled, and a failed write sends
   nothing and leaves the node in its view.
10. **Second phase.** A CommitVote in view v is cast only for the block of a PrepareQC formed in view v,
    after the AM35 durable write; `CommitQC.view == PrepareQC.view == v` and both name the same block,
    checked on verification. The leader of view v aggregates the CommitQC and broadcasts Decide carrying
    it; every member that assembles 2f+1 CommitVotes may also form and gossip it (an aggregator other than
    the leader is allowed, the QC is the same object). A Decide is accepted from any sender once verified.
11. **AM35 item 6 restated.** "never below the committed QC" (line 1067) becomes: the persisted lock is
    always at or above the lock of every CommitVote this node has sent; the lock is written durably before
    the CommitVote leaves the node (AM35 item 1 already orders the block write first).

### Accepted engineering choices (noted, no change)

- D2: the AM33 pacemaker caps the timeout at `maxTimeoutMs` (96 s effective), which plays the role of the
  paper's known Delta; with n = 100 and f consecutive absent leaders the worst case to the next commit is
  about 53 minutes. Accepted for Profile 1's set sizes.
- D3: slot pacing (`blockIntervalMs`) means Profile 1 is not optimistically responsive; accepted.
- SYNC §1.2 / §10.2 were not in the review's scope.


Reading of item 1 after gov5's and n42-rs's answers (2026-11-28): both adopt the TC's high QC, which is the
maximum over the 2f+1 timeouts the TC was formed from. The hidden lock is a lock whose holder's timeout was NOT
among those 2f+1 (it arrived late or the TC was formed elsewhere and gossiped). Item 1's operative part is
therefore: every node, and the next leader in particular, adopts the verified HighQC of every individual Timeout
it receives for any view, including timeouts that arrive after the TC formed, so the next proposal is justified
by the highest lock any timed-out member reported. Both clients store such QCs in the timeout collector today and
can take the maximum from it.

### Per-client current behaviour (each client fills its column; n42-rs filled from main 5d2fbc2c9 code)

| Item | gov5 | n42-rs | n42-26 |
|---|---|---|---|
| 1 highQC from every verified QC | CHANGE on fix/am38-timeout-highqc (unmerged): PARTIAL: one variable `lockedQC` is lock and highQC, raised only (round_state.go:190) from TC formation (timeout.go:515), embedded TC (engine.go:1669), NewView (timeout.go:406), Decide (timeout.go:466), proposal justify and piggybacked PrepareQC (proposal.go:270/275), PrepareQC message (:642), own formed QC (voting.go:246), and any carried QC with view >= current view (tryQCViewJump, engine.go:1679-1716); NOT from a single current-view Timeout's HighQC (stored in the collector only, timeout.go:161-225) PARTIAL: one variable `locked_qc` is both lock and highQC (round.rs:30), raised view-monotone (round.rs:194) from proposal justify, piggybacked/standalone PrepareQC, TC high_qc (formation, NewView, embedded TC in SyncInfo), Decide, QC view jump; NOT from a current-view Timeout's QC until a TC forms, NOT from a QC on a fetched/synced block (sync paths never touch the lock) | PARTIAL, CHANGE proposed: single `locked_qc` (round.rs:30), raised from proposal justify, PrepareQC, own QC, TC, NewView, Decide, future-view Timeout (QC jump); NOT from a current-view Timeout until a TC forms (timeout.rs:333), a NewView at or below the current view or a stale Decide (dropped whole), a fetched block's QC; H2 high_tc sent as None |
| 2 Timeout carries the lock's QC | OK (timeout.go:52, 123, 344) OK (the only QC it holds is `locked_qc`; to confirm on the wire) | OK: high_qc = locked_qc (timeout.rs:207/255), may be a CommitQC naming the same block; no wire change |
| 3 leader justify = max(own, TC) | OK: TC HighQC applied before the proposal, justify = LockedQC() (proposal.go:132-138) OK: justify = locked_qc (proposal.rs:226), which already absorbed the TC's high_qc before the view advanced (timeout.rs:588/508/548) | OK: justify = locked_qc (proposal.rs:152) after absorbing the TC (timeout.rs:484); no test with own lock above the TC's |
| 6 vote rule as stated | OK equivalent: IsSafeToVote justify.view >= locked.view (round_state.go:217) + extendsJustify (proposal.go:778), parent rule not fail-open on profile 1 (tryDeferredVote, proposal.go:392-420); header view == proposal view NOT checked (header_profile.go:280-299): CHANGE on fix/am38-timeout-highqc; re-proposal = new proposal gated by HasVotedInView + journal | OK, equivalent: `justify.view >= locked.view` (round.rs:202) plus parent == justify block (proposal.rs:917-948); with the parent rule this equals the paper's rule. Header view == proposal view NOT checked (proposal.view == current view is; header view only for seal/proposer): CHANGE. Re-proposal = new proposal, gated by view > last_voted_view | OK equivalent (round.rs:191-193 + parent == justify, unknown parent abstains); header view not checked, re-proposals keep old headers (orch/mod.rs:2160-2171): CHANGE to the range rule |
| 7 c not reset by a TC | OK: reset on Decide and QC jump (engine.go:1717) | OK: reset on commit/Decide (round.rs:169) and QC jump (state_machine.rs:2113) only | OK (round.rs:158/179; am33 tests) |
| 8 block_by_hash serves durable locked blocks | OK (wider): internal/sync/rpc_block_by_hash.go:27-55 serves any stored block incl. uncommitted side blocks; ranges canonical (committed) only | OK (wider): serves body_store bodies committed or not, falls back to the EL by hash, no commit filter (service.rs:3642-3685, 9392); ranges capped at committed (serve_ceiling, service.rs:7172) | OK, cache-dependent: served cache (1024 blocks / 256 MiB) then canonical reth blocks; a replayed lock is republished into the cache; side blocks and journal not consulted (hardening proposed) |
| 9 restart state persisted, no re-vote | OK: view, lockedQC, LastCommittedQC, c, LastVotedView/Hash, LastCommitVotedView/Hash restored in recoverState (service.go:1686-1766); journalPrepareVote / journalCommitVote before signing, failed journal = abstain | OK: checkpoint (view, lock, committed QC, c, last voted per phase; persistence.rs:66-79) at each commit + fsynced vote log before every signature; load takes the max; voting gated by may_vote_in / may_commit_vote_in. Current view persisted only at commits, restored as max(view, voted views) | PARTIAL: voted views fsynced before signing, lock in locked_qc.bin; view and c not saved on TC advance, no explicit proposal view floor: CHANGE proposed |
| 10 CommitQC view/block = PrepareQC; aggregator, Decide | OK: processPrepareQC verifies, extendsJustify, journal, vote to LeaderForView; leader aggregates and broadcasts Decide; Decide checks view and block (timeout.go:436-440) | OK: commit vote needs a PrepareQC of the current view with matching block (proposal.rs:595-615); Decide view/block checked (decision.rs:38-50); commit votes to leader(v) only, leader aggregates and broadcasts Decide | OK (proposal.rs:487-575, decision.rs:29-49) |
| 11 persisted lock >= every sent CommitVote's lock | OK: journalCommitVote persists persistableLock with the vote after the durable block write, before signing (proposal.go ~612-650) | OK: commit vote held until the PrepareQC block is durable, lock written to the fsynced vote log before signing (proposal.rs:670-683, voting.rs:361-390); caveat: durable set is a 256-entry FIFO | OK: persist_before_commit_vote (state_machine.rs:1084-1120), record_lock fsync+rename |

Gate: each CHANGE closes with a targeted test; items 1-3 together with a mixed round in which one member is
made to hold a lock no other member saw (kill-on-PrepareQC-receipt of the other members' links via the matrix
proxy) and the set must commit within two views of the heal.

## Amendment AM39 (2026-11-29, standard owner by delegation; v1.3 item 12): the consensus configuration is bound into the genesis hash

Decision record: `/data/n42-build/audit-notes/AM39-AM40-decisions.md` (coordinator, owner-delegated; paper basis
HotStuff-2, eprint 2023/397: safety and liveness assume one protocol instance, so a configuration mismatch is
excluded by construction, not detected after the fact).

Problem. No field of `config` (validators, leaderTenure, epochLength, timeouts, blockIntervalMs, committeePool,
forks, reward) enters the genesis header (A6: `extraData` empty, `stateRoot` = alloc only). Two peers on
different values share chainId, genesis hash, fork digest and signing domain (A1, E10), connect, and split only
when the value first matters (the mxd1/mxd2 cuts, epochLength 20 and 21, had one genesis hash).

Rule.
1. Genesis `extraData` = `configDigest` (32 bytes), with
   `configDigest = keccak256("N42P1CFG" ‖ version ‖ fields)`, version `0x01`, fields in the table below.
   This replaces A6's "`extraData` empty" and §5's `"extraData": "0x"`.
2. A client computes the digest from the `config` it parsed (values, not file text) and refuses to start when
   `extraData` differs (new P4 refusal case). Since the genesis hash covers `extraData`, the fork digest
   (`genesisHash[0:4]`), the status handshake and every signature domain (E10 `chainId ‖ genesisHash`) bind the
   configuration: a peer on another configuration fails the handshake and none of its signatures verify.
3. Local knobs (A21) are not in `config` and stay out. 32 bytes is below the 96-byte seal-strip threshold;
   block 0 carries no seal. No other protocol change.

Encoding (version 1). Integers are big-endian at the stated width; JSON numbers and hex/decimal strings
denote the same integer; `bool` is one byte 0/1; `str` is a one-byte length then ASCII; byte fields are raw at
their fixed length (a wrong length refuses the genesis). The digest is computed from the fields as written in
the file, with no client default applied: every field the table names MUST be present explicitly, and a genesis
that omits one (an unset fork time included) is refused before any digest is computed, so an explicit 0 and an
omitted field can never meet (gov5's comment, 2026-11-29: otherwise a client whose default differs would pass
the check on a file that omits the field). Order of checks (n42-26's comment): P4 runs first (closed key list,
each field's JSON type, A8's reward rules), and the digest is computed only on a P4-valid config, so two clients
never agree on a digest while disagreeing on whether the genesis loads; the reference script's acceptance of
either a number or a string is a convenience, not a looser P4. Then `extraData` MUST be exactly 32 bytes equal to
the digest; empty, any other length, or another value refuses the start, before any datadir is initialised.
   Where each check runs (2026-11-29, as implemented in all three clients): genesis parsing refuses a non-empty
   `extraData` that is not the digest, and accepts an empty one only so that the pre-AM39 vectors V1-V11 still
   replay; `init` (and every command that initialises a datadir from a genesis file) refuses an empty or wrong
   `extraData` before any datadir is opened; node start checks the stored header 0's `extraData` against the digest
   of the chain configuration the node runs (the genesis file it was started with; no client keeps another copy)
   and its hash against that configuration's genesis, and refuses on a mismatch after the database opens and before
   the engine and RPC start. Commands that never open a datadir read-write (dump-genesis and the like) are exempt.
   No consensus message is signed, voted or relayed, and no block is imported, before the header-0 check passes
   (a listening p2p socket before it is harmless).

| # | Field | Encoding |
|---|---|---|
| 0 | magic `"N42P1CFG"` | 8 bytes ASCII |
| 1 | version | u8 = 1 |
| 2 | `chainId` | u64 |
| 3 | `n42Profile` | u8 |
| 4-14 | `homesteadBlock`, `eip150Block`, `eip155Block`, `eip158Block`, `byzantiumBlock`, `constantinopleBlock`, `petersburgBlock`, `istanbulBlock`, `berlinBlock`, `londonBlock`, `mergeNetsplitBlock` | u64 each, in this order |
| 15 | `terminalTotalDifficulty` | u256 |
| 16 | `terminalTotalDifficultyPassed` | bool |
| 17-21 | `shanghaiTime`, `cancunTime`, `pragueTime`, `osakaTime`, `amsterdamTime` | u64 each, in this order |
| 22 | `blobSchedule` | exactly the keys `cancun`, `prague`, `osaka` (any other key refuses), in this order, each `target` u64 ‖ `max` u64 ‖ `baseFeeUpdateFraction` u64 |
| 23 | `consensus` | str (`"hotstuff"`) |
| 24 | `stateScheme` | str (`"qmdb"`) |
| 25 | `hotstuff.validators` | u16 count ‖ count × (`address` 20 bytes ‖ `blsKey` 48 bytes, compressed G1 as written), list order |
| 26-33 | `hotstuff.leaderTenure`, `baseTimeoutMs`, `maxTimeoutMs`, `blockIntervalMs`, `epochLength`, `deferredExecutionDepth`, `gasLimit`, `maxBlockBytes` | u64 each, in this order |
| 34 | `hotstuff.committeePool` | `seedHex` 32 bytes ‖ `poolSize` u64 ‖ `committeeSize` u64 ‖ `rampBlocks` u64 |
| 35 | `hotstuff.devBlockReward` | u256 (wei) |
| 36 | `hotstuff.devFaucetAddress` | 20 bytes |

A key added to the closed list later (a new fork time, a new hotstuff parameter) is appended and bumps the version;
the version is part of the digest, so a client that does not know a version refuses the genesis (P4).

Reference: `scripts/p1-config-digest.py <genesis> [--check]` (pure Python, keccak included, checked against the
empty-string and "abc" digests). On the current matrix geneses (5 validators, `extraData` still empty) the
encoding is 779 bytes and the digests are distinct: mxa1 `0x062330ca…a358`, mxd1 (epochLength 20)
`0x133acd14…fb8e`, mxd2 (epochLength 21) `0x9d4cddff…f8d3`.

Vector and schedule. New vector V12: the encoding and digest of the standard genesis and of variants that each
change one field, and refused geneses (empty `extraData`, a digest of another configuration, an unknown version,
a `blobSchedule` with an extra key, `extraData` of 31 or 33 bytes). Cross-check value, computed independently
by n42-rs and n42-26 from the script: genesis-mxa1.json encodes to 779 bytes, digest
`0x062330ca91e77245f8d629c1ceb3c7309bf2c765efe59a2a064aaf8156fca358`. The top-level genesis fields (timestamp,
gasLimit, baseFeePerGas, difficulty, mixHash, nonce, coinbase) are header fields and the alloc is in `stateRoot`,
so the genesis hash binds them already; they are not repeated in the digest. Every Profile-1 genesis hash moves: V1/V8 and the matrix geneses are
regenerated **after the current matrix** (no genesis change mid-matrix), then one mixed round. Until then the
interim rule of v1.3 item 12 holds: every client checks the genesis file sha256 and logs the parsed epochLength.
Rejected: a digest in the status handshake only (checks direct peers only, binds no signature, QC or fetched
block, and needs a new wire field); a new signing-domain field (changes every message, same binding as above).

### AM39 integer and key rules (2026-11-29, ruling by n42-58 after the gov5/n42-rs cross-check)

These bind the digest pre-image to the file's bytes, independent of the parser.

1. Canonical integers. A string integer is either decimal ("0", or digits with no leading zero) or hex: a lowercase
   "0x" prefix followed by at least one hex digit with no leading zero ("0x0" for zero). Hex digits are
   case-insensitive. Refused: "00", "007", "0x00", "0x" (empty), "0X1f", a sign ("+1", "-1"), whitespace anywhere,
   fractions and exponents.
2. Width. A JSON number literal is accepted only up to 2^53-1 in any field; larger values must be strings (Go's
   encoding/json without UseNumber, JavaScript and jq round larger numbers through float64). Within that, the
   declared field width applies: a u64 field refuses values >= 2^64, a u256 field refuses values >= 2^256.
3. Keys. A key that appears twice in the same JSON object anywhere in the genesis file is refused, and so are keys
   that differ only in case from a key the specification names (for example "ChainId" next to, or instead of,
   "chainId"): refused, never normalised.
3a. Alloc and storage keys (ruling n42-58, 2026-11-29). Alloc keys are compared as 20-byte addresses (with or
   without the 0x prefix, any letter case); two keys naming the same address are a duplicate. Within an account's
   storage, slot keys are compared as 32-byte values (so "0x1" and "0x00…01" are the same slot); two keys naming the
   same slot are a duplicate. A duplicate refuses the genesis: the alloc feeds the genesis state root, which must not
   depend on which parser wins.
4. V12 carries at least one refusal case per rule above (1: "00" and "0X1f"; 2: a number literal 2^53; 3: a duplicate
   key and a case-variant key; 3a: an address case variant, a with/without-0x address variant, a short/long slot
   spelling), and the reference script scripts/p1-config-digest.py applies the same rules.

### AM39 built-in specs (2026-11-29, ruling by n42-58 on the gov5/n42-rs proposal)

A built-in Profile-1 spec MUST be shipped as its canonical genesis JSON text and pass the same raw-text checks at
build or test time; a spec constructed in code without that text is not a Profile-1 source. Each client carries a
unit test that runs the raw-text scan over every embedded spec. If a client ever embeds a Profile-1 spec, the sha256
of its embedded JSON text and its configDigest are listed here, next to the vectors, so the three clients can compare.
Embedded Profile-1 specs today: none (gov5, n42-rs, n42-26).

## Amendment AM40 (2026-11-29, standard owner by delegation; v1.3 item 8): Profile 1 keeps the genesis set; set changes move to Profile 2

Decision record: `/data/n42-build/audit-notes/AM39-AM40-decisions.md`.

Problem. E2 stages a set change "when committed" and activates it at the next epoch boundary view, with
`changesHash` zero (AM5: no signature covers the set). Two further gaps:
1. "Committed before boundary b" is not decidable by every node: a CommitQC can exist, be withheld by a faulty
   leader and be revealed after b, so honest nodes can verify view-b certificates against different sets.
2. The paper's quorum intersection (any two 2t+1 subsets of one set of n parties share an honest party) holds
   within one set. Certificates of an old and a new set need not intersect, so a lock formed under the old set
   does not constrain the new one; switching at a point that is not already final is unsafe.

Rule.
1. **Profile 1 keeps the genesis validator set permanently.** AM5 is final for Profile 1. The reconfiguration
   entry points stay refusals (the D2 refusal paths of each client). Matrix round D3 (a real add/remove) is
   dropped from v1.3.
2. **Set changes are a Profile-2 feature**, specified as a standard amendment with a vector and a mixed round
   before any code, in the direction of epoch change by commit (the DiemBFT/Aptos pattern):
   - a change is carried in a block B as the FULL next set (not a delta), with policy checks (n' ≥ 4, proof of
     possession for every new BLS key, one pending change at a time);
   - `changesHash` = keccak256 of the canonical set encoding; the proposal and commit signature payloads already
     carry it (E10), so the QC on B binds the set;
   - after B, the old set extends B only with blocks carrying no transactions and no change, until B commits;
   - the CommitQC on B is the epoch-change proof. The new set starts epoch e+1 from B as its genesis, with no
     lock or QC carried across. A node still in epoch e that sees an epoch-(e+1) message fetches the proof and
     switches; nodes switch at different times without disagreeing on the set;
   - activation is defined by the chain (B committed), never by a view number or a local clock; the epoch
     number enters the signing domain, so no certificate verifies in the wrong epoch.
   Why: the switch point is final under the old set's safety, so no lock has to intersect across sets (gap 2),
   and gap 1 disappears because switching needs a proof object, not a timing fact.
3. The fixed-length view epochs of A18 (leader schedule, committee pool, the AM32 clamp) are unchanged. The
   Profile-2 amendment must either keep them separate from the set epochs or merge the two, and say which.
4. The Profile-2 amendment must also cover (n42-26's review, 2026-11-29):
   - catch-up sync: a node syncing from genesis verifies each epoch's certificates against that epoch's set, so
     the fetch protocol serves the epoch-change proofs (B and the CommitQC on B) and a height-to-epoch lookup
     (today every client verifies fetched QCs against the genesis set only);
   - persistence: the restart state (AM38 item 9) carries the epoch number and set, and the view and proposal
     floors become per epoch, since a new epoch restarts views with no lock carried;
   - committee pool (A18): which set the pool's seed and ramp draw from (part of the item-3 decision);
   - liveness cost: B commits only after at least one more certified block, so every change costs at least one
     empty block; the vector names it.

## Amendment AM41 (2026-11-29, standard owner by delegation; v1.3 item 17): no fault-injection code in production Profile-1 binaries

1. A production Profile-1 binary contains no fault-injection code path: equivocation, mislabelled roots, dropped or
   delayed messages, or any other hook that makes a member deviate from the protocol on purpose. Each client keeps
   such hooks behind a build-time switch (n42-rs: the cargo feature `test-hooks`; gov5 and n42-26 their own build
   tag or feature) that release builds do not enable.
2. A runtime gate, if a client keeps one as well, never admits the Profile-1 chain id 1144 (section 5: no testnet
   reuses it). Rounds that inject faults run on a genesis with a test chain id.
3. Without the build-time switch, setting an injector's environment variable or flag is refused or logged, never
   silently honoured.
4. Gate rounds that inject faults (AM37 legs, matrix group C) name the test binary they ran in their record.
5. The shared test chain id for every injection round is 4242 (ruling n42-58, 2026-11-29): AM37 mislabel and
   equivocation legs and any round that runs a test-hooks binary use a genesis with chainId 4242.
6. On Profile 1 a default build refuses rewind RPCs (debug_setHead and the like) to below the committed head; they are
   test-hooks only. A rewind on a validator can break its lock (AM38) and AM35 durability.
7. Pre-AM41 rounds that used an injection or degradation knob on chain id 1144 (gov5's `N42_SYNC_RANGE_SERVE=off` in
   gate4bS and q1cqc) are marked "injection on a production chain id, pre-AM41" in their records; their results stand.

Note (2026-11-29, by delegation): offline database rollback tools (reth `stage unwind` / `stage drop` and their
equivalents in other clients) are operator tools, not fault injection, and are allowed in production binaries. On
Profile 1 they must leave the consensus journal untouched: the AM35 vote and lock journal, the AM38 item 9 restart
state and the E7a timed-out view. A rolled-back node then re-fetches the committed blocks under its existing lock and
never votes again in a view it already voted or timed out in. A tool that cannot roll back a client's state commitment
together with its block database (QMDB beside MDBX) must refuse on a Profile-1 datadir rather than leave the two apart.

## Amendment AM42 (2026-11-29, ADOPTED by n42-58 by delegation after the ordering fix; drafted by n42-rs by delegation from n42-58, from the CU1 rejoin breakdown): rejoin view sync

Finding (CU1, n = 4, q = 3; `cu1/joiner-metric.tsv`). Once a joiner reaches the head of the chain, the first new block
took 0.9-47 s on n42-rs joiners and 34.6-78 s on gov5's. The time is spent waiting for a timeout to fire under
exponential back-off, not on anything the joiner still needs. Two cases, one on each side:
- Joiner side (rsM1): a proposal for view 10876 arrived while the joiner was still importing its parent. Catch-up
  finished 1 s later, but the gated vote was never re-driven, and the joiner stayed silent until its own 48 s view
  timer fired.
- Source side (gov5-cuh-2): rs member 2 restarted at its stored view 10870 while the fleet was at 10876. It proposed
  and timed out at 10870 twice, and learned the fleet view only from a peer's back-off re-broadcast 67 s later.

Rule:
1. **Announce on entry.** When a node leaves catch-up for live operation, or starts with a stored view, it acts in
   this order for its current view v:
   (a) it resets the view timer to the base timeout for v;
   (b) it evaluates any pending or standing proposal for v under the vote rules and E7a (item 3), and votes if
   allowed;
   (c) only if it cast no vote, it broadcasts Timeout(v) carrying its highQC and highest TC, without waiting for the
   timer.
   Peers already jump on a higher certificate (AM38), so the fleet view propagates in one round trip. (Corrected
   2026-11-29: an immediate Timeout first would, under E7a, forbid the vote in v.) A node still in catch-up MAY
   send Timeouts, which help TCs form when it is needed for quorum, but casts no votes. If it timed out v during
   the pull, it waits for TC(v). gov5 confirmed the cause from a kept joiner log: its back-off reached 96 s during
   the pull and was never reset at head, and the 10876 proposal sat as a future block that was never re-evaluated
   once its parent was imported.
2. **Re-broadcast at the base rate.** (The cadence is IN FORCE on Profile 1 by n42-b2's ruling of 2026-12-06, no
   longer deferred; only the AM42 transport below stays deferred to v1.4.) While a view has no TC (and no QC), a
   member that has sent its Timeout for that view re-sends it every `base_eff` (AM45: 12 s on chain 94), counted from
   its first send, independent of the back-off schedule. The back-off (AM33, with AM45's `base_eff` / `max_eff`)
   governs only the timer of the NEXT views: the count `c` still grows by one at the view's first timeout and by
   nothing at a re-send, and the view entered on the TC is timed `timeout(c)` with that `c`. A TC or a QC for the
   view (any certificate that moves the member out of it) stops the re-sends. A member that restarts into a stalled
   view sends its Timeout first either at once (item 1's announce) or when its first timer after the restart,
   (AM33 (a): `base_eff`, or `timeout(c)` in n42-26) expires, and from that first send re-sends every `base_eff`. Back-off delays
   giving up on a view; it does not delay telling laggards where the fleet is (DiemBFT / Aptos practice).
   Vector: `crates/n42/h2-consensus/testdata/profile1/AM45/rebroadcast.json` (written by `gen_rebroadcast.py`
   beside it; chain 94 at n = 4 and 7, `c = 0..10` on entry: send times `timeout(c) + k * base_eff`, the next
   view's timer `timeout(c + 1)`, the restart offsets from the first send). gov5: `internal/consensus/hotstuff/timeout.go` `rearmBase`
   (e5f2115c).
   A re-broadcast must actually reach peers. Over gossipsub a repeat is byte-identical, so the sender's own
   publish cache and every peer's seen-cache drop it (gov5's seen-TTL is 30 s; n42-rs logs "already published"
   for 30 s, its duplicate cache `SEEN_MESSAGES_TTL`), which turns plain re-publishing into a no-op. The v4 envelope has no unsigned field and its
   decoding is canonical, so no client can vary the bytes without a wire change, and no direct consensus channel
   is shared by all three (`/n42/vote/1` is n42-rs only, and not standard, line 398). The re-broadcast goes over
   the AM42 transport below (`/rpc/consensus_msg/1/ssz_snappy`).
   Known gap (n42-b2's ruling of 2026-12-06, option A): until that transport exists, byte-identical Timeout re-sends
   are held back by the gossip duplicate caches (n42-rs 30 s; gov5 about 36-96 s; n42-26 about 72 s), so a late
   joiner that has to collect the others' Timeouts can wait up to about 96 s for the TC. This costs liveness only,
   never safety. The AM42 transport (`/rpc/consensus_msg/1`) is the FIRST item of normal development after the
   cutover, in all three clients. The duplicate-cache TTLs are not shortened in this pin. (n42-rs alone also sends a
   Timeout refused as a gossip duplicate directly over its `/n42/vote/1`, to every connected peer for its own
   re-sends and to the asking member for an item-6 answer; that is not standard.)

3. **Vote on a standing proposal.** A node that reaches a view whose proposal it missed, or could not validate at the
   time (its parent was still being imported), validates it as soon as the parent is available. It votes on that
   missed standing proposal only if it passes the normal vote rules at the node's current view (AM35 durability, AM36
   validate-then-forward, the AM38 header-view range and lock rules) and the node has neither voted nor sent a
   Timeout in that view (wording from gov5, accepted). This is E7a: after sending Timeout(v) a node does not vote in v. It is not
   needed for safety (a locked member refuses any proposal whose justify is below its lock, and every commit quorum
   holds at least f+1 correct locked members), but without it a QC(v) and a TC(v) can both form, and the TC's
   highQC can then sit below a lock: that is exactly AM38 item 1's hidden lock, created by the rule's own members. It gets the proposal from the leader's re-broadcast or by
   fetching it by hash.

4. **A leader that is behind times out at once.** A node that reaches its own leader view but cannot build there (its
   parent is not imported, or the view's slot has passed) broadcasts Timeout(v) at once (after item 1's step (b)),
   instead of skipping the view silently and leaving the others to wait out their timers.
5. **Own messages are not validated against a view they already advanced.** A node's own Timeout (or vote) that
   has already moved its local view, by completing a TC or QC, is still published. The AM36 validate-then-forward
   check applies to the view the message names, not to the node's local view after the message took effect.
   gov5 found its own Timeout dropped this way: the local TC moved the view before the asynchronous publish ran.
6. **OPTIONAL: answer a stale Timeout** (added 2026-11-29 by n42-58 by delegation). A node MAY answer a Timeout for a
   view lower than its own with its latest Timeout and its highest certificate (QC or TC), at most once per sender per
   view. This only re-sends messages that are already signed, so it adds no rule. The receiver enters the later view
   only on the certificate, as it always does; v1.3 adds no rule that enters a view on Timeouts alone. The rate limit
   keeps it from becoming an amplifier. It gates no pass criterion, because only n42-rs implements it.
   Amended by AM44 item 4: no rule enters a view on fewer than f+1 Timeouts; AM33(b)'s f+1 join is the only entry on
   Timeouts alone (it enters a later view v and times it out at once), and every other entry is on a certificate.

AM42 transport (decided 2026-11-29 by n42-58 by delegation, option (i); DEFERRED to v1.4 by the scope freeze, no
code in v1.3): **`/rpc/consensus_msg/1/ssz_snappy`**, an
additive request/response protocol in the same style as `/rpc/status/1/ssz_snappy` and `/rpc/block_by_hash/1/ssz_snappy`.
- Request: one v4 envelope, byte for byte as it would be published on the consensus gossip topic. It is framed as
  the status request is: unsigned-varint uncompressed length, then the snappy framed stream. The length is bounded
  by the v4 decoder's bound (G5).
- Response: one result byte and no body. 0 means taken or ignored (a duplicate, a stale view, already seen
  through gossip, or a well-formed message of a kind this transport does not carry), 1 means invalid (decode or AM36 validation failed), 2 means busy / not accepted now: the
  sender backs off and may retry (n42-52 ruling, 2026-12-09; the result was called "rate-limited" before). Three
  causes give 2: the rate limit below, no free verify slot, and a receiver that is not ready, which means it
  cannot process the Timeout NOW (refined the same day): (i) its consensus loop or engine is not started; (ii) the
  committee for the Timeout's view is not known to it (a future epoch): a well-formed Timeout for it gets 2, never 1. For the signature, result 1 may only be given
  after verification against the committee that actually governs that view, because a sender may treat 1 as
  evidence about the message; a decode failure or a stateless AM36 failure is 1 whatever the view. A receiver that is catching up with a running loop that can verify and use the
  Timeout answers 0 as before, not 2. An unknown-committee answer consumes nothing of
  the peer's rate budget beyond the request itself; the request itself does count (n42-52, 2026-12-09). The
  order pinned for a READY receiver is: (1) rate limit by transport peer id, (2) envelope decode and the
  stateless AM36 checks (undecodable, a view of 2^64-1, a proposal's justify QC view >= its view, a Decide's QC
  view != its view), a
  failure -> 1, (3) committee lookup for the Timeout's view, absent -> 2, (4) the sender index and the HighQC bitmap width against that
  committee, out of range -> 1 (a piggybacked HighTC, and its inner HighQC, is checked in (2) for views and
  decodability only, never for width: it is unsigned and relay-replaceable, and an honest signer's valid
  Timeout must not get 1 for it; n42-52, 2026-12-09, withdrawing "a present HighTC's width != n -> 1"), (5) verify slot, none free -> 2, (6) BLS. The index check is O(1) and needs only
  the committee, so it precedes the slot: a bad index gets 1 also when no slot is free. A message of another kind passes (1) and (2) like a Timeout (rate-limited -> 2,
  malformed -> 1) and only then, well-formed, is dropped with 0: its signer index is a check against a committee
  and is not judged for a kind this transport does not carry (an out-of-range index -> 0; likewise a certificate
  bitmap of the wrong width, e.g. a NewView's TC -> 0, while a Timeout's HighQC bitmap of the wrong width is 1
  with the committee known and 2 without; a signature length is committee-independent and stays in (2) for every
  kind). Stop line (n42-52, 2026-12-09): beyond the steps of V13, answers for malformed requests that cannot
  occur between conforming Profile-1 nodes are not pinned. There is no absolute sender
  bound, so a well-formed Timeout for a view without a known committee gets 2 whatever its sender index,
  0xFFFFFFFF included, and 1 for an out-of-range index against a known one. So a request
  for a future epoch's view records its peer's budget entry like any other (a peer cannot send an unlimited
  stream of them); a malformed request gets 1 whatever its view; and a well-formed one for a view without a
  committee gets 2, with no extra penalty and no BLS check against another epoch's set. A request shorter than
  the fixed header may be answered 1 before the limiter (O(1)). Where a NOT-ready receiver (cause (i)) answers
  is not pinned: 2 at the earliest point the implementation can (before the limiter, before decode or after
  decode all conform), a malformed request to it may get 1 or 2, and no budget rule applies to that answer; V13
  has no malformed + not-ready step. No wire change; the sender treats every 2
  alike; gossip is unaffected; liveness only. Then the stream closes.
- Receiver: runs the bytes through the same decoder and AM36 validator as a gossip message on the consensus
  topic, and verifies the sender's BLS signature before any state change (dedup: see the rate limit below; amended
  2026-12-08 after gov5's review; ruled by n42-52). For a Timeout the result for given envelope bytes is identical on both paths (a message of another kind is only decoded and checked statelessly here, then dropped with 0). It never forwards them on gossip as a
  side effect beyond what AM36 already does for that message type.
- Sender: used for AM42 re-broadcasts. While backing off, it sends its last Timeout to each member at least
  once per base timeout. It MAY also send the item-1 entry announce this way, and it MAY send any of its own
  Timeouts over rpc, including the first send of a view (sender-local policy, covered by the receivers' budget;
  ruled by n42-52 on n42-26 #149, 2026-12-09). A failure or an unsupported protocol is ignored, and gossip stays the
  primary path.
- Rate limit, enforced by the receiver (amended 2026-12-08 after gov5's review; ruled by n42-52): at most one
  message per transport (libp2p) peer id, per message type, per view within any interval of `base_eff / 2` (the
  Profile-1 effective base timeout, AM45, halved: 6 s on the Profile-1 geneses, `base_eff` = 12 s on chain 94;
  always derived from the live `base_eff`, never a constant). Excess requests get result 2 and are dropped without
  validation. The key is the transport peer, not the envelope's sender index, so one peer cannot use up another
  member's slot. The receiver order is fixed: rate limit by peer id, decode, BLS verify, delivered-set check and
  fill, engine;
  a request that fails decode or the signature check still consumes the peer's budget. A within-view repeat
  later than the window is taken, because that repeat is what reaches a peer that missed the first. Delivery over
  rpc never suppresses gossip forwarding (amended 2026-12-08 after the review of gov5's implementation; ruled by
  n42-52): a "delivered to engine" set, separate from gossip's duplicate handling, replaces the shared seen-cache.
  The rpc path checks and fills it; a Timeout the engine already has answers 0 after the ruled order and is not
  handed to the engine again. The first gossip copy of a Timeout rpc already delivered goes through normal AM36
  validation and gets its normal verdict (Accept means forwarded); it is only not handed to the engine a second
  time. At most 32 signature checks are in flight; with no free slot the request is answered 2 and its budget
  entry is consumed (amended 2026-12-08; ruled by n42-52).
- Vector V13 (amended 2026-12-08 after gov5's review; ruled by n42-52): a v4 Timeout envelope (bytes), its framed
  request bytes, and the expected result byte for: valid (0), a corrupted signature (1), a same-view repeat from
  the same peer at +5 s (2), a same-view repeat at +12 s (0), and a corrupted signature followed by the valid
  message from the same peer at +1 s (2), and, with 32 checks in flight, a valid message from a fresh peer (2),
  the same message from that peer within the window after a slot frees (2) and at +7 s, after the window (0); a repeat exactly at the window edge is not a vector case. Each client
  must also show
  that the gossip path yields the same accept or reject for the same envelope bytes.
- Roll-out: optional per peer. n42-rs implements first; gov5 and n42-26 follow after their E7a / AM42 / AM43 work.

Bound, when a quorum is up: head -> joined fleet view (the joiner's first own Timeout or vote at the fleet's current
view) ≤ 1 s + RTT; head -> first new block ≤ `baseTimeout` + slot.

Metrics (adopted for CU1 in every client): `head -> joined fleet view` (joiner metric), `head -> first new block`
(rejoin, includes the source's back-off), and `first new block seen -> own vote` (steady-state check, ≈ 0).

Gate: one CU1 leg per client that meets the bound, plus an AM37 whole-set kill leg on the build that implements it.

Why: nothing in AM38 bounds how long a correct, caught-up node may stay silent. Under exponential back-off that
silence grows with every missed view, so rejoining after a long catch-up cost one to three full timeouts.

Current behaviour (to be filled in by each client): gov5 —; n42-26 —; n42-rs — (fix in progress on
fix/joiner-standing-proposal-vote).

## Amendment AM43 (2026-11-29, ADOPTED by n42-58 by delegation; drafted by n42-rs from gov5's AM41 rollback audit): a validator without its consensus journal takes a vote floor

Finding: a validator whose consensus journal is gone (removed, reset by a tool, or a fresh datadir for a key that
has signed before) restarts with no record of its votes. AM38 item 9's floor is read from that journal, so with no
journal the node has no floor and can vote twice in a view it already voted in. A local chain above genesis is a
symptom but not the test: a key whose whole datadir was wiped and is re-syncing from genesis has the same gap.

Rule (applies whenever the node starts with no journal: no AM35 vote/lock record and no E7a timeout view):
1. **Collect W0 (fresh signed status replies only; the extension is DEFERRED to v1.4, so v1.3 runs the interim
   below).** W0 counts only replies to an optional status extension
   (`/rpc/status/1/ssz_snappy`, an added optional field; a wire change in all three clients, rolled out per peer
   like `consensus_msg`).
   - The request carries a 32-byte random nonce chosen by this node after it started.
   - The reply from member m carries m's current view v_m, its highest certificate (QC or TC, view ≥ v_m − 1),
     and m's BLS signature, with its consensus key, over `"N42H2V4" ‖ "N42P1VIEW" ‖ nonce ‖ v_m (8 bytes BE)`.
   - A reply counts only if the signature verifies for m's key, the nonce is this node's, and the certificate
     verifies with view ≥ v_m − 1.
   W0 is the highest certificate view over counted replies from at least 2f+1 distinct other members. That is
   n−f when n = 3f+1; with n = 5 and f = 1 it is 3 of the other 4. Vector V14: a request nonce, a reply (v_m, the
   certificate, the signature), the accept result, and refusals for a wrong nonce, a certificate below v_m − 1,
   and another member's signature.
   Why a nonce (gov5's and n42-58's findings, 2026-11-29): a Timeout's signature does not cover its HighQC, so a
   relay can swap in an older QC. Worse, a correct member's OLD signed Timeout can be replayed to that member after
   its seen-cache entry expires, and m then forwards it itself. Its AM36 check only refuses views below m's
   committed view, which lags during a long stall, exactly when nodes restart. Neither gossip nor a pushed
   message can tell "m said this now" from "m forwarded its own old message"; a signature over a fresh nonce can.
   Faulty members can only raise W0, which costs views and never safety.
   **Until a client implements this extension**, a journal-less validator votes only with an operator floor
   (rule 7). Without one it sends Timeouts only and logs `journal missing, no floor source, abstaining`. That is
   always safe, and fresh fleets pass `--consensus.vote-floor 0`.
2. **Vote floor.** From the start the node casts no Round-1 vote and no CommitVote in any view ≤ W0 + 2. It
   proposes nothing at or below the floor either, and nothing at all until it holds W0.
   Why +2: a correct node can only have voted in a view it entered through a certificate, so its last voted view
   V ≤ C_max + 1, where C_max is the fleet's highest certificate. A certificate at C_max has n−f signers, at least
   n−f−1 of them other than this node. Among the n−1 others, any 2f+1 responders therefore share at least
   (2f+1) + (n−f−1) − (n−1) = f+1 members with those signers, so at least one correct signer replied. That signer is
   at view ≥ C_max and holds a certificate ≥ C_max − 1. So W0 ≥ C_max − 1, and W0 + 2 ≥ C_max + 1 ≥ V.
   (Checked by n42-58, including the case where the wiped node is itself one of the signers.)
   With rule 1's reports, the correct responder in that intersection signed at v_m ≥ C_max and carries a certificate
   ≥ v_m − 1 ≥ C_max − 1, so the bound holds.
3. **Timeouts are allowed.** While under the floor the node MAY send Timeouts for any view ≥ W0. A Timeout does not
   affect safety (E7a (b): a stale highQC costs views, never safety), and without it a fleet that needs this node
   for quorum could never move past W0 + 2. E7a still applies: after its Timeout(v) the node casts no vote in v.
   This holds for every vote floor, not only this one (AM38 item 9's journalled floor, rule 7's operator floor, and
   the floor of a CP1 bundle start): the floor bars Round-1 votes, CommitVotes and proposals; Timeouts at or below
   the floor are signed and sent, including the AM42 restart announce and its repeats. A Timeout's signature covers
   only its view, its phase tag and the chain identity (H2-v4 `base(identity, Timeout, view)`, 56 bytes), not its
   HighQC, so it can never conflict with a vote. (Clarification,
   2026-12-06, from mxv2; all three clients already behave this way.)
4. **Persist the floor.** The node persists the floor W0 + 2 with its first journal write, before any message it
   signs, so a crash during or right after this start resumes from that floor rather than collecting again. It
   logs `journal missing, vote floor <W0+2> (W0 from <k> members)`.
5. **Refuse a damaged journal.** A start whose journal store exists but is unreadable, truncated or only partly
   present (e.g. a checkpoint without its vote log, or the reverse in a way the client cannot reconcile) is refused,
   not treated as missing. Only an absent store, or an empty one that the client created itself, counts as "no
   journal".
6. **How it composes with AM38 item 9.** With a journal, the floor is the persisted voted view per phase, as before.
   Without one, the floor is W0 + 2. A node never takes the lower of the two.

7. **Operator floor.** An ordinary configuration knob (n42-rs: `--consensus.vote-floor <view>`) states "this key
   signed nothing above this view". The operator sets it when that is known (from a backup, or from the key's first
   use). It sets the vote floor directly, without collecting W0. It never lowers the floor of an existing journal.

Liveness: if fewer than 2f+1 other members are reachable, the node casts no votes; Timeouts still go out. It logs
that it is waiting. A wiped member that is needed for quorum while only 2f others are up therefore cannot vote until
one more member returns or the operator gives a floor (rule 7). At n = 3f+1 (n = 4, 7, 10) collecting W0 needs all
2f+1 other members. Harnesses that start a known key on a fresh datadir (CU1's joiner reuses member 3's key with only
two other members up) must pass the operator floor, or copy in the key's journal.

Cost: about two views for a joiner or a wiped member, and about two views at the birth of a fresh fleet, where
every member starts without a journal, unless the operator passes `--consensus.vote-floor 0` for keys that have
never signed. Gate: a unit test per client (journal removed, then a restart,
then no vote at or below W0 + 2 but Timeouts sent; a truncated journal is refused), plus one AM37 leg in which one
member's journal is deleted between kill and restart. That leg must show the fleet resuming within the stall bound,
including when the deleted member is needed for quorum.

Current behaviour: n42-rs treats a missing journal as fresh. ConsensusStore::load returns None and h2_validator
starts with no floor, whether or not its chain is above genesis. A corrupt vote log or checkpoint is refused
(persistence.rs, StoreError::Corrupt*). gov5 —; n42-26 —.

## Amendment AM44 (2026-11-30, ADOPTED by n42-58 by delegation; drafted by n42-rs from the v1.3.1 paper review): late QCs, journalled NewView, re-checked deferred votes, no skip switches

Finding (n42-58's v1.3.1 paper review, R1-R4; n42-rs code check): the standard states the lock, restart and vote
rules (AM38) but leaves four edges open, so a client could meet the letter and still (a) drop a verified QC that
arrives late, (b) sign a message of a view its journal does not hold, (c) cast a deferred vote that was safe when
the proposal arrived but is not any more, or (d) let a process switch skip the check a vote attests. None is a wire
change.

1. **NewView after the journal (MUST; AM38 item 9).** A node sends nothing signed in a view, NewView included, before
   that view is durably recorded. The leader of a view entered by a TC may sign the NewView first, but sends it only
   once the view is journalled; if the write fails it sends nothing and stays in its view.
2. **Late-message adoption (MUST; AM38 item 1).** The paths listed under AM38 item 1, "Late and refused messages",
   adopt the QC they carry. The cost bound (verify only above the lock) is part of the rule. The duty covers every QC
   the node has verified on any path, whatever happens to the message afterwards (a QC verified for a view jump and
   then not used, a PrepareQC refused by the extends rule after verification). A message rejected before its QC is
   verified (wrong proposer, bad proposer signature, equivocation, a wrong-leader NewView) needs no extra
   verification; the Timeout with a bad sender signature is the one listed exception.
3. **Deferred votes re-check the safe-to-vote rule at cast time (MUST).** At proposal time the rule is HotStuff-2's
   rank rule (`justify.view >= lock.view`, AM38 item 6), unchanged. A Round-1 vote that waits for its block's check,
   import or header is checked again when it is cast, against the lock held then (the lock can rise in between,
   item 2): it is cast if the rank rule holds **or** the block extends the lock's block by hash links -- the block
   itself, its justify block, or a known ancestor; unknown ancestry falls back to the rank rule; never by height. The
   extends clause is the classic HotStuff safeNode clause. It is needed: the block's own PrepareQC can arrive before
   its import and move the lock onto the very block being voted (gov5 vector `v6_round2_gate`), and a lock on the
   justify block certified in a later view is the same case. A held vote (Round 1 or CommitVote, the leader's own
   included) whose journal write fails at release keeps its hold and is retried, under the rules of that moment;
   the release event does not come again. A relayed repeat of the
   same proposal (same view, block and signed commitment) never replaces the justify stored for the pending vote:
   the proposer's signature does not cover the justify, so a relay could otherwise substitute another genuine QC and
   withhold the vote (n42-rs R4d; gov5 G3).
4. **View entry (AM42 item 6 amended).** No rule enters a view on fewer than f+1 Timeouts. AM33(b) is the only entry
   on Timeouts alone: on f+1 valid Timeouts for a view v ≥ current, a node enters v if v > current, and times out v
   at once. Whether it first processes proposals it has buffered for v is left to the client; either order is safe,
   because a vote in v still needs the vote rule (item 3, AM38 item 6), and E7a forbids any vote after its own
   Timeout for v. Every other entry is on a certificate (QC, TC, CommitQC).
5. **No skip switches on Profile 1 (MUST; A13, AM19).** A Profile-1 binary refuses at start-up any environment
   variable or flag that would let a vote go out without this node's own re-execution of the block, or would make a
   block head without the anchor the sync standard requires. Known cases: n42-rs `N42_SYNC_ANCHOR=off|observe`
   (refused since v1.3: `profile1::FORBIDDEN_ENV`), `N42_VOTE_BEFORE_IMPORT`, `N42_VOTE_BEFORE_SLOT`; n42-26
   `SKIP_STATE_ROOT`, `DEFER_STATE_ROOT`, `SKIP_TX_VERIFY`, `COLOCATED_VOTE`, `SHARED_EXECUTION`, `QMDB_ADOPT_BUILT`,
   `LEADER_INSERT_EXECUTED`, `N42_GOV5_*`, and `SYNC_ANCHOR` (forced to Enforce); gov5 `N42_DEFERRED_CHECK_CONCURRENT`.
   n42-26's `BUILD_ON_SEAL` / `BUILD_ON_OUTPUT` were reviewed and are allowed (leader pipelining: the leader still
   executes its block). The list stays open. A switch a client adds later is refused on Profile 1 from the day it is
   added.
6. **A validator keeps a datadir (MUST; AM35).** A Profile-1 validator that casts votes refuses to start without the
   durable store its AM35 journal and AM38 item 9 restart state live in. Reporting a block durable without a write
   is not allowed on Profile 1. An observer that casts no vote is exempt.

QMDB root, spec text the three clients already agree on (2026-11-30: gov5 `lib/qmdb/qmdb.go`, n42-rs
`twig-core`, n42-26, each checked against the others; D6 above names the tree, this states the edges):
(a) `activeBits` is LSB-first: slot `l` of a twig is bit `1 << (l % 8)` of byte `l / 8`;
(b) a never-appended slot is 32 zero bytes at the leaf level, with the per-level zero-subtree hashes above it
    (`null_level[h+1] = node(null_level[h], null_level[h])`), and the upper tree pads each level with 32 zero bytes
    to a power of two;
(c) a dead leaf keeps its entry hash; liveness is only in `activeBits` (bitsRoot = Blake3(0x03 || activeBits));
(d) a single twig gives stateRoot = twigRoot; an empty tree gives 32 zero bytes.

Gate: a unit test per item and client. n42-rs, branch `fix/v131-paper`: item 1 `9916ca64f`, item 2 `100841a65`,
item 3 `908e1f7f8` (re-check), `13ff32790` (extends clause), `be07d80cf` (repeat) and `f14960773` (held follower
votes retried after a failed journal write; the leader's already were), item 5 the existing `profile1` override test, item 6
`05d4243b5`; plus `53563959f` (a late proposal or PrepareQC does not take a timed-out view out of TimedOut). Then
one mixed round on an A-type genesis (>= 2,762 alloc accounts) with legs C, J, K, a clean-SIGTERM restart of the
whole fleet and a live QMDB case-B leg.

Current behaviour:
- n42-rs: items 1-6 on `fix/v131-paper` (merged into main on a PASS of the combined v1.3.1 mixed round).
- gov5: main `ec3f1bb4`, then `4488d3d9` (v1.3.1b) and `9d2c521a` (v1.3.1c, the round build): G1 `f4a0d697` (the
  leader's self-CommitVote held until imported and durable), G2 `8ba87687` + `36f43710` (late and refused QC
  adoption; `tryQCViewJump` checks a Decide in the commit domain), G3 `744f6bfa` (a repeat keeps the first
  justify), G4 `cb93942c` (cast-time re-check in all four held paths, metric reason `lock_moved`), G5 `c4702d41`
  (NewView only after a durable view entry), G7 `7a4a0ee5` (refuses `N42_DEFERRED_CHECK_CONCURRENT`), G8 `a2e947ef`
  (refuses a validator with no persistent datadir or keystore), G6 `ec3f1bb4` (map doc), `7fd0e31f` (follower hold
  retry), `9d2c521a` (cast-time rule with the extends clause).
- n42-26: `fix/v131-consensus` @ `20f82ca` (round build `1e35881` = `20f82ca` + main `546e08e`, with #89):
  items 1-6, the item 5 list above; N1 (a forged stale Timeout QC made the named block the FCU head, reproduced on
  main) fixed: engine-verified bindings only, and catch-up moves head, safe and floor only up to a verified
  CommitQC; the AM33 `c` double count fixed.

## Amendment AM45 (2026-12-06, ruling by n42-b2, binding; drafted by n42-rs, arithmetic aligned with gov5 `params.Profile1EffectiveTimeoutsMs`): effective pacemaker timers on Profile 1

Finding: chain 94 runs `blockIntervalMs` 8000 with `baseTimeoutMs` 6000 and `maxTimeoutMs` 30000. A view timer is
armed when a member enters the view, but the leader proposes on the 8 s slot grid (AM27). With a 6 s timer every
view whose proposal waits for its slot expires before the proposal arrives, so each tenure pays one timeout and one
TC before blocks flow. The genesis is frozen (AM39 binds it into the genesis hash), so the fix is in how the
clients read it.

1. **Formula (MUST).** On Profile 1, with `I = blockIntervalMs`, `base = baseTimeoutMs`, `max = maxTimeoutMs`, all
   u64 milliseconds:

       base_eff = max(base, sat(ceil(3 * I / 2)))
       max_eff  = max(max,  sat(5 * base_eff))
       sat(x)   = min(x, 2^64 - 1)

   `ceil(3I/2)` (= `(3I + 1) div 2`) and `5 * base_eff` are computed exactly, in wider arithmetic (u128), and then
   saturated to `2^64 - 1`. `I = 0` gives `ceil(3I/2) = 0` and leaves `base`; `max_eff` still follows the formula.
   Chain 94: (I, base, max) = (8000, 6000, 30000) gives (12000, 60000).
2. **Where it applies (MUST).** Every place that reads `base` or `max` reads `base_eff` / `max_eff`: the view timer,
   AM33's back-off `timeout(c) = min(base_eff * 2^floor(c / g), max_eff)` and its cap, the first timer after a
   restart (AM33 (a): `base_eff` in gov5 and n42-rs, `timeout(c)` in n42-26; then `timeout(c)`), and any formula that recomputes a timeout from a stored
   timeout count. On Profile 1 the adaptive base of AM33 is off (genesis base only, ruled earlier), so AM33's
   `base_eff` is this item's `base_eff`.
3. **Not in the genesis or the digest (MUST).** The genesis keeps the raw `baseTimeoutMs` / `maxTimeoutMs` /
   `blockIntervalMs`. The AM39 consensus-config digest and the genesis hash read the raw values: no genesis byte,
   digest or hash changes. There is no flag and no environment variable for this rule.
4. **No-op.** The rule changes nothing exactly when `base >= ceil(3I/2)` **and** `max >= 5 * base`; for instance
   the next replay genesis (8000, 12000, 60000) gives (12000, 60000). When `base` is already large enough but `max`
   is below `5 * base`, `max` changes: (I, base, max) = (8000, 20000, 30000) gives (20000, 100000), and the
   standard 8 s genesis (8000, 24000, 96000) gives (24000, 120000).
   This changes gov5's shared V7 vector: its `profiles` entry for V1's `genesis_8s.json` reports `maxTimeoutMs`
   120000 (was 96000), base 24000 unchanged; the standard-genesis entry (I = 500, 6000 / 30000) is unchanged
   (gov5 `fix/p1-timer-floor` e5f2115c, `leader_schedule.json` SHA-256
   `74b20675866c3a2697b7518a6d68bd83577b9d8b50de1c75039d8a9df7c16757`). AM33's vector is unaffected (it states
   base and max directly).
5. **One start record (MUST).** Each client logs once at start, at info level, on a Profile-1 chain, one record
   whose message is exactly `HotStuff Profile-1 view timer` with five fields, each a decimal integer in ms:
   `genesisBaseTimeoutMs`, `genesisMaxTimeoutMs`, `blockIntervalMs` (the genesis values), `baseTimeoutMs` and
   `maxTimeoutMs` (the effective values of item 1). The envelope (level and time format, target, key order) is each
   client's own. gov5's rendering at chain 94's values, as quoted by the coordinator (excerpt):

       {"baseTimeoutMs":12000,"blockIntervalMs":8000,"genesisBaseTimeoutMs":6000,"genesisMaxTimeoutMs":30000,"msg":"HotStuff Profile-1 view timer",...}

   n42-rs: `info!(target: "n42.h2", genesisBaseTimeoutMs, genesisMaxTimeoutMs, blockIntervalMs, baseTimeoutMs,
   maxTimeoutMs, "HotStuff Profile-1 view timer")` from `h2_validator`.

Rationale: an 8 s slot against a 6 s timer armed at view entry costs one timeout and one TC per tenure. With
`base_eff >= 1.5 I` the timer outlasts the view: a member enters view v+1 when v commits, latency `d` after v's
slot; v+1's proposal comes at the next slot, `I - d` after entry, and commits about `I` after entry, leaving `I / 2`
of margin, so a healthy leader commits every view of its tenure without a timeout; `max_eff = 5 * base_eff` keeps chain 94's ratio of
max to base, so the back-off still has room to double twice.

Vectors: `crates/n42/h2-consensus/testdata/profile1/AM45/vectors.json` (SHA-256
`8c3c3ed243de7a92814684731cdb658407c38d386619cc47ff7d8ff927b6f825`), written by `gen_vectors.py` beside it, an
independent Python script that computes exactly the formulas of items 1 and 2 with Python's unbounded integers,
saturating with `min(x, 2^64 - 1)`, and `g = min(floor((n - 1) / 3) + 1, 3)`. It holds gov5's eight cases
verbatim, the named cases (chain 94, the no-op, odd `I` 7001 / 1 / 3, base exactly 1.5 I, max above 5 base_eff,
`I = 0`, saturation) and the back-off `timeout(c)` for `c = 0..10` (chain 94 at n = 4: 12, 12, 24, 24, 48, 48, 60,
60, 60, 60, 60 s). The derivation (item 1) is normative for every u64 input; the back-off rows are normative only for
armable values. A timer above 86,400,000 ms (one day) is derivation-only: how a client arms it is out of scope. The
`base-saturates-5x` back-off row is therefore derivation-only (gov5's `time.Duration` cannot hold it). No genesis
bound follows from this (see "Tracked, not now").

Tracked, not now:
- Anchoring the view timer at the earliest proposal time (the slot) instead of view entry, which would make the
  timer independent of the interval.
- Genesis validation that warns when `base < 1.5 I` (a warning only; a refusal would change which genesis files
  load).

## Amendment AM46 (2026-12-08, ruled by n42-52 on draft 3 `96410c09…4275`; drafted by gov5, reviewed by n42-rs and n42-26): slot-anchored view timer on Profile 1

Finding: AM45 arms the view timer at view entry, but the leader of the entered view proposes at the next slot start
of the AM27 grid, up to `I` later, so `base_eff` had to cover the slot wait too (AM45's lift to `ceil(3I/2)`, 12 s
on chain 94). AM46 anchors the first arm of a view on the slot instead and drops the lift (AM45 "Tracked, not now"
item 1).

Notation: `G` is the genesis time in seconds, `I = blockIntervalMs`, `entry` the local unix time in ms when the
member enters view `v`. `P` is the header time (s) of the block certified by the member's highQC at entry; a member
that holds the QC but not that header uses `P = 0` and arms at once, without waiting for the header. `sP`, P's
slot, is derived from the timestamp only (A17's `proposal_slot(P, entry)`; a slot a leader tracks locally never
counts): `sP = floor((P - G) * 1000 / I)` when `I % 1000 == 0`, otherwise (AM27a) `sP = ceil((P - G) * 1000 / I)`;
`P <= G` gives `sP = 0`.

1. **Anchor (MUST, Profile 1, `I > 0`).**

       δ      = min(1000, floor(I / 4))                       (ms; chain 94: 1000)
       s      = max(sP + 1, ceil((entry + δ - G*1000) / I))
       anchor = min(G*1000 + s*I, entry + I)

   `s` is the first slot later than P's and not before `entry + δ`. The guard `δ` belongs to the timer only: the
   leader's proposal rule (A17 / AM27a) is unchanged and still means "not before `entry`". The `entry + I` cap
   bounds clock skew (a parent stamped in the local future) and the guard: `entry <= anchor <= entry + I`.
   `I = 0` gives `anchor = entry`.
2. **What is armed when (MUST).**
   - View entry by QC or TC, for a view this member has not timed out in: `deadline = anchor + timeout(c)`.
   - Restart: `deadline = anchor + base_eff` with `entry` = the restart time, in all three clients (n42-26's
     `timeout(c)` exception of AM45 item 2 is dropped); `c` is kept for the later back-off arms.
   - Re-broadcast pacing (AM42 item 2 `rearmBase`, the catch-up arm after a Timeout is sent, the announce (a)
     re-arm): unchanged, `now + base_eff`.
   - Return from catch-up to live (AM42 item 1): not anchored, item 1 (a)'s `now + base_eff`.
   - Entry into view `v` by QC or TC after this member already sent Timeout(`v`) (for instance a journalled
     highest timeout view above the restored view): `now + base_eff`, not anchored, whatever `c` is (n42-52 ruling,
     2026-12-08). The timer only paces re-sends (AM42 item 2: while `v` has no TC, re-send every `base_eff`); the
     back-off governs only the next views.
   - Entry into view `v` by f+1 Timeouts (the weak synchronizer's join), where the member signs its own
     Timeout(`v`) on joining: `now + base_eff`, not anchored. It is the "has sent Timeout(`v`)" arm above. A path
     that enters by f+1 Timeouts WITHOUT signing a Timeout is anchored like any other entry (n42-52 ruling
     "Gap 2", 2026-12-09).
   - The arm after a FAILED Timeout journal write (in an f+1 join or elsewhere) is implementation-defined, bounded
     by `max_eff`, and not covered by vectors: it is a local disk-fault path and liveness only. Recommended where
     the member's in-memory E7a floor is already raised: `now + base_eff`, and retry the write (n42-52 refinement,
     2026-12-09; n42-26 uses `now + base_eff`, gov5 may keep `anchor + timeout(c)`).
   - View 1 on a fresh genesis is anchored by the same rule with `P = G` (`sP = 0`); there is no special case
     (n42-52 ruling "M1", 2026-12-09).
3. **Effective timers (MUST, replaces AM45 item 1's base lift).** `base_eff = base`,
   `max_eff = max(max, sat(5 * base_eff))`. Chain 94 (8000, 6000, 30000) gives (6000, 30000): the deadline is
   `anchor + 6 s`, at worst `entry + 14 s`.
   - AM45 items 2 and 3 stand: `timeout(c) = min(base_eff * 2^floor(c/g), max_eff)`; nothing in the genesis or the
     digest.
   - AM45 item 5's start record keeps its five fields, reporting the AM46 values, and adds `viewTimerAnchor` with
     the value `slot`.
   - AM42's re-broadcast cadence becomes `base_eff` (6 s on chain 94) and the receiver window `base_eff / 2`
     (3 s); the window is local policy.
   - Mixed AM45/AM46 period: an AM46 sender re-sends every 6 s into an AM45 receiver's 6 s window, so a copy may be
     answered 2; gossip still carries it; no action.
   - V13 (`AM42/consensus_msg.json`, `c1cdf775…`) is not regenerated for AM46: `baseEffMs` 12000 and `windowMs` 6000 are
     explicit inputs and its "chain 94" names the validator set. Receivers keep deriving the window from the live
     `base_eff`.
4. **No flag (MUST).** The rule applies to every Profile-1 chain with `I > 0`, read from the raw genesis values.

Safety: no safety rule reads time (vote rule, lock, commit, QC/TC validity, H2-v4 signing, the AM43 vote floor); the
timer only decides when a member signs Timeout(v), and a member that sent Timeout(v) still does not vote in `v`.
Members on AM45 and AM46 can share a chain.

Liveness: honest members anchor on the same grid instant up to clock skew, so a view succeeds when the slot
start → QC latency is below `base`. Measured before adoption (read-only log greps): rs chain 94 p99 170-175 ms
(max 642 ms), n42-26 mx7702b p99 943 ms (6082 ms only in a fault cell), gov5 mx7702b p99 65 ms. Straddle guard: a
follower entering in `(S - δ, S]` anchors at `min(S + I, entry + I) >= S + I - δ` and fires at least
`base - δ` (5 s on chain 94) after an honest proposal at `S + I`; the cost is at most one slot of failover delay.
A crashed leader's TC forms at most `I` later than under an entry-armed timer.

Chain 94 takes AM46 in a binary upgrade after the freeze is lifted. The derived cutover bound is 104 s
(`entry + I + base_eff` = 14 s plus `2 * max_eff + 30 s` = 90 s); the chain-94 manual keeps 174 s until a mixed AM46
cell measures a start from a timeout stall.

Vectors: `crates/n42/h2-consensus/testdata/profile1/AM46/vectors.json` (SHA-256
`fd01b8b19d32e3330998273a36e96b36b25285fbc71899c49641c5da58fe1958`), written by `gen_vectors.py` beside it, which
asserts the 15 ruled rows, row 16 (`entry = S - δ + 1`, the first entry the guard moves) and row 17 (M1: view 1 on
a fresh genesis), the item-3 derivation beside AM45's, and the six unanchored arms (the sixth is Gap 2's f+1 entry); the deadlines of the
anchored arms and of the restart arm in the file are AM46a's (AM46a item 6).

## Amendment AM46a (2026-12-09, ruled by n42-52 on n42-rs's draft 1; comments of gov5 and n42-26 applied): the anchor only guarantees a margin

Finding (mxam46, `/data/n42-build/mxam46/RESULTS.md` finding 1): AM46 adds the whole timeout after the slot
boundary. With `base >= 1.5 * I` (chain 94 live: `I` 8000, base 12000) every QC- or TC-entered view then expires up
to `I` later than under AM45 for no gain: a dead leader cost 24 s per view against 16 s (G12-B against G12-A), about
a minute over a tenure. AM46 as specified is not activated on chain 94. AM46a replaces AM46 item 2's two anchored
arms; everything else in AM46 stands. Timers only, no flag, liveness only. Not for the cutover pins: it is the timer
of the first pin set after the cutover.

1. **Rule (MUST, Profile 1).** With `T = timeout(c)`, in integer milliseconds:

       m(c)     = min(T, ceil(T * I / (2 * base_eff)))     = min(T, (T*I + 2*base_eff - 1) / (2*base_eff))
       deadline = max(entry + T, anchor + m(c))            view entry by QC or TC, view not timed out in
       restart  = max(now + base_eff, anchor + m(0))       entry = the restart time, whatever c is

   Integer division, the product `T * I` in at least 128 bits or saturating; no floating point. `I = 0` gives
   `m = 0`. `anchor`, `δ`, `s`, `base_eff = base`, `max_eff` and `timeout(c)` are AM46's, unchanged, and AM46's cap
   `anchor <= entry + I` applies before the `max` (an entry within `δ` before a boundary anchors on the following
   slot, capped at `entry + I`). `m(0) = ceil(I / 2)` (when `base >= I / 2`) is the margin AM45's lift gave. `m`
   grows in proportion to the back-off: the margin after the slot is the time the proposal round gets.
2. **Properties** (every `c`, every entry time; asserted by the vector generator).
   - `entry + timeout(c) <= deadline <= anchor + timeout(c)`: never earlier than an unanchored timer, never later
     than AM46.
   - If `base >= ceil(3I / 2)`: `deadline = entry + timeout(c)` exactly, the AM45 timer value for value, because
     `timeout(c) - m(c) >= I >= anchor - entry`. Chain 94 live (8000, 12000, 60000): 12 / 24 / 48 / 60 s.
   - If `base < 1.5 * I`: the proposal of the anchored slot has at least `m(c)` to arrive; no lift of `base_eff`.
     The Profile-1 geneses (8000, 6000, 30000): `m` = 4 / 8 / 16 / 20 s for timeouts 6 / 12 / 24 / 30 s; the
     anchor term can win only on the first two steps. A view entered at a slot start `t` after a commit expires at
     `t + 12 s` (AM46 `t + 14`, AM45 `t + 12` by its lift); a dead leader costs 16 s on all three.
3. **Unchanged.** The unanchored arms (`now + base_eff`: after an own Timeout(`v`), the f+1 join that signs, the
   return from catch-up, re-broadcast pacing), M1, Gap 2 and the freedom of the arm after a failed Timeout journal
   write keep their rulings; an arm that was anchored under them uses item 1's formula.
4. **Start record.** `viewTimerAnchor` takes the value `slot-margin`. It is a log value only: no persisted or wire
   format read by the pins changes, and no receiver may act on it.
5. **Mixed fleets.** AM45, AM46 and AM46a members may run together: nothing on the wire, in the digest or in the
   journal differs, and a deadline decides only when a member signs Timeout(`v`). An AM46a member expires no later
   than an AM46 one; once f+1 members have expired the rest join (AM33 (b)), so a G12 fleet needs f+1 AM45 or AM46a
   members to fail over in 16 s. The repeat interval stays `now + base_eff`: on the Profile-1 geneses an AM45 member
   repeats every 12 s (its lift) and an AM46 or AM46a member every 6 s, as cell g6-M showed. Harmless.
6. **Vectors.** `AM46/vectors.json` carries AM46a's deadlines only since all three mains run AM46a (2026-12-09; AM46's
   `deadlineMs`, top-level `restart` and `am46DeadlineMs` were removed in one cleanup, same SHA-256 on all three
   clients): `am46aMarginMs`,
   `am46aDeadlineMs`, `am46aTerm` on the 17 anchor rows, and the section `am46a` with 75 rows (five shapes: G12, G6,
   a non-integral ceil, `base < I / 2` where `m = timeout(c)`, `I = 0`; three entries: after a commit at a slot
   start, by TC in mid-slot, inside `δ` before a boundary; every back-off step to saturation and one past it) and
   15 restart rows. `term` names which side of the `max` gives the deadline.
7. **Acceptance.** G12 all-AM46a: failover about 16 s. G6 all-AM46a: 0 steady-state timeouts. One mixed
   AM45 / AM46 / AM46a cell. Each client's change goes through the usual review and n42-52's sha.

## Amendment AM48 (2026-12-09, ruled FINAL by n42-52 on `AM48-FINAL-lock-below-view.md` sha256 13651b86bbb5ad096f07514dcf16a9b24d0a52d935489e505269d653889e8a86; drafted by n42-rs, comments of gov5 and n42-26 applied): no lock above the current view

Shared vote-order table: `crates/n42/h2-consensus/testdata/profile1/AM48/vote_order.json`, sha256 a1138061a7e40e8f180648d56ee699747af4dfce9c5448aaaad4bf243b7f761b. A later change is an amendment with its own number, not an edit of this text.


Status: FINAL (n42-52, 2026-12-09).

This text is draft 4 (`AM48-DRAFT4-lock-below-view.md`, kept unchanged) with n42-52's six rulings on its
"Open for the ruling" list applied. Draft 4 was draft 3 (`AM48-DRAFT-lock-below-view.md`, sha256 4baa7865b49c7d3a…40e7) as amended by the list
n42-52 gave: gov5's three points on draft 3, n42-26's objection 1, B+, the rollback exception, 1.5a in both
phases, and the restart rule 1.5b. History: draft 2 is `AM48-DRAFT2-lock-below-view.md`; the design review
is `AM48-design-review-20261209.md` (F1-F8, ruled in). Not for the cutover pins. Behaviour today: all three
accept a Timeout/TC whose HighQC view is >= its view (ruled valid, B). rs facts with file:line:
`lock-below-view-paths-rs.md` (tree e48ae738c).

Shared vote-order table (1.5a / 5a' / 5b rows): `AM48-vote-order-vector-DRAFT.json`; committed copy
`crates/n42/h2-consensus/testdata/profile1/AM48/vote_order.json` (rs commit 21a70f901), sha256
a1138061a7e40e8f180648d56ee699747af4dfce9c5448aaaad4bf243b7f761b. Draft 4 changes no row of it.

### Changelog draft 3 -> 4

Abbreviations: G3 = `AM48-DRAFT3-comments-gov5.md`, N26 = `AM48-DRAFT-comments-n42-26.md`,
P = `rulings-vs-paper-and-chains-20261209.md`, D3 = `AM48-DRAFT-lock-below-view.md` (draft 3).

1. Status line replaced (n42-52's list). D3:3-8.
2. 1.2 `q.view == V`: a commit-domain q (Decide, commit-QC pull, CP1 anchor) casts no CommitVote; for a
   prepare-domain q the CommitVote-first step is a SHOULD. Source: n42-26 objection 1, N26:375-382.
   D3:24-31.
3. 1.2 `q.view == V`: B+ added — a prepare-domain QC(V) carried by a higher-view message does not take a node
   out of V while its own CommitVote(V) is pending or while it is V's aggregator with an open commit
   collector, until it has timed V out; a commit-domain QC(V), a TC, the f+1 join and the view_cert reply
   still move it. Source: N26:523-527 (text), :529-539 (why, liveness), :541-552 (code, tests),
   :554-558 (recommendation); P:78 ("a single certificate never advances the view"; B+ moves us back toward
   the paper). D3:24-31.
4. 1.5a restated as the two-phase guard, with gov5's wording as its summary line; "in addition to E7a" kept
   strict (`v > tv`). Source: G3:6-18 (gov5 point 1). D3:74-82.
5. 5a' monotone watermarks: "max on every update and every merge" written out. Source: G3:19-22 (gov5
   point 2). D3:83-85.
6. 5a' rollback exception restated in the ruled form: same step, nothing signed, nothing read it, durable
   record never lowered, load takes the max. Source: n42-52's list; D3:86-94.
7. 5b restart view restated as one max, with re-verification only for the L/C repair and refusal on an
   unverifiable value. Source: n42-52's list; G3:23-31 (gov5 point 3, "only when it would move the view").
   D3:95-116.
8. 5b: the repair is permanent and the guards are split into SAVE (ERROR + counter + debug_assert, no
   release panic) and LOAD (tamper tripwire), as separate bullets. Source: n42-52's list. D3:117-126.
9. Section 2 status paragraph: the paper cross-check is done (P:68-88, "AM48 does not conflict with the
   paper (final)", P:88). D3:168-170.
10. Section 3: one paragraph on why B+ does not touch the proof (it only delays leaving a view; property 2
    unchanged, N26:556). Section 3a: the B+ liveness bound (N26:533-539).
11. Section 6: vector rows for change 2 and 3 (commit-domain q == V: no CommitVote; B+ hold, timer escape,
    commit-domain / TC / join / view_cert escapes, buffered honest Proposal(V+1)). Source: N26:546-552.
12. New section 9 "Relation to the paper", from n42-52's at-source table, P:68-88.
13. New section "Open for the ruling" (items the comment files leave ambiguous or in conflict).

### Changelog draft 4 -> FINAL (n42-52's rulings, 2026-12-09)

1. B+ as n42-26 wrote it: the hold lasts only while the node's own CommitVote(V) is pending or it is V's
   aggregator with an open collector, and only until it times V out (1.2; open item 1 closed).
2. The B+ hold covers single-sender carriers only. A view-report result that meets the V14-1 acceptance
   threshold moves the node, like the view_cert reply: it is a quorum-derived statement, not one member's
   message (1.2, 3a, 6; open item 2 closed).
3. After leaving V, accepting CommitVotes(V) and forming/forwarding CommitQC(V)/Decide(V) is a SHOULD for
   every client (n42-26's objection 2, accepted in this form; 1.2; open item 3 closed).
4. 1.5b: the restart timer is the AM46a restart arm; c is kept when a watermark or the entry record sets
   the restart view, and reset only when L or C sets it (1.5b, 1.6; open item 4 closed).
5. "The CommitVote can be released now" replaces "holds q's block" (1.2, 6; open item 5 closed).
6. Per-client precondition for gov5's 1.5b refusal of an unverifiable C (1.5b; open item 6 closed).
Also: status line FINAL; new section 10 "Implementation order"; the "Open for the ruling" section is
replaced by a record of the rulings; section 2's status paragraph updated.

### 1. Rule

L = the node's lock (highest verified QC it holds), V = its current view, P = its phase in V.

1. Invariant: `L.view <= V` — never ABOVE the current view. rs proposes this wording instead of "never at
   or above": in a two-phase protocol the current view's PrepareQC locks L = V while the node is still in
   V for its CommitVote (rs proposal.rs:752 / voting.rs:352; gov5 voting.go:252, proposal.go:906; n42-26
   in normal operation, and its snapshot validate already enforces exactly `<=`). Without equality no
   node could commit-vote. Equality is also harmless after Timeout(V): E7a stops the node's votes in V
   and it leaves V on the TC, where 3. applies.
2. Adoption (one function per client): a verified QC q from any source (Timeout, TC/NewView,
   piggybacked high_tc, proposal justify incl. a rejected proposal's (ruling A), a proposal's
   piggybacked prepare_qc, PrepareQC, Decide, sync/range pull, view report, restore):
   - `q.view < V`: raise L in place (as today);
   - `q.view == V` (F3, amended by n42-26 objection 1 and B+):
     - In place: raise L in place if the carrying message is for a view <= V (a current-view or late
       Timeout, a TC/NewView, a piggybacked high_tc or prepare_qc, a stale TC under 1.3).
     - Otherwise the carrier is for a view > V, or q comes from a view_cert / view report reply, a Decide,
       a commit-QC pull or the CP1 anchor, and the node enters V+1 as follows.
     - Commit-domain q (a Decide, a commit-QC pull, the CP1 anchor): CommitQC(V) already exists. The node
       casts NO CommitVote and enters V+1 (objection 1: no AM35 fsync and no signature on the Decide path).
     - Prepare-domain q, B+ hold (ruled, n42-52 2026-12-09, as n42-26 wrote it): "A node in V does not
       leave V on a prepare-domain QC(V) carried by a higher-view message, while either
       (i) its own CommitVote(V) is pending (held_prepare_qc / held_self_commit_vote), or
       (ii) it is V's aggregator with an open commit collector,
       until it has timed V out (own timer or f+1 join). A commit-domain QC(V), a TC, the f+1 join and the
       view_cert reply still move it." The hold lasts only while (i) or (ii) is true, and only until the
       node times V out. The held jump is re-checked after the node's Timeout(V); an honest Proposal(V+1)
       received meanwhile is buffered and replayed on the Decide(V) advance.
     - The hold covers single-sender carriers only (a Timeout, a Proposal's justify or piggybacked
       prepare_qc). A view-report result that meets the V14-1 acceptance threshold moves the node, like
       the view_cert reply: it is a quorum-derived statement, not one member's message.
     - Prepare-domain q, no hold (neither (i) nor (ii), or the hold has ended): before entering V+1 the node
       SHOULD cast its CommitVote for q (after the AM35 write) if `may_commit_vote_in(V)` holds (with 1.5a)
       and the CommitVote can be released now: the block is imported, the Checked verdict is in where
       required, and the AM35 writes succeed.
     - After leaving V a node SHOULD still accept CommitVotes(V) and form/forward CommitQC(V)/Decide(V).
       This is SHOULD for every client (n42-26's objection 2, accepted in this form).
   - `q.view > V`: enter `T = max(target, q.view + 1)` (target = the view the path was entering, else
     V; per path in n42-26 comment 14.1). Nothing is signed on entry.
   - A failed write adopts nothing (adoption is liveness only, AM38 item 1). If the entry write of T
     fails, the node stays in V and does not raise L to q (q > V), not even in memory (F8).
   - The QC's domain does not change the `q.view > V` entry. A commit-domain HighQC enters q+1 like a
     prepare QC; the entry by itself commits nothing.
   - 1.2 is a LOWER bound only (n42-26). A path that today enters q+1 for `q.view == V` keeps doing so,
     as worded in the `q.view == V` bullets above, subject to the B+ hold.
   - A refused proposal's VERIFIED justify (ruling A, amended by n42-52 on 2026-12-09):
     - `q.view <= V`: raise L in place if q is above L; no view move, no c change;
     - `q.view > V`: enter q+1.
     n42-26's #162 does this already. rs today jumps at `q.view == V` and does nothing below V; it is
     aligned by a follow-up change, fix/refused-justify-in-place. The AM36 vector is unchanged.
3. TC entry: `T = max(VAT, tc.high_qc.view + 1)`, VAT = view_after_tc(tc.view) (A22's rotation
   included). It applies only when VAT > V (F2). A stale TC (VAT <= V) moves no view by itself; its
   HighQC is a 1.2 source (in place for hqc.view <= V, enter hqc.view + 1 for hqc.view > V). Otherwise a
   reused old TC carrying a fresh PrepareQC(V) could push every node out of V before its CommitVote.
   Entry certificate: the TC unless `hqc + 1 > VAT` strictly (on a tie, the TC), then the QC
   (rs asserts `cert.enter(...) >= T`, entry_cert.rs:71-76). The leader of VAT that forms the TC still
   signs and sends NewView(VAT) with view = VAT even when it enters T > VAT (every receiver checks
   NewView.view == VAT; lagging old nodes need it).
   - That NewView(VAT) is exempt from AM44 item 1 / AM38 item 9 (F5). It is sent after the entry of T
     is journalled, and it signs no vote.
   - leader(T), entering T by a QC-won TC, proposes in T with justify q, exactly as after a QC jump. It
     needs no NewView.
4. TC builder (F6, n42-52): honest builders SHOULD select the highest verified HighQC with
   `hqc.view + 1 <= VAT(tc.view)` among the counted Timeouts, falling back to their own L (always
   <= its view < VAT) if none qualifies. A TC is never withheld for lack of a HighQC.
   - The bound keeps every QC in (tc.view, VAT), which VAT's leader needs to pass the lock check of nodes
     locked there.
   - With the bound, an honest-built TC never wins by its HighQC, so honest builders never hand a pin
     L > V (F7). A higher QC still reaches every node through the Timeout that carried it (1.2).
   - Receivers MUST still accept any verified HighQC and enter by 3., because Byzantine and old builders
     exist.
   - A SHOULD, not a MUST: it is not needed for safety.
   V14-1 view report / view_cert, rollout rule in two releases, because a refused `TcHighQc` is PENALISED
   today as one gossip Reject on n42-26 (view_report.rs:523, :710) and on rs (`is_forged`, h2-consensus
   view_report.rs:107, :214; h2-node view_reports.rs:201):
   - release N: every requester ACCEPTS a TC whose HighQC view is >= tc.view and does not penalise it;
     a reported TC's enter() becomes `max(VAT, hqc + 1)`;
   - release N+1, only after every validator runs N: responders may OFFER such TCs.
   HighQC == tc.view is the common case (PrepareQC formed, commit failed, view timed out).
5. Restore and vote order across restarts.
   - **5a (MUST, all clients; F1; both phases, gov5's point 1).** "A node never casts a Round-1 vote in v
     unless v is above every view in which it has voted (either phase) or sent a Timeout; it never casts a
     CommitVote in v after a Round-1 vote or a Timeout in any view above v." With lvv =
     last_voted_view, lcvv = last_commit_voted_view and tv = the E7a timeout view:
     - a Round-1 vote in v only if `v > lvv`, `v > lcvv` and `v > tv`;
     - a CommitVote in v only if `v >= lvv`, `v > lcvv` and `v > tv`.

     The `v > tv` clauses are E7a itself, strict: no vote of either phase in the timed-out view (n42-26
     N1). So the node's votes, both phases together, and its Timeouts, follow increasing view order. This is
     the property the safety proof uses (section 3). It is a few comparisons; each client names the ones
     it had to add. rs has to add `v >= lvv` for CommitVote. rs's record_timeout raises lvv and lcvv to
     the timeout view, so tv is implied there. gov5 adds the Round-1 half (HasVotedInView /
     HasCommitVotedInView test equality only today, round_state.go:123/145).
   - **5a' (MUST; gov5's point 2).** The watermarks (lvv, lcvv, tv, the AM43 floor) never decrease: in
     memory, on record, and in any merge or restore — max on every update and every merge. Each client
     names the places it had to change (gov5: RecordVote overwrites last_voted_view today).
     Rollback exception (accepted by n42-52, 2026-12-09): a watermark raised in memory ahead of a
     vote-log write that then fails MAY return to its prior value, in the same step, if:
     - nothing was signed at the raised value, and nothing (no other path) read the raised value.
     The failed write is treated as possibly durable (a write can reach the disk and still report
     failure): the durable record is never lowered, and load takes the max.

     rs uses this exception in rollback_vote, rollback_commit_vote and rollback_timeout (round.rs), each
     with a debug_assert. gov5 and n42-26 state whether they have the same pattern.
   - **5b (MUST, all clients; F1).** After a restart the node enters

     restart view = max(persisted V, L.view + 1 if L.view > V, C.view + 1 if C.view > V, the highest
     journalled entry view, lvv, lcvv, tv)

     where C = the last committed QC, and the L and C terms count only after re-verification (below).
     Entering signs nothing. The timer of the restart view is the AM46a restart arm. c is kept when a
     watermark (lvv, lcvv, tv) or the journalled entry view sets the restart view, and reset only when L
     or C sets it (the repair, 1.6). rs does this today (persistence.rs:434-438, pin and main, shown by test:
     `reviews/rs-f1-vote-order-across-restarts-2026-12-09.md`). n42-26 restarts at the snapshot view and
     does not (N26 N2: no format change; `restart_entry_view`, main.rs:505-513, must change).
   - Repair of L or C above V (n42-52, ruled in on gov5's comment): if `L.view > V` or `C.view > V`, first
     RE-VERIFY the persisted QC(s) concerned (signature against the governing validator set of their view).
     If they verify, enter `max(L.view, C.view) + 1` (journalled) before acting, and log the repair. If one
     does not verify, refuse to start (corruption tripwire, fail closed): a planted record cannot move the
     view.
   - Re-verification ONLY for that repair (gov5's point 3): L or C is re-verified only when it would move
     the view at restore. There is no re-verification at every start, so an honest record that lacks
     commit-domain data (older binary, C written before the field existed) still starts when C.view <= V.
   - Re-verification of C (F8): a client that enforces C <= L (n42-26) re-verifies L only, and C is
     covered by it. A client that does not (gov5) re-verifies C with its commit-domain changes_hash. If
     that data is missing, the QC counts as unverifiable and the node refuses to start.
   - Per-client precondition (gov5): gov5 shows by test, on a copy of a pin-written datadir, that its
     stored LastCommittedQC re-verifies in the commit domain. Until that test passes gov5 ships no 1.5b
     refusal for C: the branch "C above V and unverifiable -> refuse" stays disabled, the node falls back
     to the persisted view for that term and logs. (The L repair and its refusal are not affected.)
   - The repair is PERMANENT, not only for old binaries: it also covers the state left by a crash between
     the lock write and the view write (n42-26 writes locked_qc.bin in the engine and the snapshot later; a
     crash between them restarts with L > V). gov5 today fails such a start (service.go:1955-1957); n42-26
     cannot write a snapshot with L > V, but its binaries restart at the snapshot view with the higher
     locked_qc.bin, which 1.5 repairs; n42-26's C <= L check makes C covered by L.
   - The guards stay:
     - SAVE: a guard hit keeps refusing to write, logs at ERROR, increments a counter and debug-asserts;
       it never panics in release;
     - LOAD: a single persisted record that itself violates the invariant (a file no binary writes) keeps
       being refused (tamper tripwire).
   - Each client proves the repair with a test that restores the state its PIN binary can actually write
     (for n42-26: snapshot view 5 + locked_qc.bin view 8).
6. c (ruled): any entry whose target is set by a QC resets c (a QC jump, including the `q.view == V`
   jumps of 1.2, a TC entry won by its HighQC strictly, the restore repair when L or C sets the restart
   view); an entry set by a TC (VAT wins, ties included) keeps c, and so does a restart view set by a
   watermark or the entry record (1.5b).
   - The tie rule (keep c) is n42-26's strict `>`. It supersedes gov5's point 5 (reset on equality).
   - An AM42 announce is a re-send and does not count (n42-26 12a).
7. Weak join (F4): a node times out at once only a view for which it holds f+1 Timeouts (AM33 b'). A join
   that ends in T > target by 1.2 is a QC entry: no immediate timeout in T, and c resets.
8. Rollout (F7): once any AM48 node is in the committee, a gov5 pin node is restarted only into the AM48
   binary. A pin persists L > V when a TC with hqc >= VAT arrives, and fails its next start; the AM48
   binary repairs it. Otherwise one validator at a time is enough. With 1-2 nodes upgraded, expect one
   timeout(c) per out-of-view QC (n42-26 comment 13).

### 2. Paths (rs today; gov5 / 26 to fill)

rs paths that can leave `L.view > V` today: Timeout with a bad signature whose QC is still adopted
(timeout.rs:716, :128; QC adopted, Err returned, no jump; e.g. at V 10, Timeout(12, HighQC 11) leaves
L 11), current-view Timeout HighQC > V (timeout.rs:736; == V is allowed by 1.1), proposal justify /
piggyback (proposal.rs:525/575; closed for justify by ruling A),
every TC entry (NewView timeout.rs:880, view cert :951, local TC :992: enters VAT(tc.view) only),
range pull (lock raised per block, view moved at `enter_after_pull`, service.rs:8201), restore
(persistence.rs:419-437), any QC entry on a failed journal write (lock raised before
`advance_to_view`). rs TC builder: max HighQC with no bound (quorum.rs:522/562).
gov5 (`gov5-qc-adoption-paths-c5b165d6.md`, main c5b165d6, by reading; lockedQC is the high QC, raised
only by UpdateLockedQC, round_state.go:212, never checked against V): reaches L >= V by own/received
PrepareQC (L == V by design, voting.go:252, proposal.go:906, allowed by 1.1); current-view Timeout
HighQC == or > V (timeout.go:264/367); future-window Timeout HighQC (timeout.go:589, until the f+1 join);
late Timeout / late NewView HighQC (lock-only raise, timeout.go:220, :883); current-view proposal justify
and piggybacked PrepareQC (proposal.go:333/338, closed by ruling A); TC formation/adoption (lock :=
tc.HighQC, then view := viewAfterTC; >= only if HighQC.view >= target; timeout.go:914/773, engine.go:2080).
Persistence: a lock > view can be saved unclamped and the next start fails with "corrupted consensus
state" (service.go:1956). Cannot: QC view jump, Decide, view report, CP1 start, block sync.
n42-26 (`n42-26-lock-view-paths-2a8dd908.md`, main 2a8dd908, by reading; Timeouts send locked_qc as
high_qc): CAN leave L > V: stale TC/NewView adoption (raised in place, no bound); a received or own TC
whose high_qc is above the target view; a proposal's piggybacked prepare_qc (no bound in engine or
AM36); a proposal's justify (closed by #162, rule A); restart: higher_lock(snapshot lock,
locked_qc.bin) with view = snapshot view, not compared. Snapshot validate refuses durable
locked_qc.view > view (== accepted), last_committed > locked, watermarks > view + 128; on refusal
production and own NewView are withheld until a save succeeds, and a start refuses the snapshot.
Common to all three: L == V from V's PrepareQC by design; every L > V case is a lock-only raise from a
Timeout, TC/NewView, piggybacked prepare_qc/high_tc, justify, range pull or restore; 2., 3. and 5. close
all of them. n42-26's snapshot refusal becomes unreachable (it stays as a guard).

Status: FINAL (n42-52, 2026-12-09), after the paper cross-check at source (section 9: AM48 conflicts
with nothing in the paper) and n42-52's rulings on draft 4's six open items. AM47 is reserved for another
amendment.

### 3. Safety: what does not change, and why skipping views cannot produce a second vote

Unchanged on all three: the vote rule (safe-to-vote `justify.view >= L.view` or extending L's block,
AM44 item 3; extends-justify; AM38 item 6 header range), the watermarks (`may_vote_in(v) = v >
last_voted_view`, `may_commit_vote_in`), the AM43 vote floor and E7a (`record_timeout` raises both
watermarks to v). None of them reads V or the way V was reached; AM48 changes only which view a node
sits in and when L is raised.
The proof needs five properties (design review). Which view a node sits in, and how it got there, is not
among them:
1. one vote per node, view and phase;
2. a vote in v is cast only while the node's view is v;
3. **a node's votes, both phases together, are cast in increasing view order, ACROSS RESTARTS**
   (1.5a, 1.5b);
4. the lock is durable before a CommitVote and never drops below it;
5. the lock-based vote rule, with justify.view < proposal.view.

The argument. Take CommitQC(v) for block B. Every QC(w) with w > v certifies a descendant of B, by
induction on w:
- QC(w) and CommitQC(v) intersect in at least one honest node h (n = 7: quorums of 5 intersect in at
  least 3 nodes).
- By property 3, h's CommitVote in v came before its vote in w.
- So h was locked at >= v when it voted in w (property 4).
- The proposal therefore extended the lock's block, or had a justify view in [v, w-1], which by
  induction descends from B.

Property 3 is where draft 2 was wrong. Draft 2 derived it from "views are entered upward only", which is
false across a restart that lands below a recorded vote: F1, a real violation today on a client that
restarts at a lagging snapshot view (2 Byzantine plus one honest crash with a failed snapshot write
gives two conflicting commits). 1.5a closes it with one comparison per phase. 1.5b closes it also for
Round-1 votes and Timeouts.

Further:
- No second vote in any view: per-phase watermarks are journalled before signing, and entering a view
  signs nothing.
- A skipped view w (V < w < T) is never voted in.
- Raising L only makes the vote rule stricter (it is monotone in L).
- The restore repair moves V up. The watermarks are restored as before and only rise.
- B+ (1.2) and objection 1 change only WHEN a node leaves V, never what it signs: the hold keeps the node
  in V (its votes there stay under property 2 and the watermarks), and a commit-domain q == V signs
  nothing. Property 2 is unchanged (N26:556).
Mixed fleets (pin binaries, mains without AM48, AM48 nodes): safety needs only that every honest node
applies the unchanged vote rule with its own L and watermarks, which all three versions do; quorum
intersection is unaffected. Cases: (i) an AM48 node and an old node receive the same out-of-view QC: the
AM48 node enters q+1, the old one raises L in place and stays — both refuse any justify below q, and the
old one later enters by TC or QC jump; liveness only. (ii) TC builders are unchanged (1.4), so old and AM48
builders emit the same TCs. (iii) A TC with HighQC > tc.view (from any builder): old receivers raise L in
place (today's behaviour), AM48 receivers enter max(VAT, hqc+1); no receiver rejects; on gossip and NewView
nothing changes for old nodes. (iv) A node restored with L > V: an old pin binary fails to start (gov5) or
restarts below its lock (26); an AM48 binary repairs it. (v) View report V14-1: release N only accepts, so
no AM48 node offers a TC an old requester would penalise; release N+1 offers only after every validator
runs N. (vi) One validator rolled at a time is safe; the only liveness gap between old and new nodes closes
on the next message that carries the QC (n42-26 comment 13).

### 3a. Effect on liveness

One new vote-side rule: 1.5a (CommitVote(v) refused after a Round-1 vote or a Timeout above v; Round-1
vote in v refused after any vote or Timeout at or above v). It only refuses votes, so it can cost
liveness only in a state that is already unsafe without it.
Otherwise none in text. Safe-to-vote stays `justify.view >= L.view` (or extends L's block, AM44 item 3); the
watermarks `may_vote_in` / `may_commit_vote_in`, the AM43 vote floor and E7a `record_timeout` do not
read L and entering a view signs nothing. What changes is liveness: no dead view where a node holds
L > V and cannot vote on any proposal of V (justify < L), and a node lands where the QC says.
B+ (N26:533-539): the delay is bounded by one view timer, and only while that node's own CommitVote(V)
or collector is pending — which without the attack would have produced a Decide anyway. It stops the
commit-suppression attack in which f members send a Timeout(V+1) or Proposal(V+1) carrying
PrepareQC(V) to jump a follower or the aggregator out of V before CommitQC(V) forms (N26:467-480): f
members cannot form the f+1 join, a TC or a CommitQC. The F3 hidden-QC case is unaffected: nodes that do
not hold PrepareQC(V) meet neither (i) nor (ii) and jump at once. A quorum-derived carrier (view_cert
reply, a view-report result at the V14-1 acceptance threshold) is never held.

### 4. Persisted state

L and V are journalled as today; L is never persisted above the persisted V (entry first, or one write).
A node restored into `L.view > V` or `C.view > V` from an old binary is repaired by 1.5b at start after
the QC re-verifies. No new field, no format change.

### 5. Mixed fleet

See section 3 (cases i-vi).

### 6. Vectors (proposed V-AM48; required by n42-52 for 1.2, 1.3, 1.5 and 1.6)

Rows `(V, L.view, source, q.view [, tc.view, rotate]) -> (V', L'.view, c')`, abstract views, no BLS:
q < V and q == V in place (from each source, incl. q == V from a Timeout); q > V from each source
(incl. a late Timeout and a rejected proposal's justify, ruling A) -> q+1; q == V carried by a
higher-view message, a Decide, a commit-QC pull -> V+1 (lower bound only); TC with HighQC < / == / >
tc.view under A22 with tenure 8, incl. hqc + 1 == VAT (tie: TC certificate, c kept) and hqc + 1 > VAT
(QC certificate, c reset); a stale TC (VAT <= V) with hqc == V -> in place, no view move, and with
hqc > V -> hqc+1 (F2); prepare-domain q == V on a Timeout(V+1), a view_cert reply -> CommitVote(V) first
if allowed and it can be released now, then V+1, and CommitVote(V) still accepted after leaving V
(SHOULD; F3);
commit-domain q == V (Decide, commit-QC pull, CP1 anchor) -> V+1, no CommitVote (objection 1);
B+ (N26:546-552): a Timeout(V+1) or Proposal(V+1) carrying prepare-domain QC(V) to (a) the aggregator
with an open collector and (b) a follower with a held CommitVote(V) -> stays in V; then its own timer or
the f+1 join -> V+1; a commit-domain QC(V), a TC, the view_cert reply or a view-report result at the
V14-1 acceptance threshold in the same state -> moves; the
F3 hidden-QC case (node without PrepareQC(V)) -> V+1 at once; an honest Proposal(V+1) is buffered and
replayed after Decide(V); an f+1 join that ends above its target by
1.2 -> no immediate timeout, c reset (F4); a failed entry write -> stay in V, L unchanged (F8);
1.5a / 5a' shared table (the vote-order table above; all three run it): (persisted view, lvv, lcvv, tv,
incoming message) -> signs / does not sign, including a Round-1 vote or Timeout at 16 then
PrepareQC(15) -> no CommitVote(15), and watermarks after a merge or restore never below either input;
1.5b: checkpoint 15 with a vote log at 16 -> restart at 16, c kept, AM46a restart arm; restore with L > V and with C > V (verified
QC -> max+1, c reset; unverifiable QC -> refuse (C: gov5 only after its precondition test); C.view <= V without commit-domain data -> starts, no
re-verification); a TC whose HighQC is > tc.view and in (tc.view, VAT) under A22 (builder keeps it;
receivers enter max).

### 7. Counting c, and view synchronisation with a local c

Standard today (AM33, MIXED_PRODUCTION_STANDARD.md ~:1040): "`c` increments on each local view timeout.
It resets to 0 on a commit QC (Decide) and on a QC-based view jump. A TC never resets it"; clarification
(b)/(b'): a weak-sync arrival times the target out at once, "which counts one timeout (`c += 1`)", and a
member holding >= f+1 Timeouts for its current view "times out v at once (`c += 1`)". So the standard
already counts a JOINED timeout; g is not stated next to the increment (pacemaker: g = min(f+1, 3)).
Clients (n42-52's reading, rs checked): gov5 +1 on the first Timeout it SENDS in a view (own expiry or
join); rs +1 on each `on_timeout` (own expiry, the f+1 join, b'), once per view — re-sends in a
timed-out view do not increment (timeout.rs:455), and an observer that sends nothing also counts
(:450); n42-26: already counts a joined timeout too (both f+1 joins go through on_timeout, timeout.rs:540,
:145 -> :275, tests am33b_*; n42-52's earlier reading was corrected by n42-26); only its AM42 announce
and the Profile-1 below-journal path do not count, as a re-send. Resets equal on all three.
Proposed single definition: "c += 1 once per view, when the node first times the view out, by its own
timer or by joining (f+1 Timeouts, AM33 b'); re-sends do not count; reset to 0 on a commit QC (Decide)
and on a QC-based view jump (including a TC entry won by its HighQC, 1.3/1.6); kept on a TC entry;
persisted; timeout(c) = min(base_eff * 2^floor(c/g), max_eff), g = min(f+1, 3)". This is the standard's
text made explicit and the behaviour of all three; the only c change is the 1.6 reset (all three). rs: the
observer branch is outside Profile 1 (members only). Liveness only; existing timeout(c) vectors pin the
value for a given c, a V-AM48 row set would pin the counting (own expiry, join, re-send, TC entry, QC
jump).

rs facts: c is local, +1 per local timeout, reset on a commit/Decide and on a QC jump, kept on a TC
entry; persisted (checkpoint and entry record, capped 128; the first timer after a restart is
base_eff). timeout(c) = min(base*2^floor(c/g), max_eff), g = min(f+1, 3); chain 94: 6/12/24/30 s.
A node that sees f+1 Timeouts for its view times out at once (AM33 b'); one that sees f+1 senders at
higher views enters the (f+1)-th highest (JC) and times out there; timed-out nodes re-send their
Timeout with high_tc every base_eff.

Bound after GST (delay Δ): let W be the highest view held by at least f+1 honest nodes. Within
base_eff + Δ every honest node has received their re-sent Timeouts and entered >= W; once f+1 honest
nodes time out a view, every honest node in it times out within Δ, so a TC forms within the
(f+1)-th SMALLEST honest timer + 2Δ, and every node enters the next view within Δ of the TC (NewView,
high_tc on Timeouts, view_cert/1). So differing c does not prevent synchronisation: a single node at
max_eff (30 s) while others are at base (6 s) is pulled by the others' Timeouts and does not hold the
view. It costs time only when fewer than f+1 honest nodes run short timers — the view then lasts up
to the (f+1)-th smallest honest timer, at most max_eff — and in AM46a's anchored margin m(c), which
differs per node with c (a node with high c arms later; harmless for the same reason).

Deriving c from shared state: "views since the last committed QC the node knows" is not usable as is
under A22 — a TC under rotate-on-timeout jumps to the next tenure window, so views since commit grow by
up to `tenure` per TC and would over-count by up to 8x. A derived form would be
`c = number of view windows entered by TC since the highest known commit QC`, i.e. roughly
`(V - commit_view) / tenure` on Profile 1; equal on all nodes that know the same commit QC, needing no
persistence, and converging after GST as Decides propagate. It is simpler to state but not to
implement identically (it moves the reset from "local commit" to "known commit QC" and changes the
counting unit); rs recommends keeping the local c and recording the bound above in the standard,
unless n42-52 wants timer equality after GST as a property, in which case the derived form above
should be specified with the tenure unit and vectors.

### 8. Acceptance (n42-52's conditions)

Each client: implementation with independent review and n42-52's sha; a test that restores a state written
by its PIN binary with L > V and shows the repair (the guard unreachable); the F1 tests: a Round-1 vote, a
Timeout, or both in view 16 with the persisted view at 15, then restart and PrepareQC(15) -> no
CommitVote(15), through the real restore path (1.5b) and on the engine alone (1.5a); the shared
vote-order table (sha256 a1138061…761b) passes; the B+ tests of section 6.
- rs: done on pin and main through the restore path (branches `test/f1-vote-order-{main,pin}`); the
  engine-alone test fails today and is kept `#[ignore]` until 1.5a lands. Acceptance cell on a mixed
  committee with an injector: a TC with HighQC > tc.view, a Timeout(V) with HighQC > V, and a node restored
  with L > V; pass = S1 clean, no double vote in any journal, every node ends with L <= V. Not for the
  cutover pins.

### 9. Relation to the paper

Source: n42-52's "Paper read at source" (P:68-88), from the eprint 2023/397 text
(`/data/n42-build/papers/hs2-flow.txt`; Figure 1 view protocol, Figure 2 pacemaker, section 4.2).

CONFORMS
- The vote rule: Fig. 1 (3), vote on the first valid proposal in v if its justify "is ranked no lower
  than the locked block" (P:74).
- Ruling A: justify may be any lower view, "a proposal in view v cannot include a lock ranked higher than
  a view v-1 certificate" (4.2; P:76).
- Timeout = `<wish, v+1>`: it signs the view only (P:79).
- E7a: on timer expiry the party "stops processing messages and voting for view v" (Fig. 2 (2); P:82).
- Commit on a double certificate in the same view (P:77).

NOT IN THE PAPER (ours, decided by our own safety argument, section 3)
- A certificate inside a Timeout/TC (the paper's TC carries none; P:80, P:86).
- A view jump on a single carried QC (Fig. 2 (3) advances only on a double certificate of v'-1 or on a
  TC; P:78).
- The invariant `L.view <= V` (P:75).
- The vote-order watermarks (1.5a, 5a').
- Restart rules (1.5b).
- A TC in every view, and timer advance outside epoch views: Fig. 2 forms a TC only at epoch views,
  v mod (t+1) = 0.

DIFFERENCE
- The paper sends vote2 to the leader of v+1, which carries the double certificate in its proposal; we
  aggregate CommitVotes into CommitQC(V) at the leader of V (P:77). B+ exists because of this: our
  aggregator and followers must stay in V until the commit round closes, which is the paper's
  "a single certificate never advances the view" restricted to the open commit round (P:78).

Note: AM48 conflicts with nothing in the paper (P:88). The one deviation the table records (leader wait
after a timeout entry, P:81) is liveness only and belongs to AM49, not AM48.

### 10. Implementation order

Per client (gov5, n42-26, rs), in this order:
1. 1.5a (done);
2. 1.2 / 1.3 adoption and entry journalling;
3. 1.5b restore (gov5: the C refusal only after its precondition test, 1.5b);
4. B+;
5. V14-1 step N (release N: accept, do not penalise).

Each step is its own sha with a reviewed range and the shared tables (the vote-order table, sha256
a1138061…761b, and the V-AM48 rows of section 6 as they are added). The acceptance cell with an injector
(section 8) runs after all three clients have 1.2-1.5. None of it is for the cutover pins.

### Rulings on draft 4's open items (n42-52, 2026-12-09)

1. B+ scope: YES, as n42-26 wrote it (conditional on (i)/(ii), until V is timed out). Applied in 1.2.
2. B+ carriers: single-sender carriers only; a view-report result at the V14-1 acceptance threshold moves
   the node, like view_cert. Applied in 1.2, 3a, 6.
3. Late CommitVotes(V) after leaving V: SHOULD for every client. Applied in 1.2.
4. Restart timer = AM46a restart arm; c kept on a watermark or entry-record restart view, reset only when
   L or C sets it. Applied in 1.5b, 1.6, 6.
5. "The CommitVote can be released now" replaces "holds q's block". Applied in 1.2, 6.
6. gov5 precondition test before any 1.5b C refusal; until then fall back to the persisted view and log.
   Applied in 1.5b.

## AM50: restore of a lock that cannot be checked (FINAL, 2026-12-09)

Source: `/data/n42-build/audit-notes/rulings/AM50-FINAL-unverifiable-lock-restore.md`, sha256
`a5fa0323db1efdea87fd799b790a24cd6ed31f412794aa85ad6b494b12a7f816` (text by n42-26, ruled by n42-52, checked by rs and
gov5). It amends AM48 FINAL 1.5b. Implementations cite this sha. The text, verbatim below its title:

Amends AM48 FINAL 1.5b (sha256 13651b86…8a86). Ruled by n42-52 on 2026-12-09 (option B); rs and gov5 to check.

1. Scope. At restart a persisted lock L that cannot be CHECKED from restored state: the validator set of L.view is not known or staged (next epoch, non-fixed membership), or, on native, a commit-domain QC whose signature is over a non-zero changes hash with a well-formed bitmap. This is distinct from a lock that is checked and FAILS.
1a. Note on item 1. Case 2 cannot arise where the commit domain signs a zero changes hash (gov5 H2-v4, interop_v4.go:131); such a client tests case 1 only and states case 2 not applicable. Any certificate cache must be bypassed by the marking in items 3 and 7a.
2. View. The node enters max(V, lvv, lcvv, tv, highest journalled entry view, L.view + 1), journalling the entry before anything else and signing nothing. Raising the view on local data is safe; it is the same target as the verified repair (q + 1).
3. Lock. The node KEEPS L as its lock for the vote rule (dropping it would loosen the rule). L is marked "unverified at restore": no adoption or gossip path treats it as a held or verified certificate (no "already verified" shortcut, no jump for other nodes on it). It is re-verified the first time its set becomes known; if that check FAILS, the node stops with an ERROR (corruption).
3a. Re-verification trigger. L is re-verified when an epoch is staged or entered so that the set lookup for its view is no longer unknown, or, on native, when the changes-hash cache fills from an imported proposal for L's block; the re-check is keyed on the same lookup as 1.5b.
4. Use. The node's own Timeout may carry L as high_qc (receivers verify). Its own proposals do not use L as justify until L is verified.
5. Signals. A WARN with the reason and a counter. Tests: each of the two cases in 1; "set becomes known later → verified → mark cleared"; "→ fails → stop".
6. Still refused at start: a bitmap that does not fit a KNOWN set; a failed signature under H2-v4 or gov5-legacy, where the set is always known.
7. Not reachable under fixed membership (Profile 1, chain 94): the set lookup never returns unknown; each client asserts that by test.
7a. Last committed QC C. An uncheckable C keeps AM48 1.5b as adopted: it does not set the view (the restart view is the max over V, lvv, lcvv, tv, entry view, and L per item 2), WARN. In addition, an uncheckable C is kept out of every adoption and gossip path until verified (never "already verified" or "held"), with the same marking as L. Asymmetry: L binds the vote rule, so the node must be at or above it (the invariant); C binds nothing the node signs, and a genuine C(c) implies a durable lock at c or above, so the view is already covered through L.
8. Rationale. AM48 exists for the invariant lock.view <= current view; option A (start below the lock) breaks it, option C (refuse) would stop an honest node on data it wrote itself in normal operation.
9. Applies to all three clients: rs open item a (native pin-written commit-domain lock above V refused at start) and gov5's 1.5b step take the same rule. Not for the cutover pins.

rs status: open item a and c in `docs/OPEN_ISSUES.md` (AM48 step 3 follow-ups) are implemented by this rule; not yet
implemented on main. Profile 1 / chain 94 never takes the path (item 7).

### AM50 amendment 1b (FINAL, 2026-12-09): case 2 made checkable from a local durable record

Source: `/data/n42-build/audit-notes/rulings/AM50-1b-FINAL-case2-checkable.md`, sha256
`c905a263d95851a17bdfc1ad890b830474d6b70745aa08a2aaa4cb01900d625f` (text by n42-26, ruled by n42-52; rs OK, gov5 n/a).
The text, verbatim below its title:

Amends AM50 FINAL (sha256 a5fa0323…f816), item 1 case 2. Requested by n42-52 (second review of n42-26 #170, N1 + LOW-B); rs and gov5 to check.

1b. At restore, before classifying L (and C), a node whose commit domain signs a non-zero changes hash fills the changes hash for L's block from a local durable record: the block journal, or the changes hash persisted beside L when L was adopted (the checkpoint or vote record). With it, L is CHECKABLE: it is verified, or it FAILS (item 6), like any other lock. Case 2 remains "cannot be checked" only when neither record supplies it; the marking (items 3, 3a, 4) then applies as written.
1b-i. Binding. The journal entry is used only if it is bound to L: the block hash recomputed from the journalled block equals L.block_hash, and the changes hash is derived from that block. A journal record that does not match is treated as "not in the journal", never as a failure of L. A changes hash persisted in the same record as L is bound to L by that record and is used as is.
1b-ii. Residual. Where neither record supplies it, the mark still applies and the node cannot accept carriers of L until its set or changes hash becomes known; such a node should fetch L's block by hash, after which re-verification trigger 3a fires. With more than f such nodes the halt risk remains; it is an operator matter (restore the block journal) and is recorded as open.
Reason: under item 1 as adopted, a case-2 mark removed the path by which a restarted node accepted a proposal justified by its own CommitQC over validator changes, and the changes-hash cache never fills for L's old block; the marked node then refused every proposal, Timeout and TC carrying L, and with more than f marked nodes a native chain halts permanently.
Not applicable where the commit domain signs a zero changes hash (gov5 H2-v4, note 1a). Not reachable under fixed membership (item 7).

Notes under 1b (n42-52, recorded here; the ruled text is unchanged):
1. The title says "block journal", but the body's rule governs: the block journal OR the changes hash persisted beside L.
2. On rs, fetching L's block by hash does not yield the changes hash (validator changes travel in the Proposal, not the
   block body). rs therefore persists the hash beside L, and 1b-ii does not arise on rs.

### AM50 amendment 1c (FINAL, 2026-12-09): FAIL only on authoritative inputs

Source: `/data/n42-build/audit-notes/rulings/AM50-1c-FINAL-authoritative-fail.md`, sha256
`d97cc5d8fd9418bae8b75da33b19efe28d23f0428a46719044595c39440ee309` (text by n42-26, ruled by n42-52; rs OK, gov5 checked).
The text, verbatim below its title:

Amends AM50 FINAL (sha256 a5fa0323…f816) item 6 and AM50 1b (c905a263…625f). Ruled in principle by n42-52 on 2026-12-09 (from n42-26 #170 Delta 2: HIGH-2, MEDIUM-3); rs and gov5 to check.

1c. A lock or commit certificate may be judged FAILED (start refused, corruption latch, durable marker) only when every input of the check is authoritative: (i) the validator set for its view is known exactly — fixed membership, or staged or derived from a committed change this node holds — not a set carried forward across an epoch boundary on the assumption that nothing changed; (ii) any changes hash comes from a verified Decide, is recomputed from the journalled block whose recomputed hash equals the certificate's block hash (1b-i), or was persisted in the same record as L — not taken from a proposal, a cache filled by gossip, or any unsigned field; (iii) the certificate bytes are the node's own durable record.
If any input is not authoritative, a mismatch (signature, bitmap width or size) is "cannot be checked": mark, no refusal, no marker, and re-check when the authoritative input arrives (3a). The durable marker is written only on an authoritative FAIL. Item 6 "a bitmap that does not fit a KNOWN set" reads "a bitmap that does not fit a set known exactly as in (i)".
Reason: with a durable marker a false FAIL is permanent; a Byzantine input (a forged-changes proposal for L's block) or a lagging one (a set carried forward past an uncommitted-here change) must not turn into a permanent stop of an honest node. Not reachable under fixed membership (item 7).

rs note: rs writes no durable failure marker today (an authoritative FAIL refuses the start). On native, rs takes the
changes hash only from the record that holds L ((ii), same record); anything else is "cannot be checked".
