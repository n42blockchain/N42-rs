# Profile-1 includability (pre-vote block check)

**Status: DRAFT r4, rule content FINAL (n42-90, 2026-12-01); round 2, round 3 and round 4 rulings folded in.** The criterion, the
parent-only balance, the sender-code rule, the authority rule, the calldata floor and the executed-vote gate
(`vote_gate_executed`) are ruled by n42-90 after gov5's soundness analysis and n42-26's reproduction of gov5's five
shapes. Round 2 (n42-90): O1 refuse; F3 pinned to EIP-7702's bounds; no-wrap arithmetic; the outcome binds and the
order is informative (section 3.3); the header/body binding stage H with its ids (section 3.2); `rewards_body`;
`body_verifiers`. Round 3 (n42-90): slot 5 of the block wire list MUST be absent on P1, an explicit empty
encoding included (id `body_zkproof`, gov5's name, kept so the clients agree on one; section 3.2 "Slot 5"); the
22,858-transaction vector
is committed as a template the harness expands.
Still a draft: the rollout vehicle (section 15). Every client pin implements a different rule today (section 10);
this blocks the testnet launch until all three move together.

Base: n42-rs main `62b7df3b3` (round 1, branch `docs/p1-includability-draft`, merged as `7bc2caf0c`); round 2 on
branch `docs/p1-includability-r2` (merged as main `8dc6fa2d4`); round 3 on the same branch (merged as main
`fb9b7d70e`); round 3.1 on `docs/p1-includability-r3-1`; round 4 on `docs/p1-includability-r4b` (merged as main `eb88389d2`); round 5 on `docs/p1-includability-r5`. Pins (rounds 2 and 3): gov5 `9d2c521a` for today's
behaviour, n42-26 `1e35881`; gov5's fixes are cited at their branch heads (review log; the final rule at
`a3e8882a`). All read with `git show <sha>:<path>`, never the checkout's HEAD; rs at the branch's base. Clients: gov5 (Go), n42-26 and n42-rs
(Rust). Supersedes, for Profile 1, the includability list of `docs/PHASE_D_DEFERRED_EXECUTION.md` sections 2
and 4 and the rule list in `crates/n42/engine-types/src/includability.rs`'s module docs.

Round 4 (owner rulings): the vote/import split (section 2.1, normative); at import only the outcome binds, no id;
every vector carries its expected import outcome. Round 5 (coordinator ruling): a balance credit saturates at 2^256 − 1 in all three clients (section 2.2, normative).

Vectors: `crates/n42/engine-types/testdata/p1_includability_vectors.json`, schema
`n42-p1-includability-vectors-5`, 171 vectors (38 accept, 133 refuse), sha256
`1579105f5eb766b2b1b048e33cbddaeb7be6e25570d10b793df165824440fdcc`, 3,239,386 bytes (section 16).

Review log:
- n42-90 rulings 2026-12-01, in three steps: provisional (criterion, parent-only balance, code, authorities,
  routes list, builder, pool hygiene, failure handling); final after gov5's soundness analysis (drop
  "provisional"; the calldata floor as its own stateless rule; gov5's five must-refuse shapes); the backstop
  ruled normative (`vote_gate_executed`).
- gov5's soundness analysis: no other route on Profile 1 debits an account or bumps a nonce mid-block (section 6).
  Five shapes break "passes ⇒ importable" at gov5's pin (section 9.1); each is a vector here.
- n42-26: reproduced all five shapes at its pin and traced the exit (section 11); measured the cost of the
  executed-vote gate as at most one QC hop per block (section 12).
- Round 2 (n42-90, 2026-12-01): O1 refuse; F3 pinned; no-wrap arithmetic; F1/F2 closed here (section 9.4).
  gov5 ran the 74 schema-1 vectors at its pin (53 match; the final rule closes 17 of the 21 others; commits: sha pending from gov5) and fuzzed its
  check: 200k adversarial blocks at the pin gave 4,512 pass-then-fail, all in known classes, and 1M under the
  final rule gave none; the fuzz found the two binding gaps (`tx_root`, the rewards) that stage H closes. The
  outcome binds, the order is informative (gov5 keeps its order); `body_verifiers`, `rewards_body`.
- Round 3 (n42-90, 2026-12-01): slot 5 ruled (option (b), absent-only, id `body_zkproof`); the large vector parametric; n42-26's
  column corrected by n42-26 at `1e35881` and re-verified here. gov5 commits (all N42-gov5, as gov5 gives them):
  - executed-vote gate: main `23d5c22a4d440bd6dc4b01a4bfd7c976eafe3362` (production commit `e5ae937c`, tests
    `714defda` and `eb5df11f`);
  - final rule: branch `fix/p1-includability-final-rule` head `a3e8882a9a8e7eb646e3fc50cebf879553ea6ecc`, not on
    main (supersedes `9b537ccf`; adds the 128-bit fee bound at vote, import, builder and pool). It carries the slot-5 rule (`56d590e6`, test `bca5fd84`: `checkProfile1BodyZkProof` refuses a present
    fifth slot, `0x80` included, by presence not length, one function for the vote's binding stage and for
    import's `ValidateBody`) and merges main `23d5c22a` as `64ded371`; the binding stage runs before the
    applied-block branch;
  - schema-1 vectors: branch `test/p1-includability-vectors` `03fee42d`, 74/74 by id;
  - schema-2 (round 2) vectors: 131/131 at final-rule head `a3e8882a`, harness branch
    `test/p1-includability-vectors-r2` `d255fe29` (`docs/P1_INCLUDABILITY_R2_RESULTS.md`), empty discrepancy table;
  - schema-3 (round 3) vectors: 163/163 at final-rule head `a3e8882a`, no harness exceptions; the 22,858-transaction
    template expands with gov5's signer to exactly 2,628,862 bytes and the voted hash. Harness branch
    `test/p1-includability-vectors-r3` `c209a940` (`docs/P1_INCLUDABILITY_R3_RESULTS.md`). Round 3.1's six new
    vectors are not in that run;
  - fuzz: branch `test/p1-includability-soundness` `e7aab4d6d6979f1fe46d689f07948b684f14414c`
    (`docs/P1_INCLUDABILITY_COMPLETENESS.md`, 36 rows): 5,000 property seeds, 0 unsound and 0 inexact; 1.5M+
    differential and header/body blocks, 0 violations; 2,039/2,039 parentBeaconRoot mutations refused at vote and
    import. The round-2 figures above (200k / 4,512, 1M) were reported without a commit: sha pending from gov5.

---

## 1. Criterion (normative)

> **The pre-vote rule accepts a block only if nothing in it other than a sender's own transactions can change that
> sender's nonce or lower its balance.**

Every condition below either follows from this criterion (the per-sender ledger is then exact: nonces run on from
the parent's, the worst case is paid from the parent's balance), or is a condition execution itself checks on the
transaction alone. AM19 (`docs/MIXED_PRODUCTION_STANDARD.md:855-863`) states the obligation the criterion serves:

> "A block that passes the check MUST be importable; a case where it is not is a bug to be fixed, never a rule."

## 2. Scope and terms

- **Profile 1 (P1):** a chain whose genesis is a Profile-1 genesis (`reth_chainspec::qmdb::is_profile1`):
  chain id 1144 in the reference genesis, every fork through Osaka at 0 plus gov5's Amsterdam execution set
  (`amsterdamTime: 0`; evm2 `SpecId::AMSTERDAM`, EIP-2780 / 7623 / 7976 / 7954 / 8037 / 8038 / 7981), deferred
  execution depth 1, gas limit fixed at 480,000,000 (AM22), no `altSigTx` (P1 refuses the key), no blob
  transactions (D4).
- **The check:** the function of (parent post-state, header, transaction list) this document defines. It reads the
  parent post-state only (the state the block's first transaction runs on), never an intermediate state.
- **Sender:** the address a transaction's signature recovers to. **Authority:** the address an EIP-7702
  authorization tuple's signature recovers to.
- **Parent state:** the post-state of the block's parent, as this node executed it (deferred execution: the
  header carries the parent's execution fields, which the vote gate also checks, AM19).

### 2.1 Vote and import (normative)

The includability rules proper are **vote rules only**: they decide whether a member sends its Round-1 vote, and
nothing else. They are exactly these five:

1. an unprotected legacy transaction (no chain id) under `chain_id`;
2. `block_gas`, by the transactions' declared gas limits;
3. `authority_is_sender`;
4. `sender_code`;
5. parent-balance solvency (`balance`, section 4).

**Import** is decided by exactly the following, and nothing else may be added to it:

- the binding stage (stage H, section 3.2);
- the decode and width rules (`tx_decode`, section 3.2 "Integer widths");
- the transaction type (`tx_type`);
- slot 5 absent and verifiers empty (`body_zkproof`, `body_verifiers`);
- the rewards rule (`rewards_root`, `rewards_body`);
- the deferred-field comparison (`deferred_fields`);
- execution validity under P1 semantics (the block executes on its parent's post-state under the EVM's own rules:
  a wrong chain id, a bad signature, the transaction's own fields, the nonce and code of the sender as the block
  has left them, the running balance, the block's actual gas).

A block the vote refuses under one of the five rules may therefore import, and every honest client MUST give a
certified block the same import verdict. At import **only the outcome binds** (accept or refuse); there is no import
id, and a refusal at import is reported however the client reports it. The vote keeps its ids and id sets
(section 3.3). The vectors carry both: `expected` is the vote outcome, `import` the import outcome (section 16).
Eleven vectors are refused by the vote and imported: `refuse_legacy_without_chain_id`,
`refuse_block_gas_over_by_one`, `refuse_three_170m_transfers`, `refuse_sender_then_authority`,
`refuse_sender_then_authority_next_nonce`, `refuse_self_sponsored_authorization_alone`, `refuse_delegated_sender`,
`refuse_delegated_sender_second`, `refuse_balance_two_transactions_one_wei_short`, `refuse_fund_then_spend_partial`,
`refuse_balance_sum_overflow`. The other 122 refuse vectors are refused at import too; every accept vector imports.

### 2.2 Balance credits saturate (normative, round 5)

A credit to an account's balance that would pass 2^256 − 1 **saturates**: the balance becomes 2^256 − 1, the excess
is dropped, and the block is valid. This applies to every credit, not only the two below: a value transfer, a
reward (withdrawal) credit, a self-destruct beneficiary, a coinbase fee credit and any other. Wrapping (modular
arithmetic) is not permitted: the two arithmetics give different state roots, so a client that wraps splits from one
that saturates. Vectors (synthetic parent states whose balances sum past 2^256 − 1, which no real issuance
reaches): `accept_transfer_to_max_balance` (1 wei to a recipient holding 2^256 − 1) and `accept_reward_to_max_balance`
(the P1 reward credit to a coinbase holding 2^256 − 1), both vote accept and import accept, each with
`expectedPostStateRoot`, the QMDB root of the whole post-state as a fresh forest of the allocation:
transfer `0xa41e7cb6d488de49532860192ed1d2b1591a8ce7155c3b10eac871ade592f3d7`, reward
`0xee358ccc911bd456207300929bb105d5bbfe9d528bf12121e45820255d10cc4f`. (The wrapped credit would give
`0x0ab2c4af…a905` and `0x40a319ec…4833`.)

Today: rs saturates (evm2's `State::transfer` and `create_account`, upstream #1096) and its harness
(`crates/n42/engine-types/src/p1_saturation_vectors.rs`) asserts import, the balance and the root; n42-26 saturates
(evm2). gov5 **wraps** today (holiman `uint256` `Add` at `state_object.go:570-572` and `adapter.go:818-819`, reached
from `intra_block_state.go:979` and `:1118`) and moves to saturation in its next pin.

## 3. The rule (normative)

### 3.1 The vote gate: `vote_gate_executed`

On Profile 1 a member MUST send its Round-1 vote for a block only when **both**:

1. the block passes the includability check of section 3.2 against its parent's post-state, and
2. **this node has itself executed the block successfully** (its own execution, not a result received from the
   leader; AM19's "own import").

A refusal by the gate is reported as `vote_gate_executed` when the check passed but the execution failed; a
failed check is reported by its own id. The CommitVote stays gated on the node's own import (A13), as today.

The gate stays until an explicit later decision. **A complete check alone does NOT remove it**: the check is a
model of execution, and an execution difference between clients (or between the check and its own client's
executor) can still produce a block that passes and fails. The gate makes such a block unable to gather a
PrepareQC from honest members, so the failure costs one view, not the chain (section 11). A defined recovery from a
locked unexecutable block is a v1.5 item (section 13).

The shared V6 fixture's `round1_gate` prose ("check + parent import") predates the gate; its reading under
`vote_gate_executed` is recorded in `crates/n42/h2-consensus/testdata/profile1/gov5/V6/README.md` (below the
Verdicts table), which supersedes the fixture's prose. The fixture's bytes are unchanged.

#### 3.1.1 The leader's own block

The leader casts its Round-1 vote for its own proposal without receiving it, so "executed" has to say which
execution counts:

1. The block MUST pass the check of section 3.2 (the builder obligation, section 14.1 item 4 and property test
   A). A leader that finds its own block failing the check MUST NOT propose it.
2. **The build is the leader's execution.** The leader's self-vote MAY rest on the execution its builder ran to
   assemble the block: every transaction in the block was executed by this node, in block order, on the parent's
   post-state, by the same executor and rules the import uses, and the block contains no transaction the build
   did not execute successfully. Sealing changes only the extra data (view, QC, seal), which execution does not
   read; the coinbase, timestamp and every other field execution reads are the build's.
3. A build that did not cover the whole block (an aborted, partial or replaced build; an execution result with
   fewer receipts than the block has transactions) is not an execution, and the leader MUST NOT self-vote on it.
4. The CommitVote stays gated on the leader's own import of the sealed block (A13), as for every member: it
   casts the CommitVote only on a VALID import. That import MAY take the result of the build (item 2); a second
   execution is not asked (AM53).

rs today: the leader builds through `getPayload` (the build executes every transaction it includes), seals, and
emits `ConsensusEvent::BlockReady` (`crates/n42/h2-node/src/service.rs:5112`); `on_block_ready` casts the
self-vote at once (`crates/n42/h2-consensus/src/protocol/proposal.rs:208-247`), and the sealed block's import is
started after the proposal (`spawn_import_own_block`, `crates/n42/h2-execution/src/driver.rs:1940-1975`). The
leader's CommitVote waits for that import (`held_leader_commit`, `proposal.rs:884-891`). rs does not run the check
over its own block before proposing it (section 14.1 item 4). gov5 and n42-26: to be confirmed.

### 3.2 The check: ids and conditions

A block is includable iff no condition below fires. Each condition has one check id. Numbers are those of
Profile 1 (section 2). The check reads the block as received: the header, the parent's header fields, hash,
committee link and executed fields (this node's own execution of the parent, depth 1), and the body
`[header, transactions, verifiers, rewards]` (gov5's `blockRLP`, `common/block/block.go:171-178` at gov5
`9d2c521a`).

**Stage H: the header, and its binding to the body** (once per block, before stage 0)

The votes are on the header hash. A check of a body the header does not commit to checks nothing: a Byzantine
leader shows followers a passing body under a header that commits to another (gov5's fuzz, `test/p1-includability-soundness` `e7aab4d6`). So stage H is part of
the rule, and it is open-ended: **every header field that commits to body content, or that import recomputes,
has an id here or an argument below.**

| Id | Refused when |
|---|---|
| `block_size` | the block's wire RLP `[header, txs, verifiers, rewards(, slot 5)]` is longer than `maxBlockBytes` (B15, 64 MiB on P1). Section 9.6 shows gas bounds an honest block to ~7.5 MB |
| `payload_header` | the header the body arrives with does not hash to the block hash the proposal names (the header rebuilt from all payload fields, rs `convert_body_to_block`, `engine_validator.rs:226-228`) |
| `header_form` | the header alone breaks a profile-1 rule: B1 extra data (`"N42H" ‖ view ‖ QC ‖ 96-byte seal`, at most 4,096 bytes), B3 (difficulty 0, nonce 0, mixHash 0, ommersHash exactly zero), A23 (gasLimit 480,000,000), B5/B6/B8 presence (parentBeaconRoot, withdrawalsRoot, requestsHash), B9 (blobGasUsed 0 and excessBlobGas 0, both present), B10 (slotNumber = number), B11 (mobileRegistryRoot present), B12 (element 22, the access-list hash, absent) |
| `header_link` | against the parent header: parentHash, number = parent + 1, B4 (on the slot grid and at least one interval after the parent), B14 (baseFee = EIP-1559 from the parent's gasUsed as written) |
| `committee_evidence` | parentBeaconRoot is not the committee link of the parent's evidence (B5) |
| `deferred_fields` | stateRoot, receiptsRoot, logsBloom, gasUsed or requestsHash differ from this node's execution of the parent (depth 1; requestsHash is deferred on P1, AM25: header N carries block N−1's), or gasUsed > the parent's gasLimit (B13) |
| `tx_root` | transactionsRoot is not the ordered trie root of the body's transactions as received (their EIP-2718 bytes, whatever they decode to) |
| `rewards_root` | withdrawalsRoot is not the rewards commitment (B6: `keccak256(concat(rlp([address, amount])))`, `keccak256("")` when empty, one spelling) of **the rewards the block pays**, derived from the header (below) |
| `rewards_body` | the body's rewards list is not exactly that derived list (same entries, same order) |
| `body_verifiers` | the body's verifiers list is not empty. No header field binds it; gov5's import parses each entry as a BLS key, nothing else reads it; on P1 it MUST be empty |
| `body_zkproof` | the block wire list has a fifth element (the "fifth slot", gov5's `ZkProof`), whatever it holds, an explicit empty string (`0x80`) included: presence, not length ("Slot 5" below). The id keeps gov5's name |

**The reward derivation (normative).** For a block with coinbase `C` (header `beneficiary`) on a genesis with
`devBlockReward` `R` and `devFaucetAddress` `F`: the list is empty when `R = 0`; otherwise `[(C, R)]`, followed by
`(F, R)` when `F` is set and non-zero. Amounts in wei (whole gwei within u64 by the genesis rules, AM12); paid
after the transactions as EIP-4895 withdrawals (index = position, validator index 0). `rewards_root` and
`rewards_body` are **import rules as well as vote rules**: a block whose header commits to another list, or whose
body carries another list, is invalid at import too. The three clients MUST compute identical lists: rs
`HotStuffGenesisConfig::block_rewards` (`crates/n42/qmdb-reth/src/hotstuff.rs:216-226`; today used only by the
builder, `crates/n42/h2-node/examples/h2_validator.rs:870`; since main `a672cb063` also by the import,
`hotstuff_consensus.rs:307`), gov5 `Finalize` / `Profile1HeaderRewards`
(to be cross-checked by gov5), n42-26 (none at `1e35881`: the decode compares body and root only, F5; fix in
progress). rs's import derives the list since main `a672cb063` (F5 fixed; test
`profile1_requests::import_refuses_wrong_rewards`).

**Not part of the block: the withdrawal index and validator index.** The rewards travel to the execution layer as
EIP-4895 withdrawals; n42-26 additionally requires, on an Engine API payload, withdrawal index = position and
validator index = 0, and rs ignores both fields. Neither is on gov5's wire (a reward is `[address, amount]`) nor
under the block hash (withdrawalsRoot is the rewards commitment of B6, not the EIP-4895 trie), so they are not part
of the block and no id checks them; a client's Engine API conversion fills them.

Arguments for the header fields without an id:
- **Seal and coinbase (B2, B3's coinbase).** They need the proposer schedule, not the body; every client verifies
  both before it votes (rs `HeaderRules::check_header` with the schedule, `crates/n42/h2-consensus/src/header_rules.rs:282-295`).
  The vectors carry a zero seal and do not exercise it.
- **mobileRegistryRoot's value (B11, AM12).** The proposer's statement, covered by the seal and the QC, not
  re-derived by followers; only its presence is a rule (`header_form`).
- **AM39** binds the genesis extraData to the config digest; it is a genesis rule, not a block rule. A block's
  extra data is B1 (`header_form`).
- **Element 22 (BAL hash).** Absent on P1 (`header_form`, B12); gov5 refuses it at vote and import
  (`internal/consensus/hotstuff/header_profile.go:460-461`, `ErrProfile1Element22`).
- **The 0x80 gap.** An absent optional header field that precedes a present one is RLP's empty string. "Absent"
  in the vectors means that encoding; a field that cannot be absent on the wire (for example excessBlobGas before
  a present parentBeaconRoot) has no absent vector.

**Slot 5 (normative, ruled by n42-90 in round 3).** On P1 the block wire list has exactly four elements: the
fifth slot MUST be absent, and a fifth element is refused at vote and at import (`body_zkproof`), an explicit empty
encoding (`0x80`) included, so the body bytes are unique. A block access list on P1 is a v1.5 profile item. Background: gov5's `blockRLP` has an optional fifth element `ZkProof`
(`common/block/block.go:177`, `rlp:"optional"`), which nothing in `internal/` reads and no header field binds;
in gov5's RLP an absent element and an explicit `0x80` both decode to an empty proof under the same block hash, so
body bytes are not unique. rs reads any fifth element as the EIP-7928 block access list
(`crates/n42/h2-consensus/src/block_body.rs:309-313`) and writes one whenever the payload is V4
(`encode_block_rlp_raw`, `block_body.rs:120-122`; callers `crates/n42/engine-types/src/engine_validator.rs:1173-1182`,
`crates/n42/h2-node/src/service.rs:1295-1304`). **On P1 rs never writes it**: reth's Amsterdam is unscheduled on a
profile-1 genesis (`crates/chainspec/src/spec.rs:1036-1039`), so the builder's access-list recorder is off
(`crates/n42/engine-types/src/payload.rs:1438`, `:1533-1535`), the built payload has no access list and is not
V4, and `bal` is `None`: slot 5 is absent on every rs-built P1 block. n42-26 builds four elements
(`crates/n42-network/src/gov5_block.rs:840-889` at `1e35881`) and accepts and ignores a fifth byte string
(`:1041-1043`). Two options were weighed:
- (a), not taken: slot 5 on P1 is the access list, bound by a new id `body_bal`: `keccak256(rlp(bal)) == header.blockAccessListHash`
  (which then needs element 22 on P1, against B12 today);
- (b), the rule: slot 5 MUST be absent on P1, as above.
No client writes slot 5 on P1 today, so (b) costs no client a format change. Vectors: `refuse_body_zkproof` (a
4-byte fifth element) and `refuse_body_zkproof_explicit_empty` (a fifth element `0x80`). gov5: `checkProfile1BodyZkProof`
on `fix/p1-includability-final-rule` (`56d590e6`, test `bca5fd84`; head `a3e8882a`).

**Stage 0: the envelope** (per transaction, block order)

| Id | Refused when |
|---|---|
| `tx_decode` | the transaction's bytes are not exactly one EIP-2718 envelope of a known type (trailing bytes, bad RLP, non-canonical RLP: leading zeros, a wrapped single byte, a long form under 56 bytes), or an integer field is wider than its width below (the fee fields at most 128 bits, ruled round 3) |
| `tx_type` | its type is not 0, 1, 2 or 4: type 3 (blob; D4) and 0x50 (Ed25519; not in P1) are refused, and so is any other. A type byte no client decodes (and 0x50, which gov5 cannot decode) MAY be reported as `tx_decode` or `tx_type` |
| `chain_id` | it carries a chain id other than the chain's, **or none** (pre-EIP-155 legacy: ruled O1, refused) |
| `signature` | the sender does not recover: r or s zero or ≥ n, s > n/2 (EIP-2), y-parity not 0/1 (which a decoder holding the parity as a bool refuses as `tx_decode`: either id), or ecrecover fails |

**Integer widths (normative, round 3).** Every client decodes each field at exactly this width; a value that fits
decodes (and may be refused by a later id), one more is `tx_decode`. Each pair is a vector (`width_*_max` /
`width_*_over`; the exact-width byte fields have an `_exact` / `_over` pair). Columns and the sha each is read at:
rs at main `fb9b7d70e` (alloy: alloy-consensus 2.5.0, alloy-eip7702 0.6.4, alloy-rlp 0.3.17; unqualified lines are
in alloy-consensus `transaction/eip1559.rs` and alloy-eip7702 `auth_list.rs`); gov5 at its pin `9d2c521a` (today's
behaviour: its own RLP, `common/transaction/ethereum_rlp.go:12-152`, authorizations `setcode_tx.go:94-105`) and at
the final-rule head `a3e8882a` (the fix: the same decoder plus `CheckProfile1FeeWidth`,
`internal/profile1_tx.go:77`, run first at vote, import, builder and pool, reported as `tx_decode`); n42-26 at its
pin `1e35881` (alloy-consensus 2.6.1, alloy-eip7702 0.6.4, alloy-rlp 0.3.17; `N42TxEnvelope::decode_2718_exact`,
`el/deferred.rs:273`).

| Field | Rule | rs `fb9b7d70e` (alloy) | gov5 pin `9d2c521a` | gov5 fix `a3e8882a` | n42-26 `1e35881` | Vectors (max → id, over → `tx_decode`) |
|---|---|---|---|---|---|---|
| nonce | 64 | `u64` (`eip1559.rs:22`) | `uint64` | as pin | `u64` | `width_nonce_max` → `nonce_max` |
| gasLimit | 64 | `u64` (`:32`) | `uint64` | as pin | `u64` | `width_gas_max` → `block_gas` |
| chainId (typed) | 64 | `ChainId` = `u64` (`:19`) | `*uint256.Int` (256): **id-only split** | as pin | `u64` | `width_chain_id_max` → `chain_id`; over: {`tx_decode`, `chain_id`, `signature`} |
| legacy v (EIP-155 chain id) | v ∈ {27, 28} or 35 + 2·chainId + parity, chainId < 2^64 | `u128`, `from_eip155_value` (`legacy.rs:200-205`, `:423-435`) | `*uint256.Int` (256): **id-only split** | as pin | as rs | `width_legacy_v_chain_id_max` → `chain_id`; `width_legacy_v_chain_id_over`: {`tx_decode`, `chain_id`, `signature`} |
| value | 256 | `U256` (`:61`) | `*uint256.Int` | as pin | `U256` | `width_value_max` → `balance` (over is 33 bytes) |
| maxPriorityFeePerGas | **128** | `u128` (`:52`) | `*uint256.Int` (256): **split (F9)** | 128 (`CheckProfile1FeeWidth`) | `u128` | `width_tip_max` → `balance` |
| maxFeePerGas | **128** | `u128` (`:43`) | 256: **split (F9)** | 128 | `u128` | `width_fee_max` → `balance`; also `refuse_tx_decode_fee_wider_than_128_bits`, `refuse_tx_decode_fee_near_2_256_over_gas` |
| gasPrice (types 0, 1) | **128** | `u128` (`legacy.rs:45`, `eip2930.rs:31`) | 256: **split (F9)** | 128 | `u128` | `width_gas_price_max` → `balance` |
| maxFeePerBlobGas | **128** | `u128` (`eip4844.rs:796`) | 256: **id-only** (type 3 is refused anyway) | as pin (not in `CheckProfile1FeeWidth`) | `u128` | `width_blob_fee_max` → `tx_type`; `width_blob_fee_over`: {`tx_decode`, `tx_type`} |
| access-list address | exactly 20 bytes | `Address` | `[20]byte` | as pin | `Address` | `width_access_list_exact` (accept), `width_access_list_address_over` |
| access-list storage key | exactly 32 bytes | `B256` | `[32]byte` | as pin | `B256` | `width_access_list_key_over` |
| tx yParity (typed) | {0, 1} | `bool` | 256, then checked | as pin | `bool` | `refuse_signature_y_parity_2`: {`tx_decode`, `signature`} |
| tx r, s | 256 | `U256` | `*uint256.Int` | as pin | `U256` | `width_tx_r_max`, `width_tx_s_max` → `signature`; `width_tx_r_over`, `width_tx_s_over` |
| authorization chainId | 256 | `U256` (`auth_list.rs:64`) | `uint256.Int` | as pin | `U256` | `width_auth_chain_id_max` → accept (tuple skipped) |
| authorization address | exactly 20 bytes | `Address` (`:66`) | `[20]byte` | as pin | `Address` | `width_auth_address_over` |
| authorization nonce | 64 | `u64` (`:69`) | `uint64` | as pin | `u64` | `width_auth_nonce_max` → accept (tuple skipped) |
| authorization yParity | 8 | `U8` (`:130`) | `uint8` (`setcode_tx.go:102`) | as pin | `U8` | `width_auth_y_parity_max` → accept (tuple skipped) |
| authorization r, s | 256 | `U256` (`:132-134`) | `uint256.Int` | as pin | `U256` | `width_auth_r_max`, `width_auth_s_max` → accept (tuple skipped) |

RLP canonicality is the same in all three (leading zeros, a wrapped single byte, a long form under 56 bytes and
trailing bytes are refused; gov5's audit against rs's `Cargo.lock`, re-checked here). Splits: **F9** (fees, the
only accept/refuse split, gov5 fixed it at `a3e8882a`, at vote, import, builder and pool) and **F10** (id-only:
a typed chainId of 2^64 or more, or a legacy v alloy cannot read, decodes in gov5 and is refused as `chain_id` or
`signature`; a blob fee of 2^128 or more as `tx_type`). Ruled round 3: for F10 either id is accepted (the sets
above; a typed yParity above 1 is {`tx_decode`, `signature`} as in round 2). The header's number and baseFee are
wider in gov5 than in alloy, but `header_link` pins them (parent + 1, and the base-fee rule), so no header value
reaches the difference.

**Stage 1: the transaction alone** (per transaction, block order)

| Id | Refused when |
|---|---|
| `priority_fee_above_fee_cap` | `maxPriorityFeePerGas > maxFeePerGas` (types 2 and 4) |
| `fee_cap_below_base_fee` | `maxFeePerGas` (the gas price for types 0 and 1) `< baseFeePerGas` of the block |
| `empty_authorization_list` | a type-4 transaction with no authorization tuple |
| `initcode_size` | a creation whose initcode is longer than 131,072 bytes (EIP-7954, Amsterdam) |
| `nonce_max` | the transaction's nonce is 2^64 − 1 (EIP-2681) |
| `intrinsic_gas` | `gasLimit < intrinsic`: EIP-2780's base (12,000; +3,000 to another account; +6,000 with value; creation +12,000 per EIP-8038), calldata 4/16 per byte, EIP-3860 initcode words, access list per EIP-8038 + EIP-7981 (2,900 + 20·64 per address, 2,000 + 32·64 per key), 7,816 per authorization |
| `floor_gas` | `gasLimit < floor`: the EIP-7623 calldata floor as EIP-7976 sets it on P1 (EIP-2780 base + 64 per calldata byte and access-list byte) |
| `execution_gas_cap` | `max(intrinsic, floor) > 2^24` (EIP-8037: the regular-gas cap binds the intrinsic and floor gas) |

**Stage 2 and 3: the block, without state**

| Id | Refused when |
|---|---|
| `block_gas` | `Σ gasLimit` over the block's transactions `> header.gasLimit`. No per-transaction cap beyond this on P1: EIP-8037's total cap is 2^32 − 1 > 480,000,000, so three 170M transfers are refused here and not earlier |
| `authority_is_sender` | an authorization tuple of any type-4 transaction in the block recovers to an authority that is also the sender of any transaction in the block, in either order, **including the transaction's own sender** (self-sponsored). Recovery is attempted whatever the tuple's chain id or nonce. **A tuple "recovers" iff y-parity ∈ {0, 1}, 0 < r < n, 0 < s ≤ n/2 and ecrecover succeeds** (EIP-7702's bounds; F3, ruled). A tuple that does not recover is ignored, because execution skips it too: so a block whose only offending tuple is high-s (or r = 0, or y-parity 2) is **accepted**, although plain ECDSA would recover the high-s tuple to a sender (`accept_high_s_authorization_of_a_sender`) |

**Stage 4: the parent state, per transaction in block order**

| Id | Refused when |
|---|---|
| `sender_code` | the sender's parent-state code is non-empty, **including an EIP-7702 delegation designator** (`0xef0100 ‖ address`). Checked at the sender's first transaction |
| `nonce` | the transaction's nonce is not the sender's expected nonce: the parent nonce for its first transaction, the previous one's + 1 after that (gaps, repeats, too low) |

**Stage 5: the parent state, per sender**

| Id | Refused when |
|---|---|
| `balance` | `Σ (gasLimit · maxFeePerGas + value + blobGas · maxFeePerBlobGas)` over the sender's transactions `>` the sender's **parent** balance. No credit from the block (section 4). Absent account: balance 0, nonce 0, no code. **Computed without wrap** (unbounded, or checked 256-bit arithmetic): a product or sum past 2^256 − 1 refuses under `balance`, whatever the balance. A fee field wider than 128 bits is refused earlier, at `tx_decode` (every client's decoder holds fees in 128 bits), so one transaction's `gasLimit · maxFeePerGas` is below 2^192 and cannot overflow; the sum with a value near 2^256 or across transactions can (`refuse_balance_value_overflow`, `refuse_balance_sum_overflow`; `refuse_tx_decode_fee_near_2_256_over_gas` is the "maxFeePerGas ≈ 2^256 / gasLimit" case) |

### 3.3 Which id a refusal reports: the outcome binds

**Normative.** A client MUST accept a block that violates no condition of section 3.2, MUST refuse one that
violates any, and the id it reports MUST be the id of a condition the block really violates. When a block violates
several, any of their ids is conforming.

**Informative (SHOULD).** The order below is the reference's and the recommended one:

1. Stage H (in the table's order).
2. Stage 0 over the whole block, by transaction index; within one transaction in the table's order.
3. Stage 1 over the whole block, by transaction index; within one transaction in the table's order.
4. `block_gas`.
5. `authority_is_sender` (reported at the lowest index of a type-4 transaction carrying such a tuple).
6. Stage 4 by transaction index; at one index `sender_code` before `nonce`.
7. `balance`: the failing sender whose first transaction has the lowest index.

gov5 keeps its own order and conforms (gov5 `9d2c521a`, `internal/deferred_includable.go`): the type check over the
whole block first (`:154-166`), then every sender (`:174-218`); then one loop per transaction in which `block_gas`
is a prefix sum tested before that transaction's stage-1 checks (`:229-232`); `nonce_max` after the nonce
equality (`:365-371`); stages 4-5 per sender in first-appearance order (`:274-282`, `:345-404`; up to 16 workers,
first error in chunk order, `:409-413`). n42-26 (`1e35881`) interleaves the same way.

**Vectors.** A refusal's `expected.check` is the id, or the array of every id the block violates; the generator
derives the array by evaluating every condition on its own (a transaction that fails stage 0 takes no part in
later stages), so no hand-written set can miss one, and it asserts that the ordered reference's id is in it
(`orderedCheck`, informative). Compare: the result, and for a refusal membership of the reported id. Every
`order_*` vector's set contains gov5's answer.

O1 (ruled): a legacy transaction without a chain id is refused under `chain_id` (replay protection, and it keeps
the signer question out of the rule). Builders exclude it; pools SHOULD reject it on P1. rs's and n42-26's
executors would accept it (evm2 `legacy.rs:40`, `allow_missing = true`), and so does gov5's signer at its pin (a
Homestead fallback, `common/transaction/transaction_signing.go:440-442`): refusing it only refuses more, so it is
sound in every client.

## 4. Balance: parent only, no in-block credit

A sender's whole worst case MUST be covered by its parent balance. A value transfer to the sender earlier in the
block is **not** credited, because a crediting transfer can fail at execution without failing the block: the
recipient's EIP-8037 new-account state gas halts a 21,000-gas transfer to a fresh account (gov5 shape 1), a
type-4 payer's authorization runtime gas can be uncovered (shape 2), a payee's code can revert (shape 3), and any
call that carries value can revert. The spender is then short and the block unexecutable.

The standard's own text already settles it this way. `docs/PHASE_D_DEFERRED_EXECUTION.md` section 16
(lines 453-456):

> "Known and left: the check does not see state-dependent gas (EIP-8037 on an Amsterdam chain) or a
> recipient spending what it received in the same block (the check refuses; the block takes the
> ordinary path); the provisional post-state is a bundle clone per block (~60 MB) until the
> finish replaces it."

gov5 and n42-26 drop their in-block credit (gov5 `9d2c521a` `internal/deferred_includable.go`: recorded `:276-299`,
applied `:396-400`; n42-26 `1e35881` `SenderPlan::credit`, `deferred_check.rs:295-316`, `:389-391`). rs never had one.

## 5. Sender code and authorities

**Code.** EIP-3607 lets a delegated EOA send. Under deferred execution that is unsound: a delegated sender's code
runs whenever another transaction calls it, mid-block, and can move its ETH or bump its nonce (CREATE). So
`sender_code` refuses any non-empty parent code, designator included. gov5 and n42-26 already refuse it in the
check (they compare the code hash only); rs refuses nothing here.

**Authorities.** An applied authorization bumps the authority's nonce and sets or clears its code mid-block. So
`authority_is_sender` refuses a block in which any recovered authority also sends, in either order. Reverse
order is refused although execution would skip the tuple (its nonce is stale): the check does not model the
tuple's validity, only its recoverability, so both orders are one rule. A recovered authority that does not send
is harmless: its nonce and code change, it spends nothing in the block.

**Known limitation (normative consequence).** The self-sponsored case is refused too (a sender authorising
itself bumps its nonce twice in one transaction, and its next transaction in the block then fails). So **on
Profile 1 a delegation is set or cleared only by a relayed authorization**: a wallet that wants to delegate its
own EOA must have another account carry the tuple. Reason: the alternative (modelling the tuple's validity and the
nonce it consumes) puts a second, stateful EIP-7702 implementation into every client's check, which is exactly
the kind of model that drifts from the executor.

**User text (for wallets and docs; round 7).** "On Profile 1 an account cannot delegate itself in its own
transaction; the delegation must be carried by a transaction from another sender. A delegated account cannot send
transactions itself until another sender re-delegates it to the zero address. A legacy transaction must carry a
chain id."

### 5.1 Pool admission on Profile 1 (normative, rounds 6 and 7)

Finding (mx7702, chain 4350, 2026-12-06): ten self-sponsored type-4 transactions were admitted by every pool,
returned a hash, and were never included: every builder excludes them, because `authority_is_sender` refuses
any block that carries one. Ruling (n42-b2, 2026-12-06):

1. **Admission.** On Profile 1 the pool refuses a type-4 transaction one of whose authorization tuples recovers
   (section 3.2's bounds) to the transaction's own sender. This holds on every admission path: local RPC, gossip,
   the validator's transaction forward and binary ingest, and re-injection after a reorg or unwind. Local
   submission returns JSON-RPC error code -32000 with this message, byte-identical in all three clients:
   `self-sponsored authorization is not includable on Profile 1`.
   A transaction arriving on a gossip path is refused at admission on every path; a client SHOULD NOT relay it,
   and the peer is not penalised. Recorded exception (n42-b2, 2026-12-06): gov5's gossip validator still relays
   pool-refused transactions; this is an accepted known gap, gov5's open item "gossip relay of pool-refused txs",
   to be closed for all refusal reasons together.
2. **Eviction.** Such transactions already in a pool are removed at start-up and when the rule first applies.
   Each client states how (section 14).
3. **The block rule is unchanged.** `authority_is_sender` still refuses the block; relaxing it would be a fork
   item.
4. **The cross-transaction half stays a builder rule.** When an authority is the sender of another transaction,
   the pool accepts both; the builder includes one and defers the other to a later block. Required test per
   client: the deferred transaction is included in a following block and is not starved while the other sender
   keeps sending; a block carrying both is refused by validation (vector `refuse_sender_then_authority`).
5. **Pending nonce.** `eth_getTransactionCount(address, "pending")` counts only the sender's own pooled
   transactions, never nonce bumps of pending authorizations. A sponsored authorization for B pending in A's
   transaction leaves B's pending nonce unchanged.
6. **Static refusals in general.** No refusal that can be decided from the transaction alone (stages 1-3 of
   section 3.2 that read no state and no other transaction) may end as "hash returned, never included". Each client
   lists the static refusals its pool still admits and closes them (section 14).

Vectors: `crates/n42/engine-types/testdata/p1_admission_vectors.json`, schema `n42-p1-admission-vectors-1`, with
`SHA256SUMS`: `refuse_self_sponsored_authorization` (raw transaction, expected error code and message) and
`accept_sponsored_authorization` (the same authorization carried by another sender, admitted). Generated by rs;
sha256 `8d6a357bc23629f6f537269028c73e2a37b2f17b750ab85673c8c970d9187c89` (rs main `20acc702a`, chain 4350).

**Round 7 (n42-b2 ruling, 2026-12-06, from rs's static-refusal audit and the mx7702 D re-run).** Two more
admission refusals, with the same paths, gossip handling and recorded exception as item 1:

7. **Legacy transaction without a chain id** (`chain_id`, O1). The pool refuses it at admission on Profile 1:
   -32000, `legacy transaction without chain id is not includable on Profile 1`.
8. **Sender with code** (`sender_code`). The pool refuses at admission a transaction whose sender has non-empty
   code in the pool's current state, an EIP-7702 delegation designator included: -32000,
   `sender with code or delegation is not includable on Profile 1`.
   Reason: under deferred execution a delegated account's balance can be spent by any call into it in the same
   block, so its own later transactions cannot be proven payable without executing them; `sender_code` refuses
   the block, and the pool must not hand out a hash for a transaction no builder can include.
   Because this refusal depends on state: when a block gives code to an account (a delegation lands), that
   account's pooled transactions MUST leave the pool, at the latest on the pool's next canonical-state update,
   rather than stay pending. Each client states how (section 14). Required test: a transaction is admitted, a
   delegation for its sender lands in a block, then the transaction is gone and `eth_getTransactionByHash` no
   longer reports it pending.
9. **The block rules are unchanged** (`chain_id`, `sender_code`).
10. **Which refusal texts are normative.** Only the three Profile-1 admission strings of items 1, 7 and 8 are
    normative and byte-exact. Every other pool refusal text (gapped nonce, in-flight limit, fee, size and the like)
    is client-specific and MUST NOT be parsed; only its error code and outcome (refused, no hash) must match
    (n42-b2 ruling, 2026-12-06).

Vectors (round 7, added to the same file by rs): `refuse_legacy_without_chain_id` (raw transaction, expected
error) and `refuse_sender_with_delegation` (a parent-state account with a delegation designator, the raw
transaction, expected error). The four-case file has sha256
`4763cfa6b55227b186f73233d816302c6bab83e9f085606a0b5169ace1892191` (rs main `5b36b05cb`).

Known residual windows of the item-8 eviction (accepted by n42-b2, 2026-12-06): a transaction validated against
the state before the delegation and inserted after the eviction ran, and a canonical update that a lagging pool
maintenance subscriber skips, both leave the transaction pooled until the sender's next eviction or a restart.
The builder's `sender_code` screen still refuses it, so no block carries it.

**Open design item (not scheduled; owner decision).** Letting delegated accounts send, and allowing
self-sponsoring, would need a reserve-balance style rule in the includability check (a delegated sender keeps a
balance that no in-block call may spend below its own transactions' worst case). That changes the block rule, so
it is a fork.

**D-lane reporting.** A mixed round reports three classes per cell: included; refused at admission with the agreed
error; and, at pins older than this rule only, admitted and never included.

## 6. Other routes, checked against the criterion

| Route | Debits a sender or bumps its nonce mid-block? | Status |
|---|---|---|
| Withdrawals (block reward, faucet on the devnet) | credit only, applied after the transactions | closed |
| Pre-block system calls: EIP-4788 beacon roots, EIP-2935 history | write the system contracts' own storage from the system address | closed |
| Post-block system calls: EIP-7002 withdrawal and EIP-7251 consolidation dequeues (P1 genesis alloc `0x…7002`, `0x…7251`) | read and clear their own queues; the fee a request pays is the requester's own transaction's value | closed |
| SELFDESTRUCT | credits the beneficiary only | closed |
| Precompiles | no balance or nonce effect on any account | closed |
| Coinbase / fee recipient as a sender | receives priority fees: credit only | closed |
| A call into a sender | moves the sender's ETH or nonce only if the sender has code | closed by `sender_code` |
| A delegation set on a sender mid-block, then a call into it | | closed by `authority_is_sender` |
| A creation at a sender's address (CREATE / CREATE2) | needs a keccak preimage collision with the sender's address | negligible |
| Gas refunds | credit to the sender itself | closed |
| Blob gas | | closed by `tx_type` (no type 3) |

gov5's soundness analysis (n42-90, 2026-12-01) found no other route on Profile 1 that debits an account or bumps
a nonce mid-block.

## 7. Calldata floor

EIP-7623 (floor) as EIP-7976 sets it on P1 is a separate stateless rule with its own ids: `floor_gas`
(`gasLimit ≥ floor`) and `execution_gas_cap` (`max(intrinsic, floor) ≤ 2^24`, EIP-8037). rs folds the floor into
its intrinsic check today (`frame_scan::intrinsic_gas_shortfall_from`, `max(intrinsic, floor)`); gov5's and
n42-26's checks omit it, while gov5's executor refuses it (`internal/state_transition_amsterdam.go:104-110` at
`9d2c521a`) — gov5 shape 5.

## 8. Soundness argument: passes ⇒ importable

Let a block pass the check against parent state S. Execution runs its transactions in order on S, then the
post-block system calls and withdrawals.

0. **The block is the one voted for.** Stage H binds every body element import reads to the header the votes sign
   (transactions by `tx_root`, rewards by `rewards_root` and `rewards_body`, nothing else in the body by
   `body_verifiers` and slot 5), and checks every header field import recomputes (`header_form`, `header_link`,
   `committee_evidence`, `deferred_fields`). So import executes exactly the transactions and rewards the check saw, on
   the parent the check assumed.

1. **Per-transaction validity.** Every condition execution checks on a transaction alone (evm2 `prepare`:
   `ethereum/mod.rs:283-430`; gov5 `preCheck` `state_transition.go:489-591` and `transitionAmsterdam` `state_transition_amsterdam.go:83-123` at `9d2c521a`) is a stage-0/1 id
   (section 9 maps them one by one). These do not depend on state, so they hold at whatever point the
   transaction runs.
2. **Nonce and code.** By the criterion (sections 5, 6), no transaction other than X's own changes sender X's
   nonce or code before X's transactions run. X's code is empty in S (`sender_code`), so EIP-3607 passes; X's own
   transactions each bump its nonce by exactly one (X has no code, so its own call cannot CREATE from X, and X is
   no authority, so no tuple of its own transaction touches it). With `nonce`, X's i-th transaction meets nonce
   `S.nonce(X) + i`.
3. **Balance.** Only X's own transactions lower X's balance (criterion). Each of X's transactions deducts at most
   `gasLimit · effectivePrice + value ≤ gasLimit · maxFeePerGas + value` (no blob gas on P1), and evm2's / gov5's
   buy-gas check requires `balance ≥ gasLimit · maxFeePerGas + value` before it. Credits only raise X's balance.
   So with `balance`, before X's k-th transaction X holds at least `S.balance(X) − Σ_{j<k} cost_j ≥ cost_k`.
4. **Block gas.** Each transaction consumes at most its gasLimit in each EIP-8037 dimension (regular ≤
   min(gasLimit, 2^24); state ≤ gasLimit), and block gas used is at most the sum of what transactions consumed
   (EIP-7778: pre-refund, at least the floor, which `floor_gas` keeps ≤ gasLimit). With `block_gas`, evm2's
   `validate_transaction_gas_limit` (`block/ethereum/mod.rs:514-541`) never fires, and the post-block
   `BlockGasExceeded` neither.
   The executor's rule that state gas consumed ≤ gasLimit (evm2 `66687c18`, `vendor/dependency-repairs/evm2-66687c18`):
   - The budget. `initial_gas_and_reservoir` (`src/ethereum/mod.rs:513-536`) splits `gasLimit − intrinsic` into
     execution gas `min(gasLimit, 2^24) − intrinsic` and a state-gas reservoir, the rest; the two sum to
     `gasLimit − intrinsic`, nothing is added later.
   - The charge. Every state-gas charge goes through `GasTracker::spend_state` (`src/interpreter/gas.rs:350-364`):
     from the reservoir, the shortfall spilled into execution gas through `spend`, which fails (out of gas) when
     that is short too. So state gas consumed ≤ reservoir + execution gas = `gasLimit − intrinsic`.
   - The type-4 charges gov5's shape 2 depends on. Under EIP-2780 the authorization charges are runtime charges on
     the same tracker (`RuntimeAuthCharges::accepted`, `src/ethereum/eip7702.rs:357-376`: `spend_state` for a new
     account leaf and for the delegation bytes, `spend` for the account write); an unaffordable one stops the
     list (`apply_auth_list`, `eip7702.rs:138-142`) and the transaction settles as an out-of-gas halt with the
     delegations reverted (`eip7702.rs:175-185`, "consuming all execution gas and returning the reservoir"): the
     **transaction** halts, the block does not fail, and the gas charged is still ≤ gasLimit.
   - The block. `validate_transaction_gas_limit` with EIP-8037's separate block gas (`block/ethereum/mod.rs:514-541`)
     refuses a transaction only if `min(gasLimit, 2^24)` exceeds the block's remaining regular gas or `gasLimit`
     its remaining state gas. Each used dimension so far is ≤ the sum of earlier gasLimits, and `block_gas` keeps
     the sum of all gasLimits ≤ the header's gasLimit, so neither fires.
5. **After the transactions.** System calls and withdrawals cannot fail on a P1 state (section 9, rows
   `*ContractCall`, `IncrementBalanceFailed`).
6. A transaction that reverts or halts is not a block failure; its nonce advances and its fee is charged.

Hence execution succeeds, and import's recomputations (the transactions root, the rewards, the carried fields)
match. The argument holds only if every client's check and executor compute the same
intrinsic gas, floor, initcode cap, recovery and rewards: the vectors pin those numbers; anything outside them is
what the gate of section 3.1 is for.

## 9. Completeness: every execution error that invalidates a block

### 9.1 rs (evm2 `66687c18`, vendored at `vendor/dependency-repairs/evm2-66687c18`)

Transaction errors that make the block invalid are `HandlerError` variants converted to
`EthInvalidTxError` (`src/block/ethereum/execution.rs:104-127`) and raised as
`BlockValidationError::InvalidTx` (`src/block/error.rs:34-38`):

| evm2 error (where) | Excluded by |
|---|---|
| `UnsupportedTransactionType` | `tx_type` |
| `InvalidChainId`, `MissingChainId` (`ethereum/mod.rs:367-382`) | `chain_id` |
| `PriorityFeeGreaterThanMaxFee` (`:294-305`) | `priority_fee_above_fee_cap` |
| `FeeCapLessThanBaseFee` (`:283-291`) | `fee_cap_below_base_fee` |
| `EmptyAuthorizationList` (`eip7702.rs:44-46`) | `empty_authorization_list` |
| `CreateInitCodeSizeLimit` (`:385-396`) | `initcode_size` |
| `NonceOverflow` (`:399-404`) | `nonce_max` |
| `IntrinsicGasTooLow` (`:407-418`; `initial_state_gas` is 0 under EIP-2780) | `intrinsic_gas` |
| `GasLimitBelowFloor` (`:421-426`) | `floor_gas` |
| `IntrinsicGasGreaterThanCap` (`:347-364`) | `execution_gas_cap` |
| `TxGasLimitGreaterThanCap` (`:336-343`, total cap 2^32 − 1) | `block_gas` (header gasLimit 480M < 2^32 − 1) |
| `GasLimitMoreThanBlock` (`:317-332`) | `block_gas` |
| `RejectCallerWithCode` (`:441-449`) | `sender_code` (stricter: also the designator) |
| `InvalidNonce` (`:450-452`) | `nonce` + criterion (`authority_is_sender`, `sender_code`) |
| `InsufficientFunds` (`:453-458`) | `balance` + criterion |
| `BlobFeeCapLessThanBlobBaseFee`, `EmptyBlobs`, `TooManyBlobs`, `BlobVersionNotSupported` | `tx_type` |
| `External(BlobTxOnNativeChain)` (`crates/n42/engine-types/src/native_tx_rules.rs:43-47`) | `tx_type` |
| `External(_)`, other | none on P1 (F1, closed): the only `External` producer in rs is `BlobTxOnNativeChain` (`native_tx_rules.rs:67`, `:70`); the `InitcodeUncapped` wrappers apply only before Amsterdam (`native_tx_rules.rs:54-56`, `:74-80`), not on P1 |
| `Database`, `Fatal`, `WrongTransactionType` | not a verdict on the block (a local fault; the import reports no verdict, `driver.rs` R2-I7) |

Block-level errors (`src/block/error.rs:34-100`):

| Error | Argument |
|---|---|
| `TransactionGasLimitMoreThanAvailableBlockGas` (`block/ethereum/mod.rs:514-541`) | section 8 item 4 |
| `BlockGasExceeded` | section 8 item 4 |
| `TransactionBlobGasMoreThanAvailableBlockBlobGas` | no blob transaction |
| `MissingParentBeaconBlockRoot`, `CancunGenesisParentBeaconBlockRootNotZero` | header rules, checked before the vote (AM19's carried-field check) |
| `BeaconRootContractCall`, `BlockHashContractCall` | the predeploys are in the P1 genesis alloc and their code accepts every system call; no user transaction can change their code |
| `WithdrawalRequestsContractCall`, `ConsolidationRequestsContractCall` | the same; their dequeue path does not revert for any queue state (AM25 scenario, `crates/n42/engine-types/src/profile1_requests.rs`) |
| `DepositRequestDecode` | F2, closed: the P1 genesis names no `depositContractAddress`, so evm2 scans Ethereum mainnet's `0x00000000219ab540356cBB839Cbe05303d7705Fa` (`src/block/ethereum/execution.rs:327`, `:347`); it holds no code on P1 and is not deployable there, so the scan is inert (pinned by `profile1_eips::eip6110_the_deposit_scan_reads_the_mainnet_address`, `crates/n42/engine-types/src/profile1_eips.rs:180-215`; gov5 and n42-26 the same) |
| `IncrementBalanceFailed` | withdrawals credit; an overflow needs ~2^256 wei |
| N42 executor glue (F1, closed) | `n42_evm.rs:91` (`graft_fold::fold_into` → `FoldRefused`): the follower graft path, behind `N42_FOLLOWER_GRAFT` / `N42_PARALLEL_BUILD` (off by default), which a P1 start refuses (every `N42_*` outside the allowlist, `crates/n42/qmdb-reth/src/profile1.rs:737-742`, `:851-881`); `n42_evm.rs:693`, `:707` (the payload's transaction decode and sender recovery) → `tx_decode`, `signature`; `assembler.rs:331` (a missing registry root) is the builder's, not import's; `payload.rs:4432` is the builder skipping a transaction. No other glue error reaches a P1 import |

### 9.2 gov5 (read-only, at the pin `9d2c521a`)

Round 1 read gov5 at `641d5153`, a non-P1 branch; every line below is re-read at the pin (`git show
9d2c521a:<path>`) and checked against gov5's own table. Paths are under `internal/` unless noted.

| Execution error | gov5 at the pin | Excluded by |
|---|---|---|
| nonce too high / low, max | `preCheck` `state_transition.go:491-501` (ErrNonceMax after the equality, `:498-500`) | `nonce`, `nonce_max` |
| total gas cap 2^32 − 1 | `:513-515` | `block_gas` |
| EIP-3607 (delegation allowed) | `:517-525` | `sender_code` (stricter) |
| fee cap, tip | `:528-535` | stage 1 |
| P1 type | `:546-558` | `tx_type` |
| blob | `:559-589` | `tx_type` |
| empty authorization list | `checkSetCodeTxShape` `:597-613` (`:609-611`) | `empty_authorization_list` |
| insufficient funds, overflow | `buyGas` `:419-474` (funds `:445-448`, overflow `:422-437`); `CheckGasAmsterdam` `:453-458` (two-dimensional, regular = min(gas, 2^24)) | `balance`, `block_gas` |
| intrinsic | `transitionAmsterdam` `state_transition_amsterdam.go:97-103` (from `TransitionDb` `state_transition.go:617` → `:83`) | `intrinsic_gas` |
| floor | `state_transition_amsterdam.go:104-110` (`ErrFloorDataGas`) | `floor_gas` |
| regular cap | `:111-115`, `max(intrinsic, floor) > fixedgas.MaxTxnGasLimit` (2^24, `lib/common/fixedgas/protocol.go:51`), reported as `ErrFloorDataGas` | `execution_gas_cap` |
| initcode cap | `:116-118` (also on HotStuff import) | `initcode_size` |
| `CanTransfer` | `:119-123` | `balance` |
| authorizations | `applyAuthorizationsAmsterdam` `:304-370` returns a bool, never an error; an uncovered charge halts the top frame (`executeCallAmsterdam` `:242-245`): the transaction, never the block. The pre-Amsterdam `applyAuthorizations` (round 1's `:731-817`) is now `state_transition.go:840` | criterion (`authority_is_sender`) |
| authorization recovery (F3) | `Authorization.RecoverSigner`, `common/transaction/setcode_tx.go:132-161`: V ≤ 1, 0 < r < n, 0 < s ≤ n/2 | `authority_is_sender` |
| block level at import | `ValidateBody` `block_validator.go:67`: verifier BLS keys `:120-132`, tx root `:148-152`, tx types `:153-161`; carried fields `deferred_execution.go:81-94`; rewards `profile1_rewards.go:27-42` via `state_processor.go:367-370` (both the executed rewards and the body's list against withdrawalsRoot) | stage H |

Header-only fields cannot differ between gov5's vote and its import: the vote runs `StaticHeaderCheck` →
`verifyHeaderWithBatch`, as import does (`consensus/hotstuff/adapter.go:423`, `:434`, `:584`; gov5's table; the
parentBeaconRoot lines `adapter.go:561-577` were spot-checked only). That covers ommers
(`consensus/hotstuff/header_profile.go:415`), extra (`:150-178`), the blob gas fields (`:456-459`), element 22
(`:460-461`), and gasLimit, baseFee and time.

### 9.3 n42-26 (read-only, at the pin `1e35881`)

n42-26 executes with evm2 (`vendor/dependency-repairs/evm2-66687c18`), so section 9.1's table applies to its
executor. Its wire decode checks the transactions root and the rewards against the header
(`crates/n42-network/src/gov5_block.rs:1048-1064`), consumes the verifiers list unchecked (`:1038`) and accepts and
ignores a fifth byte string (`:1041-1043`); both are being closed on n42-26's `feat/p1-includability-final`. The
rewards: the decode compares the body's list with the header root (`gov5_block.rs:1052-1062`) and nothing
derives the expected list, so F5 applies to n42-26 as well (its fix is in progress). Header rules: section 9.6's
table (n42-26's column, corrected by n42-26 and re-read here at the pin).

### 9.4 Findings

- F1 (closed): rs's `External(_)` errors and executor glue, enumerated in section 9.1; none reaches a P1 import
  beyond the ids.
- F2 (closed): the deposit scan reads mainnet's address, inert on P1 (section 9.1).
- F3 (ruled, section 3.2): "recovers" is EIP-7702's bounds. gov5's `RecoverSigner` already applies them
  (`common/transaction/setcode_tx.go:132-161`), as do evm2 (`src/ethereum/lazy_eip7702.rs:275-284`) and alloy
  (`SignedAuthorization::recover_authority`, `alloy-eip7702` 0.6.4 `auth_list.rs:264-272`). Vectors: high-s,
  y-parity 2, r = 0, each with the would-be authority sending: accepted.
- F4 (rs, fixed on main `2f09bd496`: an overflowing sum is a balance fault, `frame_scan.rs:125-137`): the cost sums saturated instead of refusing (`crates/n42/engine-types/src/frame_scan.rs:132`,
  `bin/n42/src/follower_import.rs:1127`, `:1170`); visible only at a balance of 2^256 − 1, but not the rule.
- **F5 (rs, fixed on main `a672cb063`): rs never checked the rewards a block pays.** The fix,
  `HotStuffConsensus::check_profile1_rewards` (`crates/n42/engine-types/src/hotstuff_consensus.rs:307`, called at
  `:767`), refuses a body whose rewards are not `block_rewards` of the coinbase; it matches gov5's 16 reward vectors,
  and `profile1_requests::import_refuses_wrong_rewards` replaces the current-behaviour test. As found at the pins: it checked only that the body's list hashes to the
  header's withdrawalsRoot (`crates/n42/h2-consensus/src/block_body.rs:322-327`,
  `crates/n42/engine-types/src/hotstuff_consensus.rs:693-711`) and pays whatever list that is, as withdrawals. A
  leader can mint (`refuse_rewards_root_minted`: 1,000 ETH to itself, consistent root), and rs imports it where
  gov5 refuses it (`profile1_rewards.go:27-42` compares against the rewards its `Finalize` paid). An rs majority
  would commit the minted block; with gov5 in the quorum the deferred state root then splits. The derivation rs
  needs exists for the builder (`crates/n42/qmdb-reth/src/hotstuff.rs:216-226`).
- **F6 (rs, fixed on main `2f09bd496`): rs refused a valid P1 block with more than gasLimit / 21,000 = 22,857 transactions**
  (`crates/n42/h2-consensus/src/block_body.rs:290-302`, mapped to `InvalidRlp` in `h2-net`). EIP-2780 makes a
  self-transfer 12,000 gas, so 40,000 fit a block; gov5 and n42-26 have no count bound (B16: none). Vector
  `accept_more_transactions_than_gas_limit_over_21000`. rs now bounds the count at gasLimit / 12,000 (40,000;
  `block_body.rs:61`, `:304`), main `2f09bd496`.
- F7 (all): the verifiers list and slot 5 are unbound by the header and unchecked before any vote; gov5's import
  parses verifier keys (`block_validator.go:120-132`), rs and n42-26 skip them: an invalid key splits gov5 from the
  Rust clients at import. Closed by `body_verifiers` and the slot-5 ruling.
- F8 (n42-26): its pre-vote check lets 0x50 through (`el/deferred.rs:273` decodes it; the plan refuses only blobs,
  `deferred_check.rs:255-259`).
- F9 (gov5, fixed): fee fields decoded at 256 bits (`*uint256.Int`), so a fee of 2^128 or more decoded in gov5 and
  not in alloy: an accept/refuse split. Ruled round 3: at most 128 bits, `tx_decode`. gov5 fixed it on
  `fix/p1-includability-final-rule` `a3e8882a` (vote, import, builder, pool); its r2 run at that head is 131/131.
- F11 (evm2, fixed in rs on main `62c709cff` and in n42-26 at `2d323a1f`): evm2's up-front cost wrapped on an
  overflowing `gasLimit · maxFeePerGas + value`; it is an invalid transaction now (`refuse_balance_value_overflow`
  is refused at import). With it rs's import equals gov5's on all 169 vectors (section 16).
- F10 (gov5, id-only, ruled): chainId and legacy v decoded at 256 bits; a blob fee at 256. Both clients refuse; the
  ids differ, and the round-3 sets accept either (section 3.2, "Integer widths").

### 9.5 Differential fuzz (specified; not implemented in this branch; gov5 ran it on `test/p1-includability-soundness` `e7aab4d6`, see the review log)

Property: **passes the check ⇒ imports**, on adversarial blocks, not builder-made ones. Generator: a parent state
of 4-16 accounts (random nonces, balances near the boundaries, code ∈ {empty, `0x5f00`, a designator, a
reverting contract}), and 1-12 transactions drawn per slot from every type 0/1/2/4, with fields mutated around
each boundary of section 3.2 (±1 on gas, fee, value, nonce; calldata sizes at the floor and cap; authorizations by
senders, by non-senders, self-sponsored, stale, high-s, r = 0; value transfers to fresh accounts and to accounts
delegated in the block; creations at and over the initcode cap). For each block: run the client's check; if it
passes, execute with the client's own executor on the same state; report every block that passes and fails, with
the executor's error (a counterexample), and every block the check refuses with an id other than the reference's.
Cross-client: run the same seeds through every client's check (the vector schema is the exchange format) and
report disagreements.

**Header/body mutation (stage H).** Each generated block is also sent through mutations of its binding, each
checked against the client's import: swap the body under the header (another block's body, same parent);
drop, add, duplicate or reorder a transaction; mutate the rewards (amount ±1 gwei, ±1 wei, drop, add, reorder,
the empty list under either empty spelling, a consistent root over a wrong list); a non-empty verifiers list, a
verifier that is not a BLS key; slot 5 absent, explicit empty, non-empty; and each committed or recomputed header
field in turn (parentHash, number, timestamp off-grid and same-slot, baseFee ±1, gasLimit, gasUsed ±1, stateRoot,
receiptsRoot, logsBloom, requestsHash, parentBeaconRoot, withdrawalsRoot, transactionsRoot, ommersHash,
difficulty, mixHash, nonce, blob gas fields, element 22 present, slotNumber, mobileRegistryRoot absent, extra data
truncated / legacy / over 4,096 bytes) and the block's size at maxBlockBytes ± 1. Property: a mutated block the
check passes must import, and one import refuses must be refused by the check with an id of stage H. rs's harness: the builder harness of `test/p1-block-gas-declared-vs-used`
(`/data/n42-build/wt-blockgas`) drives `N42EvmConfig`'s executor on a mock state; the fuzz adds the generator and
calls the check under test (today `check_includable`, after section 14.1 the P1 path's check).

### 9.6 Block-level limits and header/body checks (round 2, item a)

**No EIP-7934 cap on P1.** None of the three clients applies Osaka's 8 MiB RLP bound on HotStuff import (rs pins
it with `a_block_past_the_eip7934_bound_is_not_refused_on_a_native_chain`,
`crates/n42/engine-types/src/hotstuff_consensus.rs:1964-1993`; gov5: Engine API only). P1's bound is B15
(`block_size`). No transaction-count bound (B16), no per-transaction size bound beyond gas and the initcode cap.

**The largest block the gas rules allow** (recomputed by the generator from evm2's intrinsic and floor gas,
`derivedBlockBound` in the vector file; gov5 and n42-26 are asked to recompute it from their own executors):
- Calldata is the cheapest byte: the Amsterdam floor is 64 gas a byte whatever its value (EIP-7976: 4 tokens ×
  16), and the cheapest transaction shape is a zero-value call to the sender itself (EIP-2780 base 12,000).
- One transaction: `max(intrinsic, floor) ≤ 2^24` → `12,000 + 64·n ≤ 16,777,216` → n ≤ 261,956 calldata bytes
  (gas 16,777,184; the intrinsic, `12,000 + 16·n`, is lower).
- One block: 480,000,000 / 16,777,184 = 28 such transactions, remainder 10,238,848 gas → a 29th with
  (10,238,848 − 12,000) / 64 = 159,794 bytes. Calldata 28 · 261,956 + 159,794 = 7,494,562 bytes; with envelopes,
  header and rewards the wire block is **7,498,899 bytes (~7.5 MB)**.
- Every other byte-bearing field costs more gas per byte, so it lowers the bound: an access-list address ~181.7
  gas/byte, a storage key ~115.7, an authorization tuple ~82.3 (the generator's deltas; gov5's estimates 209 /
  126 / 78 differ in the RLP overhead counted, not in the conclusion).
- Not metered by gas: the verifiers list, slot 5 and the rewards. Stage H fixes all three on P1 (empty, absent,
  the derived list of two), so they add a constant (~100 bytes).

**Caps per carrier** (rs at this branch's base; gov5 at `9d2c521a`; n42-26 at `1e35881`). Every cap must be at
least the bound above; a cap one client applies below a block another accepts splits them.

| Carrier | rs | gov5 | n42-26 |
|---|---|---|---|
| P1 block bound (B15) | 64 MiB from the genesis `maxBlockBytes` (`set_max_block_bytes`, `crates/n42/h2-net/src/config.rs:90`; `crates/n42/h2-node/src/service.rs:2563`), checked on the decoded wire bytes at intake (`service.rs:7184-7188`) | 64 MiB pinned by `ValidateProfile1` (`params/profile1_validate.go:41`, `:348-349`), set at `node/profile1_limits.go:27` | `crates/n42-chainspec/src/profile1/mod.rs:134-148` (`block_rlp_size_limit`) |
| gossip, decompressed | `max_gossip_size()` = the B15 bound (`config.rs:68-72`), checked in `block_gossip.rs:149` | `DecodeSnappy` against `MaxGossipSize` (`p2p/encoder/ssz.go:190-208`) | the gov5 block topic's cap |
| gossip, on the wire | snappy max encoded length of 64 MiB = 78,293,706 (`config.rs:136-139`) | 78,293,706 (`p2p/pubsub.go:270`) | the same formula (`profile1.rs:76-77`, `:134`) |
| req/resp chunk (push, by-hash, range) | `max_block_chunk()` = the B15 bound (`config.rs:107-109`; used at `h2-net/src/rpc.rs:459`, `:800`, `:1096`) | varint length checked before snappy decode (`sync/rpc_chunked_response.go:203-246`, `ssz.go:221-226`), `MaxBlockChunkSize` = 64 MiB | `MAX_GOV5_BLOCK_SIZE` = 64 MiB (`crates/n42-network/src/gov5_rpc.rs:25`); range chunk `MAX_GOV5_RANGE_BLOCK_SIZE` = 64 MiB (`:33`) |
| range response | 1,024 blocks, 128 MiB (`rpc.rs:964`, `:971`) | not located | 1,024 blocks (`gov5_rpc.rs:428`, `:434`, `:446`; response check `:1233`), `MAX_GOV5_RANGE_RESPONSE_BYTES` = 256 MiB decoded (`:40-41` → `finalized_range.rs:14`), read at `:1198` |
| own leader → member channel | n/a | n/a | `/n42/block-direct/3`: `MAX_BLOCK_DIRECT_SIZE` = 256 MiB per reassembled block (`crates/n42-network/src/block_direct.rs:17`, checked `:154`, `:293`); chunks of 2-4 MiB (`:18-19`, checked `service.rs:3566`), the chunk size is not a block cap |
| Engine API request (validator → EL) | 128 MiB (reth v2.11.0 auth server, `crates/rpc/rpc-builder/src/auth.rs:308`; no n42 override); the body travels as hex, ~2× its bytes | n/a (in-process) | reth's auth server; version not found at `1e35881` (searched: `Cargo.toml`: reth is a `../reth` path dependency, no tag in the tree) |
| decoded-size re-measure | none beyond intake | none (gov5's claim 6, confirmed at the pin) | none found |
| transaction count | gasLimit / 12,000 (`block_body.rs:61`, `:304`; F6 fixed at `2f09bd496`, was gasLimit / 21,000) | none | none |

Measure (ruled 2026-12-01): `block_size` is measured on the canonical gov5 wire encoding of the whole block
(`blockBytes`), at vote and at import, in all three clients, never on an internal normalised form. rs roads: every
validator intake road (gossip, by-hash, pushed, range, header-only intake) measures the received wire bytes; the EL
`newPayload` road measures `gov5_wire_len(header, txs, rewards)`, the exact length of the four-item wire form. The EL
raw-body road (`convert_body_to_block` via `payload_serve`) is a bench channel refused on P1 (`p1_args`); it applies the
body-shape check but not B15 itself, and its bytes reach it only through the validator's intake, which has applied B15
to the received wire bytes. The compact and by-description roads refuse every body on a P1 genesis
(`Profile1Compact`).

All three clients' caps are at least 64 MiB on every block path, and the bound (7.5 MB; ~15 MB as Engine API hex)
sits far below every one of them: **no rs cap is below the bound** (the generator asserts it against 64 MiB and
against 128 MiB for twice the bytes). The one cap that split honest blocks was rs's transaction count (F6, fixed at `2f09bd496`). One
gap was open while slot 5 and the verifiers were unbound (round 2): a body padded there to near 64 MiB passes
every transport, and rs would route a fifth element into a V4 payload's access list, ~2× in Engine API JSON, past
the 128 MiB request limit. The round-3 rule closes it: `body_zkproof` refuses any fifth element and `body_verifiers`
any verifier entry, at vote and at import, so such a body is refused before it reaches the Engine API (rs does not
enforce either yet, section 16; gov5 does at `a3e8882a`).

**Header/body checks at import, and where rs runs them.** On P1 rs votes Round 1 after its own import, so every
row below runs before rs's vote today. For the pre-vote check rs adds (section 14.1), the binding is computed in
the execution layer's body conversion, before execution: `convert_body_to_block`
(`crates/n42/engine-types/src/engine_validator.rs:133-228`) decodes the rewards and checks them against the root
(`decode_raw_block_body_ref`, `crates/n42/h2-consensus/src/block_body.rs:267-339`), computes the transactions
root (`engine_validator.rs:190-205`) and the block hash (`:226-228`).

| Id | rs import (file:line) | gov5 at the pin | n42-26 at the pin |
|---|---|---|---|
| `payload_header` | `engine_validator.rs:226-228` (the block sealed from the payload against the announced hash), before execution | the block hash is keccak of the header it decodes | the engine seals with the received hash |
| `block_size` | `service.rs:7184-7188` at intake (`accept_body_once`, `:8202`) | stream cap before decode (above) | `crates/n42-consensus/src/adapter.rs:519-530` (`profile1_config().max_block_bytes` → `block_rlp_size_limit`; `rlp_length > limit` → `BlockTooLarge`), at import only, not before the vote |
| `header_form` | `HeaderRules::check_header` → `validate_profile1_header` (`header_rules.rs:282-295`, `:603-642`) at intake (`service.rs:7192`) and in the EL (`hotstuff_consensus.rs:554`) | `header_profile.go:150-178`, `:415`, `:450-461` at vote and import | `crates/n42-consensus-service/src/profile1_header.rs:299` `validate_profile1_header` (rules `:299-454`), called by `Profile1ImportGate` (`:826`), which the orchestrator applies on every intake path (`orchestrator/mod.rs:2090-2150`): before the vote and before import |
| `header_link` | `HeaderRules::check_against_parent` (`header_rules.rs:359-372`, `:679-715`, slot grid `:729-743`) from `validate_header_against_parent` (`hotstuff_consensus.rs:568-579`) | `adapter.go:423`, `:434`, `:584` | `adapter.rs:580-620` (parent hash `:586`, number `:595`), at import |
| `committee_evidence` | `hotstuff_consensus.rs:618-625` | `adapter.go:561-577` (spot-checked) | `adapter.rs:606-616`, at import only |
| `deferred_fields` | `hotstuff_consensus.rs:586-615` (gasUsed bound `:593-598`) | `deferred_execution.go:81-94` | `el/deferred.rs:235-258` |
| `tx_root` | `engine_validator.rs:199-205`; `hotstuff_consensus.rs:678-683` | `block_validator.go:148-152` (import only) | `gov5_block.rs:1048-1050` (decode) |
| `rewards_root` | body vs root (`block_body.rs:322-327`; P1 spelling `hotstuff_consensus.rs:693-711`), then the derived list (`check_profile1_rewards`, `:307`) since main `a672cb063` (F5 fixed) | `profile1_rewards.go:27-42` via `state_processor.go:367-370` (derived and body) | `gov5_block.rs:1052-1064` (body vs root) |
| `rewards_body` | `check_profile1_rewards` (`hotstuff_consensus.rs:307`, `:767`), since main `a672cb063` (F5 fixed) | the same | not checked: the decode compares body and root (`gov5_block.rs:1052-1062`), nothing derives the list (F5; fix in progress) |
| `body_verifiers` | skipped (`block_body.rs:306`, no emptiness check) | keys parsed at import (`block_validator.go:120-132`) | skipped (`gov5_block.rs:1038`) |
| `body_zkproof` | read as the access list (`block_body.rs:309-313`) | `ZkProof`, never read | read and ignored (`gov5_block.rs:1041-1043`) |

Bloom, receipts root and state root are the parent's on P1 (deferred, depth 1) and are checked by
`deferred_fields` against this node's own execution of the parent; this block's own are checked when its child
arrives. gasUsed likewise.

## 10. The three pins today

Columns: what runs **on the P1 validator path** before the Round-1 vote. rs's direct path is a separate column:
it exists, but P1 does not run it. gov5 at its pin `9d2c521a` (round 1 read `641d5153`, a non-P1 branch; every gov5
cell below is re-read at the pin and checked against gov5's own table), n42-26 at `1e35881`.

rs pin: this branch's base. rs's P1 validator path uses the JSON Engine API, whose `new_payload_checked` drops the
early `checked` answer (`crates/n42/h2-el-rpc/src/engine.rs:1666-1680`; default
`crates/n42/h2-execution/src/el.rs:540-546`), so the Round-1 vote waits for the import (`BlockImported`); the
check runs only on the direct-import path (`import_foreign_block`, `bin/n42/src/follower_import.rs:1896`,
`timed_check` at `:1735`, `N42_FOLLOWER_DIRECT_IMPORT`), which P1 does not use. gov5: `internal/deferred_includable.go`,
called before the vote from `internal/sync/rpc_block_push.go:187` → `NotifyBlockChecked` `:201` →
`consensus/hotstuff/service.go:2202` → `tryDeferredVote` (`consensus/hotstuff/proposal.go:466-505`; a header-only
vote is off on P1, `:431`, and so is an "already imported" vote, `:399`). n42-26: `crates/n42-node/src/el/deferred.rs:214-350`
→ `crates/n42-consensus-service/src/deferred_check.rs`, verdict to the engine at
`crates/n42-consensus-service/src/orchestrator/mod.rs:4408-4431`. Unqualified gov5 lines are in
`deferred_includable.go`, n42-26 lines in `deferred_check.rs`.

| Id | rs P1 path | rs direct path (`follower_import.rs`) | gov5 P1 path (`9d2c521a`) | n42-26 P1 path (`1e35881`) |
|---|---|---|---|---|
| `vote_gate_executed` | yes: Round 1 on import (el.rs:540-546) | no: Round 1 on the check | no: Round 1 on the check (`proposal.go:466-505`); gov5 main `23d5c22a` carries the gate (production commit `e5ae937c`) | no: Round 1 on the check |
| stage H | import, before rs's vote (section 9.6) | not part of the check | header rules at vote (`:57-61` → `hotstuff/vote_gate_profile1.go:60`), deferred fields (`:82-88`); tx root, rewards, verifiers at import only | deferred fields (`el/deferred.rs:235-258`); tx root and rewards at decode (`gov5_block.rs:1048-1064`) |
| `tx_decode` | execution decides | conversion, before the check | `common/block/block.go:207-220` → `decodeBlockTxs` `:428-441` → `common/transaction/ethereum_rlp.go:162`; an unknown type, 0x50 included, fails here (`:279-280`) | `el/deferred.rs:272-283` |
| `tx_type` | execution decides | blob `:1074-1076` and consensus gates (`engine-types/src/consensus.rs:233-247`) | `CheckProfile1TxType` over every transaction first (`:154-166`; `profile1_tx.go:32-40`, 0/1/2/4); blob `:233-236` | blob only `:255-259` (**0x50 passes**, F8) |
| `chain_id` | execution decides | `:1063-1070` (none: accepted) | `transaction.Sender` `:207` (none: **accepted**, `transaction_signing.go:440-442`) | `el/deferred.rs:287-291` (none: accepted) |
| `signature` | execution decides | recovery before the check | `:207` (low-s) | `:234-242` |
| `priority_fee_above_fee_cap` | execution decides | `:1085-1089` (after the base fee) | `:247` → `state_transition.go:477-487` (tip first) | `:262-266` |
| `fee_cap_below_base_fee` | execution decides | `:1078-1084` | `:247` (same) | `:267-273` |
| `empty_authorization_list` | execution decides | `:1090-1094` | **`:259-262`** (a set-code create refused at `:257-258`) | **no** |
| `initcode_size` | execution decides | **no** | **`:264`** (`CheckProfile1InitCode`, `profile1_tx.go:48-59`) | **no** |
| `nonce_max` | execution decides | **no** | `:369-371` (after the equality) | `:370-374` |
| `intrinsic_gas` | execution decides | `:1111-1123` (with the floor) | `:267-273` | `:277-294` |
| `floor_gas` | execution decides | folded into `intrinsic_gas` | **no** | **no** |
| `execution_gas_cap` | execution decides | **no** | **no** | **no** |
| `block_gas` | execution decides | `:937-942` (sum after stage 1) | `:229-232` (prefix sum, first in each transaction's step) | `:249-254` (prefix sum) |
| `authority_is_sender` | execution decides | **no** | **no** | **no** |
| `sender_code` | execution decides (designator allowed) | **no** | `:358-361` (code hash, designator refused) | `:354-361` (designator refused) |
| `nonce` | execution decides | `:1104-1118`, `:1231-1240` | `:365-368` | `:365-369` |
| `balance` | execution decides | `:1241-1250` (parent only) | `:401-404` **with in-block credit** (recorded `:276-299`, applied `:396-400`) | `:392-396` **with in-block credit** (`:295-316`, `:389-391`) |
| overflow | n/a | refused (F4 fixed at `2f09bd496`) | `:378-394` (refused) | `:376-386` |

gov5 says the final-rule branch (`fix/p1-includability-final-rule` at `a3e8882a`) adds `floor_gas`, `execution_gas_cap`, `authority_is_sender`, the missing-chain-id
refusal and drops the credit; the execution gate is on gov5 main `23d5c22a`. rs against the vectors: see section 16. On P1 rs runs
no check before execution, so for rs the vectors describe the check it must add (section 14.1).

## 11. What happens when a voted block fails execution

### 11.1 The consequence (gov5's trace, confirmed by n42-26)

A block that passes a client's pre-vote check and fails execution gets a PrepareQC from every member that votes on
the check (gov5 and n42-26 today). Members lock on the PrepareQC; the import fails everywhere, so no CommitVote
(A13) and no CommitQC; every later TC carries the lock as its high QC; a leader must extend the locked block, whose
child cannot be built or checked (its header must carry the unexecutable block's execution fields). The lock only
rises, every TC re-supplies the block, no skip exists; n42-26's trace finds the only way out an unsupported
fleet-wide journal wipe. **One Byzantine leader halts the chain permanently, with no fork.** On the pinned trio a
Byzantine leader plus gov5 (one member) plus n42-26 (two members) is a quorum of four.

gov5's reproduction (gov5 report, 2026-12-01): at the pins a Byzantine leader proposed an 18,001-transaction
block with the bad transaction last; it got Round-1 votes before import failed, a PrepareQC formed, two members
locked, and the height froze at 48 on all five nodes. This is the halt `vote_gate_executed` plus the includability
check prevent.

### 11.2 rs, traced

An rs member never casts the Round-1 vote for such a block (Round 1 on its own import, section 10). When a
PrepareQC formed by others reaches it:

1. `process_prepare_qc` (`crates/n42/h2-consensus/src/protocol/proposal.rs:660-687`) verifies the aggregate and
   **locks on it** (`round_state.update_locked_qc`, `round.rs:238-242`: any higher view replaces the lock), then
   enters pre-commit.
2. The CommitVote is held until the block is in `executed_blocks` (`proposal.rs:700-715`, P1's
   `commit_vote_needs_own_import`). It never is: the execution layer answers `INVALID`, the driver turns that into
   `DriverAction::Rejected` (`crates/n42/h2-execution/src/driver.rs:2944-2957`), the service forgets the body so a
   fresh copy is fetched and imported again, and withdraws the import evidence
   (`crates/n42/h2-node/src/service.rs:5421-5436`; engine `on_block_rejected`, `proposal.rs:897-904`). Each fresh
   copy fails the same way.
3. The view times out. Its Timeout carries the lock as high QC (`timeout.rs:393`); a TC raises the lock to the
   TC's high QC (`timeout.rs:738`, `advance_with_tc` `:771`).
4. As leader, it proposes on its lock (`on_block_ready`, `proposal.rs:190`: justify = the locked QC) a child of the
   unexecutable block, which its execution layer cannot build on (the parent is invalid there): no `BlockReady`,
   the view times out. As follower, every proposal it may vote for must justify at least the lock and extend its
   block (`is_safe_to_vote`, `round.rs:246`; `extends_justify`, `proposal.rs:1022`), and its Round 1 then waits for
   an import that needs the invalid parent.
5. The lock is journalled (AM35, AM43), so a restart keeps it.

So an rs member keeps sending Timeouts (views advance) but **never votes or proposes a block again** on that chain.
`N42_HALT_ON_COMMIT_INVALID` (`service.rs:113-118`) is not involved: no commit forkchoice is sent for a block
that never commits. rs's executed-vote gate protects the chain only while rs members alone can block a quorum.

### 11.3 gov5 and n42-26

gov5 (at `9d2c521a`): `NotifyBlockRejected` withdraws the check evidence of a block that failed on import
(`internal/consensus/hotstuff/service.go:2186-2195` → `onBlockRejected`, `proposal.go:1074-1089`; round 1 cited
`641d5153`'s `:1778-1787` and `:812-829`); the lock behaviour is section 11.1 (gov5's own trace). n42-26: a refused
check withholds Round 1 (verdict at `orchestrator/mod.rs:4408-4431` at `1e35881`); its exit trace is section 11.1.

## 12. The vote gate: cost and alternatives

**Cost.** Under deferred execution the CommitVote already waits for the node's own import (A13, AM19), so moving
Round 1 behind the import too adds at most one QC hop per block to the commit (n42-26's measurement): the
PrepareQC forms after execution instead of during it. Phase D's bench numbers (`PHASE_D_DEFERRED_EXECUTION.md`
section 12) bound the rs case from above: at 163k transactions a block, check ~130 ms, import ~400 ms, so the
Round-1 vote moves by at most ~270 ms; a testnet block at an 8-second slot is small (tens to a few thousand
transactions), whose execution is a few ms to tens of ms. No rs measurement at testnet pacing exists; the bound is
well inside the slot.

**Alternatives considered.**
- Execute-before-vote only for large blocks or risky types: the gate is cheap exactly where such heuristics would
  apply it least, and any exemption reopens the halt for the exempted shape. Not recommended.
- A recovery rule (the next leader builds on the grandparent when the parent is unexecutable): a consensus change
  to locking; this is the v1.5 item of section 13, not a replacement for the gate now.

## 13. v1.5 item: recovery from a locked unexecutable block

Needed because an execution difference between clients can still produce a block that a quorum executes and others
cannot, or that passes every check and fails every executor. Candidates: (1) deterministic no-op execution (an
unexecutable block is committed with a defined empty post-state transition: its transactions are void, the parent's
state carries over, the header of the child says so); (2) a TC-based unlock (a TC whose signers attest
"unexecutable" for the locked block lets the next leader extend the lock's parent). Both need their own safety
proof; neither is part of Profile 1 v1.3/v1.4. gov5's notes on candidate (1) and on (2) follow.

### 13.1 gov5's notes for the v1.5 design item (recorded by n42-90)

- **Candidate a1: a total state transition with per-transaction skip.** It needs a CLOSED cross-client list of
  deterministic failure classes; local errors are explicitly excluded (missing parent result, OOM, disk,
  timeouts). It is fork-gated. It repairs failures all clients agree on; it does NOT repair a client split, where
  the split just moves to N+1's root.
- Even with the Round-1 execution gate, a split can still lock through f+1 honest members of one client plus f
  Byzantine members. A split in which both sides have committed to their verdict is an operational incident.
- A TC unlock is safe only as 2f+1 journalled "never commit-vote B's branch" attestations, never f+1. It is not
  proposed.
- **Known limit on the client mix.** Liveness under one faulty client needs the OTHER clients' honest members to
  reach 2f+1 on their own. At n = 5, q = 4, with 1 gov5 + 2 rs + 2 n42-26, no single client's fault leaves that.

### 13.2 Divergence detection: the common mismatch line (normative for the next pins)

Ruled by n42-90; gov5 accepted the names. Every client logs ONE stable line **per mismatching carried field**
when a header N+1 carries execution fields for its parent N that differ from this node's own execution of N:

```text
N42_DEFERRED_MISMATCH number=<N+1> hash=<0x hash of N+1> parent_number=<N> parent_hash=<0x> field=<state_root|receipts_root|logs_bloom|gas_used|requests_hash> carried=<value in header N+1> own=<this node's execution of N> coinbase=<0x header N+1 coinbase> leader_index=<u16 leader of the view> view=<u64>
```

Rules:
- The format is logfmt; the token `N42_DEFERRED_MISMATCH` is literal and stable.
- Hashes and roots are 0x-prefixed lowercase hex; `gas_used` is decimal; `logs_bloom` is the full hex.
- One line per field: a node that differs in two fields logs two lines.
- It is logged at the moment the node refuses N+1, before any vote decision.
- It never replaces the client's existing message.
- The marker and the key=value pairs appear **verbatim in the log message text**, whatever the logger's envelope
  (gov5 writes JSON lines; rs uses `tracing`), so `grep N42_DEFERRED_MISMATCH` and `grep field=state_root` work on
  all three clients. In rs the line is formatted into the message string itself, not emitted as `tracing`
  structured fields.
- The key set is fixed. A client that cannot recover the view or the leader on some path (for example a
  range-sync import with no proposal) writes `view=unknown leader_index=unknown` and never omits a key.

The runbook's member table maps `coinbase` / `leader_index` to a client. Until the pins log this line, the interim
watch item is rs main `a874f8e17` (`docs/TESTNET_V13_UPGRADE.md`, item C8).

Each client's current text (kept; the common line is added beside it):

| Client | Current text | Where |
|---|---|---|
| gov5 | "deferred execution: header N carries parent state root X, this node executed Y" (no proposer) and "deferred check FAILED" | gov5 (to be cited by gov5) |
| n42-26 | "REJECTING block: its deferred execution fields are not this node's result for its parent" (ERROR, target `n42::qmdb`) | `crates/n42-node/src/qmdb_state_root.rs:2837-2847` at `1e35881` |
| rs, execution layer | `deferred execution: header carries {got:?} for parent {parent}, this node executed {expected:?}` | `crates/n42/engine-types/src/hotstuff_consensus.rs:291` |
| rs, validator | `execution layer rejected a block` (no proposer field yet) | `crates/n42/h2-node/src/service.rs:5426` |

## 14. Obligations

### 14.1 rs

1. **Keep** voting after execution (`vote_gate_executed` is rs's behaviour today).
2. **Add** the check on the P1 validator path as the other necessary condition of Round 1: run it on the payload
   before (or beside) execution, release Round 1 only when both the check passed and the import is VALID, and
   refuse the vote, with the check id, when the check fails even if execution succeeds. (Today rs runs no check
   on P1; the direct path's `check_includable` is the implementation to lift, with the changes below.)
3. Change the check to the rule: add `sender_code`, `authority_is_sender` (with F3's bounds), `initcode_size`,
   `nonce_max`, `floor_gas` (split from `intrinsic_gas`), `execution_gas_cap`, the missing-chain-id refusal (O1),
   no-wrap cost sums (F4, done on main `2f09bd496`); report ids that are really violated (section 3.3; the reference order is recommended).
4. Stage H on the P1 path: derive the rewards the block pays and check both the header's commitment and the
   body's list against them (`rewards_root`, `rewards_body`; F5, done on main `a672cb063`); refuse a non-empty verifiers list
   (`body_verifiers`, `block_body.rs:306`); slot 5 per the ruling (rs writes none on P1 today); drop the
   gasLimit / 21,000 transaction-count cap (F6, done on main `2f09bd496`: gasLimit / 12,000).
5. **Builder rules** (P1): every block it proposes passes the check (property test A), and the leader's own
   block follows section 3.1.1. Today the builder keeps
   gas by declared limits and a parent-only ledger (`crates/n42/engine-types/src/includability.rs`); add the
   refusal of code-bearing senders, of any transaction whose authority is a sender of the block (and of a sender
   that is an authority already in the block), and of the floor and the cap.
6. **Pool admission** (section 5.1): refuse a self-sponsored authorization on every admission path with the agreed
   error, evict pooled ones, and list the other static refusals the pool still admits (done: rs main `20acc702a`;
   the audit found only the missing-chain-id legacy case). Round 7: items 7 and 8, the eviction on a landed
   delegation, and the vectors.

### 14.2 Every client

- Implement the check (section 3.2) and the gate (section 3.1) identically; report refusals by check id.
- **Property test A:** for random pools, the builder's block always passes the check.
- **Property test B:** adding to a passing block a candidate the check refuses either makes the client's own
  execution fail, or is refused for the id the check states (no refusal without a cause the vectors name).
- Pass the vectors (section 16) by outcome and check id.
- The differential fuzz of section 9.5.
- Section 5.1: the admission rule on every path, eviction, the builder's cross-transaction deferral test, the
  pending-nonce rule, and the admission vectors.

### 14.3 gov5 and n42-26

gov5 (at `9d2c521a`; its final-rule branch `fix/p1-includability-final-rule` at `a3e8882a` covers the first four and
the slot-5 rule): drop the in-block credit; add `floor_gas`,
`execution_gas_cap`, `authority_is_sender`, the missing-chain-id refusal (O1); gate Round 1 on the node's own
execution (`vote_gate_executed`, on gov5 main `23d5c22a`); bring the import-only binding checks
(tx root, rewards, verifiers) before the vote (stage H). Its order may stay (section 3.3).

n42-26 (at `1e35881`): the same, plus `empty_authorization_list`, `initcode_size`, the 0x50 refusal (F8), and
`body_verifiers`, `rewards_body` and the rewards derivation in stage H.

## 15. Rollout

This is a consensus rule change; all three pins move together. The testnet has not launched, so: **a v1.3.x
point release of each client before T0, with the rule active from genesis**, no genesis flag (a new genesis key
would change the AM39 configuration digest and every P1 genesis refuses unknown keys). Gate: each client passes the
vectors by outcome and check id, property tests A and B, and a mixed devnet round in which a Byzantine-leader
injector proposes each of gov5's five shapes and the chain keeps committing (every honest member refuses Round 1).
After T0 any change to the rule is a fork at an activation point.

## 16. Vectors

```bash
cargo run -p n42-engine-types --example p1_includability_vectors \
  > crates/n42/engine-types/testdata/p1_includability_vectors.json
```

Generator: `crates/n42/engine-types/examples/p1_includability_vectors.rs`. Schema
`n42-p1-includability-vectors-5`, 171 vectors (38 accept, 133 refuse), sha256
`1579105f5eb766b2b1b048e33cbddaeb7be6e25570d10b793df165824440fdcc`, 3,239,386 bytes (byte-reproducible, two runs give identical bytes: keys
`secret = keccak256("n42-p1-includability-key" ‖ utf8(label))`, RFC 6979 signing; the fixed hashes of the
parent and header are `keccak256("n42-p1-includability-" ‖ label)`, listed in the file's `fixedHashes`).

Each vector: `parent` (hash, number, timestamp, gasLimit, gasUsed, baseFeePerGas, `committeeLink`, `executed`:
this node's execution of the parent), `header` (every field in alloy's JSON names, plus `rlp` and `hash`; consistent
unless the vector mutates it), `votedBlockHash` (the hash the proposal names), `body` (`transactions` as raw
EIP-2718 hex, `rewards` as `{address, amount}`, `verifiers` as each entry's raw RLP item (schema 2 gave byte
strings), `zkproof`: the fifth slot, null when absent, else its hex, `"0x"` being the explicit empty encoding;
schema 2 round 2 wrote `"0x"` for absent), or, for a body too large to commit, `transactions` null and `transactionTemplate` (below),
`maxBlockBytes`, `blockBytes` (informative), `parentState`, `expected`: the VOTE outcome, `accept`, or `refuse` with `check`
(an id, or the array of every id the block violates), `orderedCheck` and `index` (informative); and
`import` (schema 4): the expected IMPORT outcome, `{"result": "accept"}` or `{"result": "refuse"}` (no id, section 2.1),
and, on the two saturation vectors only (schema 5), `expectedPostStateRoot` (section 2.2). The file also
carries `derivedBlockBound` (section 9.6).

**Templated bodies (round 3).** `accept_more_transactions_than_gas_limit_over_21000` (22,858 transactions, ~2.7 MB
expanded) is not committed expanded. Its `body.transactionTemplate` gives the EIP-1559 fields (`type`, `chainId`,
`to`, `value`, `gas`, `maxFeePerGas`, `maxPriorityFeePerGas`, `input`, an empty `accessList`), `from` (a key label),
`count` and `nonceStart`; the rule: transaction i (i = 0 .. count − 1, in this order) is that transaction with
nonce = nonceStart + i, signed with `keys[from].secret` by RFC 6979 ECDSA, low s. Each client's harness expands it
before checking; the header's `transactionsRoot` binds the expansion, and `first` / `last` give transactions 0 and
count − 1 as raw hex for a quick check. rs's harness: `expanded` in `bin/n42/src/follower_import_p1_vectors.rs`.

The generator derives `import` from the import rule list of section 2.1 (`import_refusal`: the binding stage, decode,
type, then execution validity modelled in block order on the parent state, with EIP-8037's new-account state gas), not from
the vote ids. It equals gov5's import result on all 169 vectors (gov5's per-vector results,
`docs/P1_INCLUDABILITY_R3_RESULTS.json` field `gov5Import.result` at gov5 `1f3a5bac`) and rs's import on all 169
(`crates/n42/engine-types/src/p1_vectors_import.rs`, which asserts rs's import against the file's `import` column; no
hardcoded list). Exactly 11 refuse vectors are import-accept (section 2.1).

The generator computes each vector's result with a reference transcription of section 3 in the recommended order,
checks it against a hand-written expectation, derives the acceptable set by evaluating every condition on its own,
asserts the ordered id is in the set and that an accepted block violates nothing, and refuses to print a file in
which an id lacks a refuse vector.

Round 2 adds: stage H (every id; header-only mutations, a swapped body, a dropped / added / reordered
transaction, the rewards header-only, body-only and consistent-but-not-paid, the verifiers, slot 5, the size at
the cap and one over, the voted hash), F3 (high-s, y-parity 2, r = 0 tuples of a sender: accepted), no-wrap
(`refuse_balance_value_overflow`, `refuse_balance_sum_overflow`, fee caps at 2^128 − 1 and past 128 bits), the
unknown type byte and y-parity 2 (sets), and `accept_more_transactions_than_gas_limit_over_21000`. Round 3 adds
`refuse_body_zkproof_explicit_empty`, `refuse_body_verifiers_well_formed` (a decodable gov5 `Verify`; the
48-byte string entry of `refuse_body_verifiers` is not one, so its set also holds `tx_decode`), and the
integer-width pairs (`width_*`, section 3.2 "Integer widths"; round 3.1 adds `width_tx_r_*`, `width_tx_s_*`,
`width_legacy_v_chain_id_max` and `width_blob_fee_max`). Schema 3: `body.zkproof` nullable (null = absent),
`body.verifiers` as raw RLP items, `body.transactions` null where `body.transactionTemplate` is given.

rs against the vectors (`bin/n42/src/follower_import_p1_vectors.rs`): rs's import header and binding checks
(stage H, the code that runs before rs's vote on P1) followed by the direct path's `check_includable` (which P1 does
not call today), on the vote column: 168 agree, 3 disagree (an id only, both refused),
listed and asserted exactly:

| Vector | rule | rs today |
|---|---|---|
| `refuse_rewards_body_amount`, `refuse_rewards_body_dropped`, `refuse_rewards_body_added` | `rewards_body` | `rewards_root` (rs compares body and root, cannot tell the side) |

rs's IMPORT against the `import` column: all 171 vectors agree (`p1_vectors_import.rs`), equal to gov5's on
169 (the two saturation vectors are new in r4; gov5 wraps today, section 2.2); the saturation harness also compares the post-state root. The 21 earlier vote disagreements (`chain_id` without a
chain id, `initcode_size`, `nonce_max`, `floor_gas`, `execution_gas_cap`, `authority_is_sender`, `sender_code`,
`body_verifiers`, `body_zkproof`) are closed on main.

The round-1 order disagreements are gone: the outcome binds, and rs's ids are in their vectors' sets.

## 17. Answers recorded for the coordinator

**(a) A sender with real code, voted on the check.** rs's direct-path check passes it (no code check). If a quorum
voted Round 1 on the check, the block gets a PrepareQC; execution fails with `RejectCallerWithCode` in evm2 (and
`ErrSenderNoEOA` in gov5); the block is never committed (no CommitQC, A13), not "committed and then unexecutable";
no next header can carry its execution fields, so no deferred root diverges: the chain halts as in section 11.1.
rs as it runs on P1 never votes for it (section 11.2).

**(b) A 7702 authorization bumping a sender's nonce.** Block: tx1 from B, set-code, auth(A, n) with n = A's parent
nonce; tx2 from A with nonce n. rs's check expects A's nonce = its parent nonce n at A's first transaction
(`check_senders`, `follower_import.rs:1231-1240`) and does not look at authorizations: **it passes**. Execution:
tx1 applies the tuple (A's nonce → n + 1, A delegated; EIP-3607 still lets A send), tx2 fails with `InvalidNonce`
(expected n + 1): **the block passes and fails**. Reverse order (A's tx n, then B's tuple at n): A's transaction
moves A to n + 1, the tuple's nonce is stale and execution skips it, so the block executes and rs's check passes;
with the tuple at n + 1 instead, execution applies it after A's transaction and still succeeds. All three are
refused by `authority_is_sender` (vectors `refuse_authority_then_sender`, `refuse_sender_then_authority`,
`refuse_sender_then_authority_next_nonce`).

**Where the rule may still be unsound or split** (round 1; F1-F3 are closed in round 2, section 9.4). (1) F3: "recoverable" must be pinned per EIP-7702's signature
bounds, else clients split on high-s tuples. (2) The rule is sound only if the clients' intrinsic gas, floor and
caps are the same numbers as their executors'; the vectors pin the boundaries, but gov5's EIP-8038 / EIP-7981
access-list prices and the 7,816 per authorization should be re-derived by gov5 from its executor, not from rs's
generator. (3) F1, F2: rs's executor errors outside evm2's `HandlerError` set are not yet enumerated. (4) The
`block_gas` argument assumes P1's header gasLimit stays below 2^32 − 1; a profile that raises it needs a
per-transaction total-cap check. The gate of section 3.1 is what keeps any residual gap from halting the chain.

### Round 2 answers

**(a) Block-level limits and header/body checks.** Section 9.6. No client enforces EIP-7934 on P1 import; B15
(64 MiB) is the bound, and the gas rules cap a block at 7,498,899 bytes (recomputed from evm2, hand-checkable in
9.6), below every cap of every client: no rs cap is below it. No sixth shape from size. Two live rs findings at
import: rs never derived the rewards (F5: minted rewards imported on rs, gov5 refused; fixed on main `a672cb063`,
`import_refuses_wrong_rewards`) and rs caps the transaction count at gasLimit / 21,000 (F6: refuses
a valid block of cheap transactions). The binding ids (`payload_header`, `tx_root`, `rewards_root`,
`rewards_body`, `body_verifiers`, `body_zkproof`) and header ids are stage H, with rs's file:line per id; on P1 all of
rs's run before its vote because it votes after import; gov5 and n42-26 check tx root and rewards only at import or
decode.

**(b) State gas in step 4.** Section 8 item 4: `initial_gas_and_reservoir` (`src/ethereum/mod.rs:513-536`) caps
execution gas plus reservoir at `gasLimit − intrinsic`; `spend_state` (`src/interpreter/gas.rs:350-364`) spills
into execution gas and fails when both are short; the EIP-2780 authorization charges (`eip7702.rs:357-376`) stop
the list and halt the transaction, not the block (`:138-142`, `:175-185`); the block check
(`block/ethereum/mod.rs:514-541`) never fires under `block_gas`.

**(c) The leader's own block.** Section 3.1.1: the build is the leader's execution (every transaction executed by
this node on the parent's post-state; sealing touches nothing execution reads); a partial build is not; the
leader MUST NOT propose a block failing the check; its CommitVote waits for the import of the sealed block. rs
self-votes at `BlockReady` after `getPayload` and imports the sealed block after the proposal; it runs no check on
its own block yet.
