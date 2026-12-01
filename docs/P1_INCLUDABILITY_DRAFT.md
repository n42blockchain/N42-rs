# Profile-1 includability (pre-vote block check)

**Status: DRAFT, rule content FINAL (n42-90, 2026-12-01).** The criterion, the parent-only balance, the
sender-code rule, the authority rule, the calldata floor and the executed-vote gate (`vote_gate_executed`) are
ruled by n42-90 after gov5's soundness analysis and n42-26's reproduction of gov5's five shapes. What is still a
draft: the exact evaluation order and check ids (proposed here by n42-rs, the spec holder), the pre-EIP-155
refusal folded into `chain_id` (section 3.2, open point O1), and the rollout vehicle (section 15). Every client
pin implements a different rule today (section 10); this blocks the testnet launch until all three move together.

Base: n42-rs main `62b7df3b3`. Branch `docs/p1-includability-draft`. Clients: gov5 (Go), n42-26 and n42-rs
(Rust). Supersedes, for Profile 1, the includability list of `docs/PHASE_D_DEFERRED_EXECUTION.md` sections 2
and 4 and the rule list in `crates/n42/engine-types/src/includability.rs`'s module docs.

Vectors: `crates/n42/engine-types/testdata/p1_includability_vectors.json`, schema
`n42-p1-includability-vectors-1`, 74 vectors (22 accept, 52 refuse), sha256
`33f7bec5ecc86989cce3cc5875e66993cb3d815bd3487b5bf12299a5391229ec` (section 16).

Review log:
- n42-90 rulings 2026-12-01, in three steps: provisional (criterion, parent-only balance, code, authorities,
  routes list, builder, pool hygiene, failure handling); final after gov5's soundness analysis (drop
  "provisional"; the calldata floor as its own stateless rule; gov5's five must-refuse shapes); the backstop
  ruled normative (`vote_gate_executed`).
- gov5's soundness analysis: no other route on Profile 1 debits an account or bumps a nonce mid-block (section 6).
  Five shapes break "passes ⇒ importable" at gov5's pin (section 9.1); each is a vector here.
- n42-26: reproduced all five shapes at its pin and traced the exit (section 11); measured the cost of the
  executed-vote gate as at most one QC hop per block (section 12).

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

### 3.2 The check: ids and conditions

A block is includable iff no condition below fires. Each condition has one check id. Numbers are those of
Profile 1 (section 2).

**Stage 0: the envelope** (per transaction, block order)

| Id | Refused when |
|---|---|
| `tx_decode` | the transaction's bytes are not exactly one EIP-2718 envelope of a known type (trailing bytes, bad RLP) |
| `tx_type` | its type is not 0, 1, 2 or 4: type 3 (blob; D4) and 0x50 (Ed25519; not in P1) are refused, and so is any other |
| `chain_id` | it carries a chain id other than the chain's, **or none** (pre-EIP-155 legacy; open point O1) |
| `signature` | the sender does not recover: r or s zero or ≥ n, s > n/2 (EIP-2), y-parity not 0/1, or ecrecover fails |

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
| `authority_is_sender` | an authorization tuple of any type-4 transaction in the block recovers to an authority that is also the sender of any transaction in the block, in either order, **including the transaction's own sender** (self-sponsored). A tuple that does not recover is ignored (execution skips it too). Recovery is attempted whatever the tuple's chain id or nonce |

**Stage 4: the parent state, per transaction in block order**

| Id | Refused when |
|---|---|
| `sender_code` | the sender's parent-state code is non-empty, **including an EIP-7702 delegation designator** (`0xef0100 ‖ address`). Checked at the sender's first transaction |
| `nonce` | the transaction's nonce is not the sender's expected nonce: the parent nonce for its first transaction, the previous one's + 1 after that (gaps, repeats, too low) |

**Stage 5: the parent state, per sender**

| Id | Refused when |
|---|---|
| `balance` | `Σ (gasLimit · maxFeePerGas + value + blobGas · maxFeePerBlobGas)` over the sender's transactions `>` the sender's **parent** balance. No credit from the block (section 4). Absent account: balance 0, nonce 0, no code |

### 3.3 Evaluation order (which id a refusal reports)

A block can fail several conditions; the reported id MUST be the first by this order:

1. Stage 0 over the whole block, by transaction index; within one transaction in the table's order.
2. Stage 1 over the whole block, by transaction index; within one transaction in the table's order.
3. `block_gas`.
4. `authority_is_sender` (reported at the lowest index of a type-4 transaction carrying such a tuple).
5. Stage 4 by transaction index; at one index `sender_code` before `nonce`.
6. `balance`: the failing sender whose first transaction has the lowest index.

So a later stage never outranks an earlier one, whatever the indices: a chain-id error at transaction 9 outranks a
fee-cap error at transaction 0 (`order_envelope_before_transaction`), and a nonce gap at transaction 3 outranks
an unpayable sender at transaction 0 (`order_state_before_balance`).

Why this order: stage 0 is what every client does before it has a sender (gov5 recovers every sender first,
`internal/deferred_includable.go:139-177`; n42-26 decodes and checks chain ids first, `el/deferred.rs:271-292`;
rs decodes at conversion and recovers before `check_includable`). Within stage 1 the fee checks follow
evm2's and gov5's `CheckEip1559TxGasFeeCap` (tip, then base fee), and the gas checks evm2's `prepare` order
(intrinsic, floor, cap). rs's `fault_order` (`bin/n42/src/follower_import.rs:1180-1194`) is the model for a total
order; the order above changes rs in three places (section 14.1).

O1 (open): rs's and n42-26's executors accept a pre-EIP-155 legacy transaction (evm2 `legacy.rs:40`,
`allow_missing = true`). Refusing it is sound (it only refuses more) and keeps the signer question out of the
cross-client rule. If n42-90 prefers to admit it, `chain_id` becomes "carries a chain id other than the chain's"
and the vector `refuse_legacy_without_chain_id` flips to accept.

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

gov5 and n42-26 drop their in-block credit (`deferredSender.credit`, `internal/deferred_includable.go:219-244,
341-345`; `SenderPlan::credit`, `deferred_check.rs:295-316, 389-391`). rs never had one.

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
n42-26's checks omit it, while gov5's executor refuses it (`internal/state_transition.go:540-546`) — gov5 shape 5.

## 8. Soundness argument: passes ⇒ importable

Let a block pass the check against parent state S. Execution runs its transactions in order on S, then the
post-block system calls and withdrawals.

1. **Per-transaction validity.** Every condition execution checks on a transaction alone (evm2 `prepare`:
   `ethereum/mod.rs:283-430`; gov5 `preCheck` and `TransitionDb`, `state_transition.go:447-546`) is a stage-0/1 id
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
5. **After the transactions.** System calls and withdrawals cannot fail on a P1 state (section 9, rows
   `*ContractCall`, `IncrementBalanceFailed`).
6. A transaction that reverts or halts is not a block failure; its nonce advances and its fee is charged.

Hence execution succeeds. The argument holds only if every client's check and executor compute the same
intrinsic gas, floor, initcode cap and recovery: the vectors pin those numbers; anything outside them is what the
gate of section 3.1 is for.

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
| `External(_)`, other | **to be enumerated by rs** (the N42 handler registry: fast transfer, parallel paths) — finding F1 |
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
| `DepositRequestDecode` | P1 has no deposit contract in its alloc; only a log from the configured deposit address is decoded. **To be confirmed by rs** which address reth's executor reads on P1 — finding F2 |
| `IncrementBalanceFailed` | withdrawals credit; an overflow needs ~2^256 wei |
| `Other(_)`, `InvalidTx` from N42's executor glue (`n42_evm.rs:91`, `graft_fold`) | local; **to be enumerated by rs** — part of F1 |

### 9.2 gov5 (read-only, `641d5153`)

`internal/state_transition.go`: `preCheck` (`:459-500`): nonce too high / too low / max (`:460-471` →
`nonce`, `nonce_max`), EIP-3607 with the delegation exception (`:473-481` → `sender_code`), fee cap and tip
(`:484-490`, `:447-457` → stage 1), blob fee cap (`:491-497` → `tx_type`), `buyGas` insufficient funds (`:398-423`
→ `balance`); `TransitionDb`: intrinsic gas (`:530-537` → `intrinsic_gas`), floor (`:540-546` → `floor_gas`);
`applyAuthorizations` never returns an error (`:731-817`). **To be confirmed by gov5:** top-level initcode over
131,072 bytes (gov5 enforces it in Engine API payload validation, `internal/api/engine_payload_validation.go:374-389`,
which the HotStuff import may not run; the rule refuses it anyway); `empty_authorization_list` at execution;
whether gov5's executor has any regular-gas cap (`execution_gas_cap`); and gov5's block-level errors.

### 9.3 n42-26 (read-only, `9b75e13`)

n42-26 executes with evm2 (`vendor/dependency-repairs/evm2-66687c18`), so section 9.1's table applies to its
executor. **To be confirmed by n42-26:** its own handler glue and block-level errors.

### 9.4 Findings

- F1: rs's `External(_)` handler errors and executor glue errors are not enumerated here.
- F2: the deposit-request decode on P1 (which contract address, if any).
- F3: "recoverable authorization" must be identical in every client (`authority_is_sender`): EIP-7702's
  signature bounds (y-parity 0/1, 0 < r < n, 0 < s ≤ n/2). A client that recovers a high-s tuple refuses a block
  the others accept (a liveness split, not a safety hole). Needs a vector (`authority` with a high-s tuple); not
  in schema 1.

### 9.5 Differential fuzz (specified; not implemented in this branch)

Property: **passes the check ⇒ imports**, on adversarial blocks, not builder-made ones. Generator: a parent state
of 4-16 accounts (random nonces, balances near the boundaries, code ∈ {empty, `0x5f00`, a designator, a
reverting contract}), and 1-12 transactions drawn per slot from every type 0/1/2/4, with fields mutated around
each boundary of section 3.2 (±1 on gas, fee, value, nonce; calldata sizes at the floor and cap; authorizations by
senders, by non-senders, self-sponsored, stale, high-s, r = 0; value transfers to fresh accounts and to accounts
delegated in the block; creations at and over the initcode cap). For each block: run the client's check; if it
passes, execute with the client's own executor on the same state; report every block that passes and fails, with
the executor's error (a counterexample), and every block the check refuses with an id other than the reference's.
Cross-client: run the same seeds through every client's check (the vector schema is the exchange format) and
report disagreements. rs's harness: the builder harness of `test/p1-block-gas-declared-vs-used`
(`/data/n42-build/wt-blockgas`) drives `N42EvmConfig`'s executor on a mock state; the fuzz adds the generator and
calls the check under test (today `check_includable`, after section 14.1 the P1 path's check).

## 10. The three pins today

Columns: what runs **on the P1 validator path** before the Round-1 vote. rs's direct path is a separate column:
it exists, but P1 does not run it. gov5 and n42-26 columns are read from their code; the coordinator is asking
both to confirm.

rs pin: `62b7df3b3`. rs's P1 validator path uses the JSON Engine API, whose `new_payload_checked` drops the
early `checked` answer (`crates/n42/h2-el-rpc/src/engine.rs:1666-1680`; default
`crates/n42/h2-execution/src/el.rs:540-546`), so the Round-1 vote waits for the import (`BlockImported`); the
check runs only on the direct-import path (`import_foreign_block`, `bin/n42/src/follower_import.rs:1896`,
`timed_check` at `:1735`, `N42_FOLLOWER_DIRECT_IMPORT`), which P1 does not use. gov5 pin `641d5153`
(`internal/deferred_includable.go`, called before the vote at `internal/sync/rpc_block_push.go:174`). n42-26
pin `9b75e13` (`crates/n42-consensus-service/src/deferred_check.rs`, called from
`crates/n42-node/src/el/deferred.rs:262-350`, verdict to the engine at
`crates/n42-consensus-service/src/orchestrator/mod.rs:4132-4157`).

| Id | rs P1 path | rs direct path (`follower_import.rs`) | gov5 P1 path (to be confirmed by gov5) | n42-26 P1 path (to be confirmed by n42-26) |
|---|---|---|---|---|
| `vote_gate_executed` | yes: Round 1 on import (el.rs:540-546) | no: Round 1 on the check | no: Round 1 on the check (`NotifyBlockChecked`, `hotstuff/service.go:1795`) | no: Round 1 on the check (`orchestrator/mod.rs:4140`) |
| `tx_decode` | execution decides | conversion, before the check | decode on receipt | `el/deferred.rs:274-281` |
| `tx_type` | execution decides | blob `:1074-1076` and consensus gates (`engine-types/src/consensus.rs:233-247`) | blob only `:191-194` | blob only `deferred_check.rs:255-259` |
| `chain_id` | execution decides | `:1063-1070` (none: accepted) | in `transaction.Sender` `:165-168` | `el/deferred.rs:286-291` (none: accepted) |
| `signature` | execution decides | recovery before the check | `:165-168` | `deferred_check.rs:234-242` |
| `priority_fee_above_fee_cap` | execution decides | `:1085-1089` (after the base fee) | `:205`, `state_transition.go:448` | `:262-266` |
| `fee_cap_below_base_fee` | execution decides | `:1078-1084` | `:205`, `state_transition.go:452` | `:267-273` |
| `empty_authorization_list` | execution decides | `:1090-1094` | **no** | **no** |
| `initcode_size` | execution decides | **no** | **no** | **no** |
| `nonce_max` | execution decides | **no** | `:314-317` (state nonce) | `:370-374` |
| `intrinsic_gas` | execution decides | `:1111-1123` (with the floor) | `:212-218` | `:277-294` |
| `floor_gas` | execution decides | folded into `intrinsic_gas` | **no** | **no** |
| `execution_gas_cap` | execution decides | **no** | **no** | **no** |
| `block_gas` | execution decides | `:937-942` (sum after stage 1) | `:187-190` (prefix sum, first) | `:249-254` (prefix sum, first) |
| `authority_is_sender` | execution decides | **no** | **no** | **no** |
| `sender_code` | execution decides (designator allowed) | **no** | `:302-306` (designator refused) | `:354-361` (designator refused) |
| `nonce` | execution decides | `:1104-1118`, `:1231-1240` | `:310-313` | `:365-369` |
| `balance` | execution decides | `:1241-1250` (parent only) | `:319-348` **with in-block credit** (`:219-244`) | `:376-396` **with in-block credit** (`:295-316`) |
| overflow refusals | n/a | saturating (refuses) | `:323-339` | `:376-386` |

rs today against the vectors: its direct-path check disagrees with 23 of 74 (section 16). On P1 rs runs no
check, so for rs the vectors describe the check it must add (section 14.1).

## 11. What happens when a voted block fails execution

### 11.1 The consequence (gov5's trace, confirmed by n42-26)

A block that passes a client's pre-vote check and fails execution gets a PrepareQC from every member that votes on
the check (gov5 and n42-26 today). Members lock on the PrepareQC; the import fails everywhere, so no CommitVote
(A13) and no CommitQC; every later TC carries the lock as its high QC; a leader must extend the locked block, whose
child cannot be built or checked (its header must carry the unexecutable block's execution fields). The lock only
rises, every TC re-supplies the block, no skip exists; n42-26's trace finds the only way out an unsupported
fleet-wide journal wipe. **One Byzantine leader halts the chain permanently, with no fork.** On the pinned trio a
Byzantine leader plus gov5 (one member) plus n42-26 (two members) is a quorum of four.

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

gov5: `NotifyBlockRejected` withdraws the check evidence of a block that failed on import
(`internal/consensus/hotstuff/service.go:1778-1787`, `proposal.go:812-829`); the lock behaviour is section 11.1
(gov5's own trace). n42-26: a refused check withholds Round 1 (`orchestrator/mod.rs:4144-4147`); its exit trace is
section 11.1. Exact file:line of the lock path: **to be confirmed by gov5 and by n42-26.**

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
| n42-26 | "REJECTING block: its deferred execution fields" | n42-26 (to be cited by n42-26) |
| rs, execution layer | `deferred execution: header carries {got:?} for parent {parent}, this node executed {expected:?}` | `crates/n42/engine-types/src/hotstuff_consensus.rs:291` |
| rs, validator | `execution layer rejected a block` (no proposer field yet) | `crates/n42/h2-node/src/service.rs:5426` |

## 14. Obligations

### 14.1 rs

1. **Keep** voting after execution (`vote_gate_executed` is rs's behaviour today).
2. **Add** the check on the P1 validator path as the other necessary condition of Round 1: run it on the payload
   before (or beside) execution, release Round 1 only when both the check passed and the import is VALID, and
   refuse the vote, with the check id, when the check fails even if execution succeeds. (Today rs runs no check
   on P1; the direct path's `check_includable` is the implementation to lift, with the changes below.)
3. Change the check to the rule: add `sender_code`, `authority_is_sender`, `initcode_size`, `nonce_max`,
   `floor_gas` (split from `intrinsic_gas`), `execution_gas_cap`, the missing-chain-id refusal (O1), and the
   evaluation order of section 3.3 (stage 0 before stage 1; intrinsic gas into stage 1; the priority check before
   the base-fee check; `balance` ties by lowest first index instead of by message).
4. **Builder rules** (P1): every block it proposes passes the check (property test A). Today the builder keeps
   gas by declared limits and a parent-only ledger (`crates/n42/engine-types/src/includability.rs`); add the
   refusal of code-bearing senders, of any transaction whose authority is a sender of the block (and of a sender
   that is an authority already in the block), and of the floor and the cap.

### 14.2 Every client

- Implement the check (section 3.2) and the gate (section 3.1) identically; report refusals by check id.
- **Property test A:** for random pools, the builder's block always passes the check.
- **Property test B:** adding to a passing block a candidate the check refuses either makes the client's own
  execution fail, or is refused for the id the check states (no refusal without a cause the vectors name).
- Pass the vectors (section 16) by outcome and check id.
- The differential fuzz of section 9.5.

### 14.3 gov5 and n42-26

Drop the in-block credit; add `empty_authorization_list`, `initcode_size`, `floor_gas`, `execution_gas_cap`,
`authority_is_sender`, the missing-chain-id refusal (O1); move `block_gas` after stage 1 (from a prefix test at
each transaction to the sum); gate Round 1 on the node's own execution as well (`vote_gate_executed`).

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

Generator: `crates/n42/engine-types/examples/p1_includability_vectors.rs`. Keys:
`secret = keccak256("n42-p1-includability-key" ‖ utf8(label))` for the labels in the file's `keys`; secp256k1
signing is RFC 6979, so the file is byte-reproducible (sha256
`33f7bec5ecc86989cce3cc5875e66993cb3d815bd3487b5bf12299a5391229ec`). Each vector's expected result is computed by a
reference transcription of section 3 (`reference_check`) and checked against a hand-written expectation; the
generator refuses to print a file where they differ, and one where any id lacks a refuse vector.

Each vector: `header` (number, timestamp, gasLimit 480,000,000, baseFeePerGas 1 gwei), `parentState` (address →
nonce, balance, code), `transactions` (raw EIP-2718 hex), `expected` (`accept`, or `refuse` with `check` and an
informative `index`). Compare by outcome and check id.

Coverage: every id has refuse vectors and every boundary an accept on the other side: one wei short
(`refuse_balance_one_wei_short`), the gas sum at the limit and +1 (`accept_block_gas_at_limit`,
`refuse_block_gas_over_by_one`), three 170M transfers, fund-then-spend, delegated and real-code senders,
authority/sender in both orders and self-sponsored, nonce gaps and duplicates, intrinsic boundaries (transfer
21,000, self-transfer 12,000, access list 29,228, one authorization 22,816), the floor (256 bytes: 31,384), the
initcode cap, the 2^24 cap (16,777,176 accepted, 16,777,240 refused), the order rules (`order_*`), and gov5's five
shapes (`gov5_shape*`).

rs's direct-path check against the vectors (`bin/n42/src/follower_import_p1_vectors.rs`, which states that P1
does not call that check today): 51 agree, 23 disagree, listed and asserted exactly:

| Vector | rule | rs today |
|---|---|---|
| `refuse_legacy_without_chain_id` | `chain_id` | accept |
| `refuse_initcode_over_cap` | `initcode_size` | accept |
| `refuse_nonce_max` | `nonce_max` | accept |
| `refuse_floor_gas_short`, `gov5_shape5_gas_between_intrinsic_and_floor` | `floor_gas` | `intrinsic_gas` |
| `refuse_execution_gas_over_cap`, `gov5_shape5_floor_over_cap` | `execution_gas_cap` | accept |
| `refuse_authority_then_sender`, `refuse_sender_then_authority`, `refuse_sender_then_authority_next_nonce`, `refuse_self_sponsored_authorization`, `refuse_self_sponsored_authorization_alone`, `gov5_shape4_authority_then_sender`, `gov5_shape4_self_sponsored` | `authority_is_sender` | accept |
| `gov5_shape3_credit_to_payee_delegated_in_block` | `authority_is_sender` | `balance` |
| `refuse_sender_with_code`, `refuse_delegated_sender`, `refuse_delegated_sender_second` | `sender_code` | accept |
| `order_envelope_before_transaction`, `order_transaction_lowest_index`, `order_within_transaction` | `chain_id`, `intrinsic_gas`, `priority_fee_above_fee_cap` | `fee_cap_below_base_fee` |
| `order_authority_before_state`, `order_code_before_nonce` | `authority_is_sender`, `sender_code` | `nonce` |

Of these, 16 are soundness gaps (rs's direct path would vote for a block that cannot execute, or that the rule
refuses for the criterion): every `authority_is_sender` and `sender_code` row, `refuse_initcode_over_cap`,
`refuse_nonce_max`, both `execution_gas_cap` rows; the rest differ only in id or are O1.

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

**Where the rule may still be unsound or split.** (1) F3: "recoverable" must be pinned per EIP-7702's signature
bounds, else clients split on high-s tuples. (2) The rule is sound only if the clients' intrinsic gas, floor and
caps are the same numbers as their executors'; the vectors pin the boundaries, but gov5's EIP-8038 / EIP-7981
access-list prices and the 7,816 per authorization should be re-derived by gov5 from its executor, not from rs's
generator. (3) F1, F2: rs's executor errors outside evm2's `HandlerError` set are not yet enumerated. (4) The
`block_gas` argument assumes P1's header gasLimit stays below 2^32 − 1; a profile that raises it needs a
per-transaction total-cap check. The gate of section 3.1 is what keeps any residual gap from halting the chain.
