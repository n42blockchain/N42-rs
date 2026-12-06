# EIP matrix for N42 Profile 1 (three clients)

Status: DRAFT round 2, 2026-12-06 (round 1 on main `7267b3a2b`; round 2 applies gov5's corrections and adds the P256 split). Read-only; no test was run for this file. Columns read at: rs `origin/main` `d688a5271`
(reth v2.11.0 `b9abbcc1`, evm2 `66687c18` vendored with the EIP-8282 switch); gov5 `origin/main` `88ec2bf1`
(column `/data/blockchain/gov5-work/p1mixed/EIP-MATRIX-gov5-88ec2bf1.md`); n42-26 `origin/main` `3d16f233` (column
`/data/n42-build/audit-notes/devnet/eip-matrix-n42-26.md`). Chain: chain 94's Profile-1 replay genesis
(`n42Profile: 1`, every fork through `amsterdamTime` at 0, `blobSchedule` cancun/prague/osaka only, gasLimit
30,000,000, `blockIntervalMs` 8000, deferred depth 1). Sources: `docs/MIXED_PRODUCTION_STANDARD.md`,
`docs/GLAMSTERDAM_EXECUTION_PARITY.md`, `docs/P1_INCLUDABILITY_DRAFT.md`, EIP-7773 (Glamsterdam meta) and EIP-8081
(Hegota meta, Draft) as published on 2026-12-06.

Client cells: **ON** active on Profile 1 · **OFF** implemented, off on Profile 1 · **NO** not implemented · **n/a**
nothing for an execution client to do. Marks: **ALREADY ON** · **ADOPT** (next N42 fork) · **TRACK** · **NOT SUITABLE**.

## (a) Where the clients differ today (each splits the chain if a transaction exercises it)

The code-level comparison of precompiles, warm set, system contracts and execution parameters is
`docs/P1_EXECUTION_SURFACE.md` (round 2: gov5's corrections from
`/data/blockchain/gov5-work/p1mixed/EVM-ADDRESSES-gov5-88ec2bf1.md`, n42-26's surface from
`/data/n42-build/audit-notes/devnet/precompiles-p1-n42-26.md`). The two live splits come first.

1. **P256VERIFY 0x100 input length (live split, gov5 against both Rust clients).**
   - gov5's `p256Verify.Run` zero-pads input shorter than 160 bytes and ignores bytes past 160
     (`internal/vm/contracts_p256.go:78-85`).
   - EIP-7951 and evm2 (rs and n42-26) return empty output for any length other than 160: rs
     `vendor/dependency-repairs/evm2-66687c18/src/precompiles/secp256r1.rs:65-67` (`verify_impl_with_crypto`),
     where `p256_verify_inner` (`:42-50`) returns `Bytes::new()`.
   - Effect: a 161+ byte input whose first 160 bytes verify, or a short input that verifies once zero-padded,
     returns 1 on gov5 and empty on rs and n42-26. Gas is the same (6,900).
   - gov5's fix is branch `fix/p256-input-length` @ `72084790`. When it activates is n42-b2's decision.
2. **0x…0302 randomness precompile (live split, n42-26 only).**
   - n42-26 installs it at every spec, Profile 1 included (`crates/n42-execution/src/evm_factory.rs:15-39,126`),
     and it is warm at transaction start.
   - rs has none. gov5 gates it off on chain 94: dispatch `evm.go:99`, warm list `contracts.go:285`, refusal
     `profile1_validate.go:240`.
   - Any CALL, or BALANCE/EXTCODE*, of 0x0302 differs.
   - n42-26's PR `fix/p1-no-randomness-precompile` removes it on Profile 1 (18 precompiles, as in rs and gov5).
3. **Same state, different mechanics (no split with canonical code; no vector exercises the corner).**
   - End-of-block order: gov5 runs 6110, 7002, 7251 (`state_processor.go:337`), then rewards in Finalize (`:362`).
     evm2 runs 6110, the reward withdrawals, then 7002 and 7251.
   - System contract without code: evm2 calls 2935/7002/7251 without a code check. gov5 skips 2935
     (`blockhelp.go:304`) and makes the block invalid for 7002/7251 (`blockhelp.go:375-381`). Moot on chain 94,
     where all four contracts hold canonical code.
   - COINBASE during the 7002/7251 calls: 0xff..fe in gov5 (`execution_chain_policy.go:34`); the block's leader
     in evm2, which keeps the block environment. gov5 also warms the precompiles and that coinbase for these
     calls; evm2 warms only the contract (`evm/system.rs:148`). The canonical code reads neither.
   - 4788: a system call in rs and n42-26, a direct two-slot write in gov5 (`blockhelp.go:211-222`), with the same
     slots and value (V3).
4. **No cross-client vector yet**: EIP-2537 BLS; 0x0a KZG; the 7702 run-time authorization out-of-gas.
   - KZG behaves the same by code: 50,000 charged first, exactly 192 bytes, a version-0x01 hash that must match,
     non-canonical field elements rejected (c-kzg in rs), 4096‖BLS_MODULUS on success, all gas on failure.
   - 7702 run-time out-of-gas behaves the same by code: the applied authorizations and recipient charges revert
     (their warmth with them), the sender's nonce bump stays, execution gas is burned, and the state-gas reservoir
     is refunded to the sender (evm2 `ethereum/eip7702.rs:192-200`, `mod.rs:720-749`; gov5
     `state_transition_amsterdam.go:206-244`, `vm/state_gas.go:91-97`).
   - V11 covers 7823/7883/7951/7939/8024/7843/8038/8037/8246 (n42-26 `profile1_vectors.rs:1744`); it does not cover
     P256 input lengths other than 160.
5. **Checked equal in all three.** The other 17 standard precompiles and their gas; the warm set apart from 0x0302;
   EIP-6110 strict layout (gov5 `vm/eips_pectra.go:324-430`, commit `39d8b524`; evm2 `execution.rs:338-381`), on the
   mainnet deposit address, which has no account on chain 94.
   - EIP-2780 intrinsic gas: 12,000, 15,000 for a call, 21,000 with value, +12,000 for a create.
   - Access lists: 4,180 per address and 4,048 per key; 7,816 per authorization.
   - Floor: 2780 base + 64 per calldata byte and per access-list byte (20 per address, 32 per key), refused in the
     pool, the vote check and execution; max(intrinsic, floor) > 2^24 refused.
   - EIP-8037: CPSB a fixed 1,530; total cap 2^32-1; regular cap 2^24.
   - EIP-7934 not applied, 64 MiB `maxBlockBytes`; 7954 caps.
   - 7702 authority warming: after the chain-id, nonce-overflow and signature checks, before the code and nonce
     checks (evm2 `eip7702.rs:240-262`, gov5 `:325`). A delegated `to`'s target is charged 100 then the 2,900 cold
     premium, and then warmed.
   - P1 block rules: `sender_code`, `authority_is_sender`, `chain_id`.
   - 8282 off in all three; base fee burned; types 0/1/2/4 only.
   - Header-fed values: PREVRANDAO = 0 (mixHash 0), SLOTNUM = block number, COINBASE = the view leader.

   Pool and RPC only:
   - All three pools now refuse a gas limit under the floor, so G7 is closed.
   - EIP-7910 `eth_config`: rs refuses it on native chains (`bin/n42/src/native_rpc.rs`); gov5 serves it; n42-26
     has no handler.

## (b) What would switch on by time, and how each client keeps it off on chain 94

There is no reth upgrade. reth v2.11.0 (alloy-hardforks 0.4.11/0.4.12) knows four forks that the chain-94 genesis
does not schedule. evm2 `66687c18` knows no fork after Amsterdam (`SpecId::NEXT = AMSTERDAM`). reth schedules only
the time keys present in the genesis (rs `crates/chainspec/src/spec.rs:1019-1046`, n42-26 reth `spec.rs:891-897`).

| Fork | Would turn on | rs | gov5 | n42-26 |
|---|---|---|---|---|
| BPO1-BPO5 (EIP-7892) | blob parameter steps | `bpo*Time` keys refused: closed key list (`qmdb-reth/src/profile1.rs:46`); `blobSchedule` limited to cancun/prague/osaka by AM39 (`profile1_digest.rs:56`) | refused if non-nil (`profile1_validate.go:236-237`, in `profile1RefusedFieldSet`); nil time = never | key refused (`profile1/config.rs:21-47`); `blobSchedule` keys (`am39.rs:254-264`) |
| reth's Amsterdam | 7928 BAL in header/payload; Engine V5/V6 rules | filtered from reth's list on P1 (`spec.rs:1039`); evm2 raised by `N42EvmConfig::spec_at` (`n42_evm.rs:469`) | n/a (gov5's Glamsterdam = `amsterdamTime`; BAL off by `UsesEIP7928AccessList`) | removed (`profile1/mod.rs:681-682`), test `profile1_chain_spec_carries_no_reth_amsterdam` |
| Bogota / Hegota (EIP-8081) | nothing yet (Engine API gating only) | `bogotaTime` not a P1 key | no such field in params | key refused |
| Glaciers, DAO | bombs, DAO state change | block keys not in the P1 list; post-merge | refused | refused |

All three pin the five forks at 0, and the AM39 digest in `extraData` binds them into the genesis hash.
Residual gaps:
- gov5: a manifest-less P1 datadir started with `--chain mainnet*` would skip ValidateProfile1 (gov5 is closing this).
- n42-26: no test asserts the full hardfork set (Bpo*/Bogota rely on the key refusal alone).
- rs: the same as n42-26.
- All three: the digest does not cover compiled-in rules, so an evm2 revision change (Rust) or a constant change
  (gov5) changes chain 94's rules silently. The shared vectors are the only guard.

## The matrix

| EIP | Fork | Subject | rs | gov5 | n42-26 | Fit for N42 (one line) | Mark |
|---|---|---|---|---|---|---|---|
| 2, 7, 8 | Homestead | Homestead rules, DELEGATECALL | ON | ON | ON | base EVM | ALREADY ON |
| 150 | Tangerine | IO repricing, 63/64 rule | ON | ON | ON | base EVM | ALREADY ON |
| 155 | Spurious | replay protection | ON, stricter: no-chain-id legacy refused at block and pool | ON, same (`profile1_tx.go:55`, vote check `deferred_includable.go:213`, pool `txs_pool.go:651`) | ON, same (`deferred_check.rs:545`) | required; also blocks keyless predeploys | ALREADY ON |
| 160, 170 | Spurious | EXP cost, code size cap | ON (170 raised by 7954) | ON | ON | base EVM | ALREADY ON |
| 161 | Spurious | empty-account clearing | ON (QMDB deletes, D4) | ON | ON | keeps QMDB key sets equal (V3) | ALREADY ON |
| 140, 196, 197, 198, 211, 214, 658 | Byzantium | REVERT, bn254, modexp, RETURNDATA, STATICCALL, status | ON | ON (bn254 Istanbul prices) | ON | base EVM | ALREADY ON |
| 145, 1014, 1052 | Constantinople | shifts, CREATE2, EXTCODEHASH | ON | ON | ON | base EVM | ALREADY ON |
| 152, 1108, 1344, 1884, 2028, 2200 | Istanbul | blake2, bn254 price, CHAINID, SLOAD, calldata, SSTORE | ON | ON | ON | base EVM | ALREADY ON |
| 100, 649, 1234, 2384, 3554, 4345, 5133, 3675 | Byz..Paris | difficulty, bombs, the merge | n/a (difficulty 0) | ON (block forks 0) | ON | no PoW; post-merge header rules | ALREADY ON |
| 2565, 2929, 2930 | Berlin | modexp price, cold access, access lists | ON | ON | ON | base EVM | ALREADY ON |
| 2718 | Berlin | typed envelope | ON, types 0,1,2,4 | ON, same (0x05, 0x50-5F refused) | ON, same | type set closed by P1 | ALREADY ON |
| 1559 | London | base fee | ON (parent's gasUsed as written; burned) | ON, same | ON, same | works under deferred execution | ALREADY ON |
| 3198, 3529, 3541 | London | BASEFEE, refund cap, 0xEF reject | ON | ON | ON | base EVM | ALREADY ON |
| 3607 | London | reject sender with code | ON, stricter: `sender_code` refuses delegated senders | ON, same | ON, same | deferred validity needs it; see (c) | ALREADY ON |
| 4399 | Paris | PREVRANDAO | ON, returns 0 (mixHash 0) | ON, returns 0 (mixHash forced 0) | ON, returns 0 | no on-chain randomness | ALREADY ON |
| 3651, 3855, 3860 | Shanghai | warm coinbase, PUSH0, initcode cap | ON (cap = 7954's) | ON | ON | base EVM | ALREADY ON |
| 4895 | Shanghai | withdrawals | ON (block reward credited as withdrawals, no EVM call) | ON (direct `AddBalance` in Finalize, committed by withdrawalsRoot; same state) | ON (as rs) | carries the reward | ALREADY ON |
| 1153, 5656, 6780 | Cancun | TSTORE, MCOPY, SELFDESTRUCT same-tx | ON | ON | ON | 6780 in V11 | ALREADY ON |
| 4788 | Cancun | beacon root | ON (system call; committee link) | ON (direct two-slot write) | ON (system call) | committee evidence link; same state (V3) | ALREADY ON |
| 4844, 7516 | Cancun | blob tx, BLOBBASEFEE; KZG 0x0a | 4844 OFF; 7516 ON; 0x0a live | same | same | blobs off; 0x0a harmless | NOT SUITABLE |
| 7691, 7840, 7892, 7918, 7594, 7872 | Pra..Osaka | blob throughput, schedule, BPO, bound, PeerDAS | n/a (BPO keys refused) | n/a | n/a | blobs off | NOT SUITABLE |
| 7044, 7045, 7514, 7549, 7917 | Cancun..Osaka | consensus-layer only | n/a | n/a | n/a | no beacon chain | NOT SUITABLE |
| 2537 | Prague | BLS12-381 precompiles | ON | ON | ON | contracts can check committee BLS; no shared vector (a4) | ALREADY ON |
| 2935 | Prague | history in state | ON (call; no code check) | ON (call; skipped without code, `blockhelp.go:304`) | ON (as rs) | stateless BLOCKHASH source; code present on 94 | ALREADY ON |
| 6110 | Prague | deposit requests | ON (strict layout; no deposit code) | ON (strict, 576 bytes, `eips_pectra.go:324-430`) | ON (strict) | inert on chain 94 (no account at the mainnet deposit address) | ALREADY ON |
| 7002, 7251 | Prague | withdrawal / consolidation requests | ON (no consumer; COINBASE = leader) | ON (no code or a failed call invalidates the block; COINBASE = 0xff..fe) | ON (as rs) | harmless; order and call context differ, same state (a3) | ALREADY ON |
| 7685 | Prague | requests hash | ON (deferred, AM25) | ON | ON | deferred like the roots | ALREADY ON |
| 7623 | Prague | calldata floor | ON (as 7976) | ON (as 7976) | ON (as 7976) | includability `floor_gas` | ALREADY ON |
| 7702 | Prague | set-code transactions | ON, restricted (§5) | ON, restricted | ON, restricted | limited by deferred validity; see (c) | ALREADY ON |
| 7692 bundle (3540, 3670, 4200, 4750, 5450, 6206, 7480, 663, 7069, 7620, 7698) | (EOF, dropped) | EVM object format | NO | OFF (`eofTime` refused) | NO | dropped by Ethereum | NOT SUITABLE |
| 7823, 7883 | Osaka | modexp bound and price | ON | ON | ON | V11 b1 | ALREADY ON |
| 7825 | Osaka | tx gas cap 2^24 | ON as 8037's regular cap | same | same | bounds a tx in the vote check | ALREADY ON |
| 7934 | Osaka | 8 MiB RLP block cap | OFF (AM2; 64 MiB `maxBlockBytes`) | NO (64 MiB) | OFF (64 MiB) | N42 has its own byte bound | NOT SUITABLE |
| 7935 | Osaka | default gas limit | n/a (A23 constant) | n/a | n/a | gas limit is a chain constant | NOT SUITABLE |
| 7939 | Osaka | CLZ | ON | ON | ON | V11 b3 | ALREADY ON |
| 7951 | Osaka | secp256r1 precompile | ON (length must be 160, evm2 `secp256r1.rs:65`) | ON, **non-standard input length**: zero-pads short input, ignores bytes past 160 (`contracts_p256.go:78-85`; fix `72084790`) | ON (as rs) | phone passkeys; live split (a1) | ALREADY ON |
| 7642, 7910 | Osaka | eth/69, eth_config | n/a; 7910 refused on native | n/a; 7910 served | n/a; 7910 none | no devp2p on the fleet; RPC only | TRACK |
| 2780 | Amsterdam | resource-based intrinsic gas | ON | ON | ON | modelled in the vote check | ALREADY ON |
| 7708 | Amsterdam | ETH transfer logs | ON | ON | ON | V10/V10b | ALREADY ON |
| 7778 | Amsterdam | pre-refund block gas | ON | ON | ON | part of 8037 settlement | ALREADY ON |
| 7843 | Amsterdam | SLOTNUM | ON (= block number) | ON (= block number) | ON (= block number) | V11 b4-5 | ALREADY ON |
| 7928 | Amsterdam | block access lists | OFF (element 22 absent) | OFF | OFF | would speed import and phone re-execution; needs a header field (v1.5) | TRACK |
| 7954 | Amsterdam | code 64 KiB / initcode 128 KiB | ON | ON | ON | V4 C6 | ALREADY ON |
| 7976, 7981 | Amsterdam | floor raise, access-list cost | ON | ON | ON | includability constants | ALREADY ON |
| 7997 | Amsterdam | deterministic factory | NO | NO | NO | tooling expects it; keyless route impossible on P1, so a fork-time insert | ADOPT |
| 8024 | Amsterdam | DUPN/SWAPN/EXCHANGE | ON | ON | ON | V11 b3 | ALREADY ON |
| 8037, 8038 | Amsterdam | state creation / access gas | ON (CPSB 1530 fixed) | ON (1530 fixed) | ON | V5, V11, R1-R3 | ALREADY ON |
| 8246 | Amsterdam | SELFDESTRUCT burn removed | ON | ON | ON | V10b, V11 b7 | ALREADY ON |
| 8282 | Amsterdam | builder requests | OFF (`n42_evm.rs:287`) | OFF | OFF | ePBS plumbing; no builders | NOT SUITABLE |
| 7904, 7907 | (dropped from Amsterdam) | repricing, code metering | NO | NO | NO | 7907 is back as a Hegota PFI, see below | TRACK |
| 7495, 7688, 7916, 7732, 8045, 8061 | Amsterdam | SSZ, ePBS, CL churn | n/a | n/a | n/a | consensus layer only | NOT SUITABLE |
| 7805 | Hegota (SFI) | FOCIL | NO (reth plumbing unused) | NO | NO | beacon fork-choice; HotStuff would need its own | TRACK |
| 8141 | Hegota (SFI) | frame transaction (AA, PQ signatures) | NO (0x06 invalid) | NO (no 0x06; gov5's own PQ tx type 0x05, Falcon/Dilithium, refused on P1) | NO | validation runs code: undecidable at depth 1 | TRACK |
| 8250, 8272 | Hegota (CFI) | keyed nonces, recent roots for frames | NO | NO | NO | only with 8141 | TRACK |
| 3298, 4758 | Hegota (CFI) | drop refunds; deactivate SELFDESTRUCT | NO | NO | NO | simplifies gas; follow Ethereum | TRACK |
| 5920 | Hegota (CFI) | PAY opcode | NO | NO | NO | new in-block debit path to recheck (includability §6) | TRACK |
| 7668, 8116 | Hegota (CFI) | drop bloom; replace cumulative receipt fields | NO | NO | NO | change receipts root and the phone receipt | TRACK |
| 7709 | Hegota (CFI) | BLOCKHASH from storage | NO | NO | NO | good for phone re-execution (2935 in state) | TRACK |
| 7906, 7979, 8163, 8173, 8198, 8298, 8360, 7907 | Hegota (CFI/PFI) | new opcodes, code metering | NO | NO | NO | EVM-only; follow Ethereum | TRACK |
| 8131, 8279, 8368, 8372 | Hegota (CFI/PFI) | content floor, BAL floor, CPSB recalibration, state gas limit | NO | NO | NO | change the 8037 prices N42 transfers pay | TRACK |
| 8151, 8253 | Hegota (CFI) | 7702 follow-ups: code-restricted ecRecover; nonce bump of zero-nonce storage accounts | NO | NO | NO | no effect on the P1 7702 limits | TRACK |
| 7819, 7851 | declined | 7702 follow-ups: SETDELEGATE, code-controlled delegation | NO | NO | NO | mid-block delegation change breaks `sender_code` | NOT SUITABLE |
| 8530 | (draft) | PQ **consensus** signatures (XMSS replaces BLS, STARK aggregation); not a tx type | NO | NO (committee BLS12-381, no XMSS) | NO | maps to the HotStuff committee BLS, not to transactions | TRACK |
| 8355 | declined | ML-DSA precompiles | NO | OFF (own PQ precompiles 0x14-0x17, nil) | NO | PQ checks in contracts | TRACK |
| 7862 | declined | delayed state root | n/a (N42 defers all roots) | n/a | n/a | N42 has the stronger form | ALREADY ON |
| 8015, 8077, 8142, 8148, 8205, 8365, 8369, 8383, 7807, 8189, 7975, 8070, 8159, 8178 | Hegota / networking | CL, wire and sync items | n/a | n/a | n/a | no beacon chain, no devp2p on the fleet | NOT SUITABLE |
| N42 0x0302 | N42-only | randomness precompile | NO | OFF (nil, refused) | **ON** | split today (a2); n42-26 PR removes it on P1 | NOT SUITABLE |
| N42 0x0300, 0x0301, 0x14-0x17 | N42-only | gov5 CAS, AI, PQ precompiles | NO | OFF (nil, refused) | NO | not on Profile 1 | NOT SUITABLE |
| N42 0x50 / 0x51 | N42-only | Ed25519 tx / reserved PQ type | OFF (`altSigTx` refused) | NO | OFF | an N42 PQ path would follow 8141's shape | TRACK |

## (c) The reserve-balance change that would lift today's 7702 limits

Today P1 refuses three 7702 uses at the block and in the pool (includability §5):
- a self-sponsored authorization;
- a delegated (or coded) account as sender;
- an authority that also sends in the same block.

The cause: at depth 1 a follower votes before executing. Any call into a delegated account can move its ETH and
nonce, so the account's own later transaction cannot be proven payable from the parent state.

A **reserve balance** closes this gap (Monad's "reserve balance"; Avalanche ACP-209):
- For each delegated sender, execution reverts any call-driven debit that would take its balance below a reserve
  R = min(cap, parent balance).
- The vote check then proves payment against R instead of refusing the sender.
- Fees are exempt, and undelegating removes the reserve.
- Self-sponsoring additionally needs the vote check to model the authorization's nonce bump (+2).

This is an execution rule, so it is an N42 fork item for all three clients at once. It needs a shared vector set:
- a call-driven drain below R reverts;
- the sender's own transaction at R is included;
- a self-sponsored transaction followed by the next transaction from the same sender.

No Ethereum EIP specifies it (the 7702 follow-ups above do not), so no client gets it from reth, evm2 or upstream.
Mark: **TRACK**. It needs an owner decision and is already the open design item in includability §5.1.
