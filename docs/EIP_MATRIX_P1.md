# EIP matrix for N42 Profile 1 (three clients)

Status: DRAFT, 2026-12-06. Read-only; no test was run for this file. Columns read at: rs `origin/main` `d688a5271`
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
`docs/P1_EXECUTION_SURFACE.md`. Its six differing rows are folded in below. One more difference holds only
without code at a system contract: evm2 does not check that 2935, 7002 or 7251 has code; gov5 skips 2935 and
refuses the block for the other two. This is moot on chain 94, where all four contracts carry canonical code.

1. **0x…0302 randomness precompile (not an EIP; the one live split).** n42-26 installs it at every spec, Profile 1
   included (`crates/n42-execution/src/evm_factory.rs`); rs has none (no such address in rs sources); gov5 has it
   but nil on chain 94 and refused if set. A CALL to 0x0302 costs, returns and logs differently on n42-26. The chain-94
   alloc holds nothing at that address. n42-26 proposes removing it on Profile 1 in its next pin, with a cross-checked vector.
2. **EIP-6110 deposit-log layout.** rs and n42-26 (evm2, `execution.rs:338-381`) make a block with a non-canonical
   DepositEvent invalid; gov5 accepts a wrong offset word and trailing bytes (V11 README). All three scan the mainnet
   deposit address `0x00000000219a…05Fa` by default. The chain-94 alloc has no code there and only the mainnet
   deployer's nonce can put code there, so it is unreachable today; it becomes live if any alloc or fork puts code there.
3. **System-call order at the end of a block.** gov5: 6110, 7002, 7251, then rewards. evm2 (rs, n42-26): 6110,
   reward withdrawals, then 7002, 7251. The state is the same because neither request contract reads a reward
   recipient's balance. A split needs a reward recipient that is one of those contracts. No vector covers it.
4. **No cross-client vector yet**: EIP-2537 BLS (gov5 prices listed in its column; n42-26: "not in a gov5 vector") and
   0x0a KZG (live in all three: evm2 has an arkworks/blst backend). V11 now covers 7823/7883/7951/7939/8024/7843/8038/8037/8246/6110
   (n42-26 `profile1_vectors.rs:1744`). The 7702 runtime-authorization out-of-gas (gov5: halts the top frame, no
   refund) has the same structure in evm2 (`ethereum/eip7702.rs:126-175`) but no shared vector.
5. **Not divergences, checked against gov5's flags.** For each item gov5 asked about, rs behaves the same as gov5:
   - Osaka precompile set incl. KZG and P256 0x100; no N42 extras.
   - modexp at 7883 + 7823.
   - Floor: 64/byte, with `floor_gas` and `execution_gas_cap` in the vote check.
   - EIP-8037: CPSB a fixed 1530 (`evm2 version/mod.rs:451`, not derived from the gas limit); total cap 2^32-1; regular cap 2^24.
   - EIP-7934 not applied; 64 MiB `maxBlockBytes`; 7954 caps.
   - EIP-7702: `sender_code` and `authority_is_sender` block rules; pool rounds 6/7 merged in rs and n42-26, and gov5 merged round 6.
   - 4788: a call in rs and n42-26, a direct write in gov5, with the same state (V3).
   - 8282 off in all three.
   - Base fee burned, 1559 from the carried gasUsed.
   - Types 0/1/2/4 only.

   Pool-only: rs (and n42-26) refuse a gas limit under the floor; gov5 now refuses it too (its column, item 3).
   G7 is closed if both columns are right. EIP-7910 `eth_config` (RPC only): rs and gov5 differ in the way the
   standard allows (rs refuses it on native chains, `bin/n42/src/native_rpc.rs`; gov5 serves it); n42-26 has no handler.

## (b) What would switch on by time, and how each client keeps it off on chain 94

There is no reth upgrade. reth v2.11.0 (alloy-hardforks 0.4.11/0.4.12) knows four forks that the chain-94 genesis
does not schedule. evm2 `66687c18` knows no fork after Amsterdam (`SpecId::NEXT = AMSTERDAM`). reth schedules only
the time keys present in the genesis (rs `crates/chainspec/src/spec.rs:1019-1046`, n42-26 reth `spec.rs:891-897`).

| Fork | Would turn on | rs | gov5 | n42-26 |
|---|---|---|---|---|
| BPO1-BPO5 (EIP-7892) | blob parameter steps | `bpo*Time` keys refused: closed key list (`qmdb-reth/src/profile1.rs:46`); `blobSchedule` limited to cancun/prague/osaka by AM39 (`profile1_digest.rs:56`) | refused if non-nil (`profile1_validate.go:227`); nil time = never | key refused (`profile1/config.rs:21-47`); `blobSchedule` keys (`am39.rs:254-264`) |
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
| 155 | Spurious | replay protection | ON, stricter: no-chain-id legacy refused at block and pool | ON, same (`profile1_tx.go:48`) | ON, same (`deferred_check.rs:545`) | required; also blocks keyless predeploys | ALREADY ON |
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
| 4399 | Paris | PREVRANDAO | ON, returns 0 (mixHash 0) | ON (value not examined) | ON | no on-chain randomness | ALREADY ON |
| 3651, 3855, 3860 | Shanghai | warm coinbase, PUSH0, initcode cap | ON (cap = 7954's) | ON | ON | base EVM | ALREADY ON |
| 4895 | Shanghai | withdrawals | ON (block reward as withdrawals) | ON (rewards list) | ON | carries the reward | ALREADY ON |
| 1153, 5656, 6780 | Cancun | TSTORE, MCOPY, SELFDESTRUCT same-tx | ON | ON | ON | 6780 in V11 | ALREADY ON |
| 4788 | Cancun | beacon root | ON (system call; committee link) | ON (direct two-slot write) | ON (system call) | committee evidence link; same state (V3) | ALREADY ON |
| 4844, 7516 | Cancun | blob tx, BLOBBASEFEE; KZG 0x0a | 4844 OFF; 7516 ON; 0x0a live | same | same | blobs off; 0x0a harmless | NOT SUITABLE |
| 7691, 7840, 7892, 7918, 7594, 7872 | Pra..Osaka | blob throughput, schedule, BPO, bound, PeerDAS | n/a (BPO keys refused) | n/a | n/a | blobs off | NOT SUITABLE |
| 7044, 7045, 7514, 7549, 7917 | Cancun..Osaka | consensus-layer only | n/a | n/a | n/a | no beacon chain | NOT SUITABLE |
| 2537 | Prague | BLS12-381 precompiles | ON | ON | ON | contracts can check committee BLS; no shared vector (a4) | ALREADY ON |
| 2935 | Prague | history in state | ON | ON (call at Amsterdam) | ON | stateless BLOCKHASH source | ALREADY ON |
| 6110 | Prague | deposit requests | ON (strict layout; no deposit code) | ON (lenient layout) | ON (strict) | inert on chain 94; layout differs (a2) | ALREADY ON |
| 7002, 7251 | Prague | withdrawal / consolidation requests | ON (no consumer) | ON | ON | harmless; order differs, same state (a3) | ALREADY ON |
| 7685 | Prague | requests hash | ON (deferred, AM25) | ON | ON | deferred like the roots | ALREADY ON |
| 7623 | Prague | calldata floor | ON (as 7976) | ON (as 7976) | ON (as 7976) | includability `floor_gas` | ALREADY ON |
| 7702 | Prague | set-code transactions | ON, restricted (§5) | ON, restricted | ON, restricted | limited by deferred validity; see (c) | ALREADY ON |
| 7692 bundle (3540, 3670, 4200, 4750, 5450, 6206, 7480, 663, 7069, 7620, 7698) | (EOF, dropped) | EVM object format | NO | OFF (`eofTime` refused) | NO | dropped by Ethereum | NOT SUITABLE |
| 7823, 7883 | Osaka | modexp bound and price | ON | ON | ON | V11 b1 | ALREADY ON |
| 7825 | Osaka | tx gas cap 2^24 | ON as 8037's regular cap | same | same | bounds a tx in the vote check | ALREADY ON |
| 7934 | Osaka | 8 MiB RLP block cap | OFF (AM2; 64 MiB `maxBlockBytes`) | NO (64 MiB) | OFF (64 MiB) | N42 has its own byte bound | NOT SUITABLE |
| 7935 | Osaka | default gas limit | n/a (A23 constant) | n/a | n/a | gas limit is a chain constant | NOT SUITABLE |
| 7939 | Osaka | CLZ | ON | ON | ON | V11 b3 | ALREADY ON |
| 7951 | Osaka | secp256r1 precompile | ON | ON | ON | phone passkeys; V11 b2 | ALREADY ON |
| 7642, 7910 | Osaka | eth/69, eth_config | n/a; 7910 refused on native | n/a; 7910 served | n/a; 7910 none | no devp2p on the fleet; RPC only | TRACK |
| 2780 | Amsterdam | resource-based intrinsic gas | ON | ON | ON | modelled in the vote check | ALREADY ON |
| 7708 | Amsterdam | ETH transfer logs | ON | ON | ON | V10/V10b | ALREADY ON |
| 7778 | Amsterdam | pre-refund block gas | ON | ON | ON | part of 8037 settlement | ALREADY ON |
| 7843 | Amsterdam | SLOTNUM | ON (slot = number) | ON | ON | V11 b4-5 | ALREADY ON |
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
| 8141 | Hegota (SFI) | frame transaction (AA, PQ signatures) | NO (0x06 invalid) | NO | NO | validation runs code: undecidable at depth 1 | TRACK |
| 8250, 8272 | Hegota (CFI) | keyed nonces, recent roots for frames | NO | NO | NO | only with 8141 | TRACK |
| 3298, 4758 | Hegota (CFI) | drop refunds; deactivate SELFDESTRUCT | NO | NO | NO | simplifies gas; follow Ethereum | TRACK |
| 5920 | Hegota (CFI) | PAY opcode | NO | NO | NO | new in-block debit path to recheck (includability §6) | TRACK |
| 7668, 8116 | Hegota (CFI) | drop bloom; replace cumulative receipt fields | NO | NO | NO | change receipts root and the phone receipt | TRACK |
| 7709 | Hegota (CFI) | BLOCKHASH from storage | NO | NO | NO | good for phone re-execution (2935 in state) | TRACK |
| 7906, 7979, 8163, 8173, 8198, 8298, 8360, 7907 | Hegota (CFI/PFI) | new opcodes, code metering | NO | NO | NO | EVM-only; follow Ethereum | TRACK |
| 8131, 8279, 8368, 8372 | Hegota (CFI/PFI) | content floor, BAL floor, CPSB recalibration, state gas limit | NO | NO | NO | change the 8037 prices N42 transfers pay | TRACK |
| 8151, 8253 | Hegota (CFI) | 7702 follow-ups: code-restricted ecRecover; nonce bump of zero-nonce storage accounts | NO | NO | NO | no effect on the P1 7702 limits | TRACK |
| 7819, 7851 | declined | 7702 follow-ups: SETDELEGATE, code-controlled delegation | NO | NO | NO | mid-block delegation change breaks `sender_code` | NOT SUITABLE |
| 8530 | (draft) | PQ **consensus** signatures (XMSS replaces BLS, STARK aggregation); not a tx type | NO | NO (gov5 own PQ tx 0x05, refused on P1) | NO | maps to the HotStuff committee BLS, not to transactions | TRACK |
| 8355 | declined | ML-DSA precompiles | NO | OFF (own PQ precompiles 0x14-0x17, nil) | NO | PQ checks in contracts | TRACK |
| 7862 | declined | delayed state root | n/a (N42 defers all roots) | n/a | n/a | N42 has the stronger form | ALREADY ON |
| 8015, 8077, 8142, 8148, 8205, 8365, 8369, 8383, 7807, 8189, 7975, 8070, 8159, 8178 | Hegota / networking | CL, wire and sync items | n/a | n/a | n/a | no beacon chain, no devp2p on the fleet | NOT SUITABLE |
| N42 0x0302 | N42-only | randomness precompile | NO | OFF (nil, refused) | **ON** | split today (a1); not on Profile 1 | NOT SUITABLE |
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
