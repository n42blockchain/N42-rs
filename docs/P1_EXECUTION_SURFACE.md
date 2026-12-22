# Profile-1 execution surface: three executors compared from code

Status: round 2, 2026-12-06. Round 1 is on main at `7267b3a2b`; round 2 applies gov5's corrections and adds n42-26's
confirmed surface. Read-only, no test was run for this file. The rules compared are chain 94's Profile 1: every fork
through Amsterdam at 0, deferred depth 1, gasLimit 30,000,000, `maxBlockBytes` 67,108,864.

| Client | Pin | What was read |
|---|---|---|
| rs | `origin/main` `7267b3a2b` (code unchanged since `d688a5271`) | evm2 `66687c18` as vendored (`vendor/dependency-repairs/evm2-66687c18`: upstream plus the EIP-8282 switch; built with `c-kzg`, `blst`, `p256-aws-lc-rs`); reth v2.11.0 `b9abbcc1` `crates/ethereum/evm/src/factory.rs`; `crates/n42/engine-types/src/{n42_evm,native_tx_rules,p1_includability}.rs` |
| gov5 | `origin/main` `88ec2bf1` | gov5's surface file `/data/blockchain/gov5-work/p1mixed/EVM-ADDRESSES-gov5-88ec2bf1.md` with its citations; spot reads of `internal/vm/contracts.go`, `precompile_policy.go`, `state_transition_amsterdam.go`, `modules/state/intra_block_state.go` |
| n42-26 | `origin/main` `3d16f233` | `crates/n42-execution/src/{evm_factory,precompile_random}.rs`; n42-26's probe and surface file `/data/n42-build/audit-notes/devnet/precompiles-p1-n42-26.md`. n42-26 runs the same evm2 `66687c18` |

The chain-94 system-contract code was compared byte for byte, with the genesis read in place, against alloy-eips
2.6.1's constants.

## Rows where the three are not identical

**Live splits** (a transaction can trigger each one on chain 94 today):

1. **P256VERIFY 0x100 input length: gov5 differs from both Rust clients.**
   - gov5 `p256Verify.Run` zero-pads input shorter than 160 bytes and ignores bytes past 160
     (`internal/vm/contracts_p256.go:78-85`).
   - rs and n42-26 (evm2) follow EIP-7951 and return empty output for any length other than 160:
     `precompiles/secp256r1.rs:65-67` in `verify_impl_with_crypto`, with empty output from `p256_verify_inner`
     (`:42-50`).
   - Gas is the same in all three: 6,900, charged first.
   - Triggers: a 161+ byte input whose first 160 bytes verify, or a short input that verifies once zero-padded.
   - gov5's fix is `fix/p256-input-length` @ `72084790`. When it activates is n42-b2's decision.
2. **0x0302 randomness precompile: present on n42-26 only.**
   - n42-26 adds it at every spec (`evm_factory.rs:15-39,126`), with gas 100/150/100 by selector; on P1 the output
     is a constant derived from prevrandao 0. It is warm at transaction start, so n42-26 has 19 precompiles.
   - rs: none (`Precompiles::base(spec)`, reth `factory.rs:81`).
   - gov5: gated off on P1 (dispatch `evm.go:99`, warm list `contracts.go:285`, refusal `profile1_validate.go:240`).
   - Any CALL, or BALANCE/EXTCODE*, of 0x0302 differs.
   - n42-26's PR `fix/p1-no-randomness-precompile` removes it on P1, bringing n42-26 to 18 precompiles; its probe
     confirms.

**Same state, different mechanics** (no split with chain 94's canonical code; no vector exercises the corner):

3. **EIP-4788 mechanism.**
   - rs and n42-26 make the system call; it is skipped only at block 0.
   - gov5 writes the two ring-buffer slots directly (`blockhelp.go:211-222`); it skips only when the root is nil.
   - The input is the same, Blake3 of the parent's committee evidence: rs `hotstuff_consensus.rs:116`; gov5 production
     at `adapter.go:752-771` (derivation `:1219-1232`, Blake3 `consensus_evidence.go:151-153`) and the import check at
     `adapter.go:564-581`. Block 1 carries a zero root and every client writes it. V3 pins the result.
4. **System contracts without code.**
   - evm2 calls 2935, 7002 and 7251 without a code check (`block/ethereum/execution.rs:262-300,480-500`).
   - gov5 skips 2935 (`blockhelp.go:304`) and makes the block invalid for 7002/7251 (`blockhelp.go:375-381`).
   - Moot on chain 94: all four contracts hold canonical code, and nothing can remove it.
5. **End-of-block order.**
   - gov5: 6110, 7002, 7251 (`state_processor.go:337`), then the rewards in Finalize (`:362`).
   - evm2: 6110, the reward withdrawals, then 7002 and 7251 (`block/ethereum/mod.rs:341-380`).
   - Neither request contract reads a reward recipient's balance, so the state is the same.
6. **Call context of 7002/7251.**
   - gov5 sets COINBASE to 0xff..fe and warms the system address, the contract, the precompiles and that coinbase
     (`blockhelp.go:91,107-112`, `execution_chain_policy.go:30-35`).
   - evm2 keeps the block's COINBASE (the leader) and warms only the contract (`evm/system.rs:148`).
   - The canonical code reads neither COINBASE nor any warmth.

Round 1's row 6 (EIP-6110 layout) is withdrawn. gov5 is strict too: exactly 576 bytes, fixed offsets and field
lengths, and a bad log fails the block (`vm/eips_pectra.go:324-430`, commit `39d8b524`).

**Not audited:** gov5's internal fused pseudo-opcodes 0x0c-0x0f (`vm/fuse.go`) are meant to be equivalent to the
opcodes they replace; gov5 marks this unaudited.

## 1. Precompiles active under chain 94's rules

rs: evm2 `precompiles/mod.rs:236-290`, where Amsterdam uses the Osaka set (`mod.rs:216`); the addresses are in
`table.rs:477-523`. gov5: `PrecompiledContractsOsaka` (`contracts.go:205-225`), dispatched by `evm.go:75-105`;
IsFusaka, IsNano and IsMoran are false on P1. n42-26: the evm2 base set plus 0x0302.

| Address | Name | Gas rule | rs | gov5 | n42-26 |
|---|---|---|---|---|---|
| 0x01 | ecrecover | 3,000 | ON | ON | ON |
| 0x02 | sha256 | 60 + 12/word | ON | ON | ON |
| 0x03 | ripemd160 | 600 + 120/word | ON | ON | ON |
| 0x04 | identity | 15 + 3/word | ON | ON | ON |
| 0x05 | modexp | EIP-7883 (max(500, mult·iter), mult 16 up to 32 bytes, else 2·ceil(x/8)^2); EIP-7823: any length > 1,024 fails | ON | ON | ON |
| 0x06-0x08 | bn254 add / mul / pairing | Istanbul: 150 / 6,000 / 45,000 + 34,000 per pair | ON | ON | ON |
| 0x09 | blake2f | 1 per round | ON | ON | ON |
| 0x0a | KZG point evaluation | 50,000 charged first; exactly 192 bytes; versioned hash = 0x01‖sha256(commitment)[1..]; proof via c-kzg (non-canonical field elements rejected); returns 4096‖BLS_MODULUS; on failure all gas is consumed (`kzg_point_evaluation/mod.rs:35-57`) | ON | ON, same (`contracts_eip4844.go:65-135`) | ON |
| 0x0b-0x11 | BLS12-381 (EIP-2537) | G1ADD 375, G1MSM k·12,000·disc/1000, G2ADD 600, G2MSM k·22,500·disc/1000, PAIRING 37,700 + 32,600/pair, MAP_G1 5,500, MAP_G2 23,800; final EIP-2537 discount tables | ON | ON | ON |
| **0x100** | P256VERIFY (EIP-7951) | 6,900 | ON, length 160 only | **ON, pads/truncates to 160** | ON, length 160 only |
| **0x0302** | N42 randomness | 100 / 150 / 100 by selector | absent | OFF (gated, refused) | **ON** (PR: off on P1) |
| 0x14-0x17, 0x0300, 0x0301 | gov5 PQ, CAS and AI extensions | n/a | absent | OFF (gated, refused) | absent |

rs does not route around a precompile: the direct-transfer path refuses any recipient at or below 0x1ff
(`direct_transfer.rs:534`), and the fast handler refuses any recipient in the active set (`fast_handler.rs:209`).

## 2. Addresses warm at transaction start (Amsterdam)

| Entry | rs / n42-26 (evm2) | gov5 |
|---|---|---|
| sender | `ethereum/mod.rs:487` | `PrepareAccessList`, `intra_block_state.go:1560-1576` (called at `state_transition_amsterdam.go:125`) |
| `to` | `warm_base_accounts`, `mod.rs:495-502` | same call |
| coinbase (EIP-3651) | `mod.rs:496-498` | `state_transition_amsterdam.go:126` |
| precompiles | the EVM's precompile map: 18 in rs, 19 in n42-26 main (18 after its PR) | `ActivePrecompiles(rules)`, 18 (`contracts.go:270-289`, same gates as dispatch `evm.go:81-99`) |
| access-list addresses and keys | `warm_access_list`, `mod.rs:506` | `PrepareAccessList` |
| 7702 authorities | warmed after the chain-id, nonce-overflow and signature checks and before the code and nonce checks (`eip7702.rs:240-262`, warm at `:256`); a run-time out-of-gas rolls the checkpoint back, warmth included | the same order (warm at `:325`); a failed charge reverts it (`:241-244`) |
| delegation target of `to` | 100 charged, then the 2,900 cold premium, then warmed (`mod.rs:633-655`) | 3,000 cold or 100 warm, then warmed (`:280-289`) |
| CREATE target | loaded when the create frame is prepared | warmed by CREATE (`evm.go:539-541`) |
| system contracts, `0xff…fe` | not warm for user transactions | not warm for user transactions |

## 3. System contracts on chain 94

Each of the four contracts is in the alloc with nonce 1, no storage, and code byte-equal to alloy-eips 2.6.1's
constant. The sha256 prefixes below are over the raw code. All system calls run from 0xff..fe with 30M gas plus an
EIP-8037 reservoir of 16·64·1,530 and no value.

| EIP | Address | Code on chain 94 | rs / n42-26 | gov5 |
|---|---|---|---|---|
| 4788 | `0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02` | 97 B, canonical (`cb7bd3e1…`) | system call, input = Blake3(parent evidence); skipped only at block 0 | direct two-slot write (`blockhelp.go:211-222`); skipped only when the root is nil |
| 2935 | `0x0000F90827F1C53a10cb7A02335B175320002935` | 83 B, canonical (`41cd7498…`) | system call with the parent hash, not at block 0; no code check | system call (`blockhelp.go:308`); skipped without code (`:304`) |
| 7002 | `0x00000961Ef480Eb55e80D19ad83579A64c007002` | 504 B, canonical (`22ac79b6…`) | end-of-block call; a failed call is fatal; COINBASE = leader | end-of-block call; no code or a failed call invalidates the block (`:375-381`); COINBASE = 0xff..fe |
| 7251 | `0x0000BBdDc7CE488642fb579F8B00f3a590007251` | 414 B, canonical (`99e3d84d…`) | as 7002 | as 7002 |
| 6110 | `0x00000000219ab540356cBB839Cbe05303d7705Fa` (mainnet default; `depositContractAddress` refused on P1) | **no account** | logs scanned, strict layout | logs scanned, strict layout (`params/config.go:454`, `eips_pectra.go:324-430`) |
| 8282 | `0x0000BFF4…8282`, `0x000064D6…8282` | no account | off (`n42_evm.rs:287`; n42-26 `restored_slots.rs:283`) | off (`config.go:520-522`) |

**Block reward.**
- rs and n42-26 credit `devBlockReward` to the coinbase and the same amount to the faucet, as EIP-4895
  withdrawals: balance increments with no EVM call and no log.
- gov5 credits the same amounts with `AddBalance` in Finalize (`adapter.go:817-827`), committed by withdrawalsRoot.
- The state is the same.

## 4. N42-specific execution parameters (equal in all three)

| Item | Value (rs citation; gov5 and n42-26 confirm the same) |
|---|---|
| EIP-8037 CPSB | 1,530, a constant (evm2 `version/mod.rs:451`; gov5 `protocol_params.go:165`). New account 183,600, slot 97,920, delegation 35,190, code 1,530/byte |
| Header gasUsed | max(Σ regular, Σ state), pre-refund (7778) |
| Tx gas | limit up to 2^32-1. Regular gas is min(gas, 2^24) - intrinsic; the rest becomes the state reservoir. max(intrinsic, floor) > 2^24 is refused (`p1_includability.rs:183`; gov5 `:113`) |
| Intrinsic (EIP-2780) | 12,000 base. A call to another account costs 15,000 (+3,000), and 21,000 with value (+6,000). A create costs 24,000 + 2/word of initcode. Calldata 4 per zero byte, 16 per non-zero byte. Access list 4,180 per address and 4,048 per key. 7,816 per authorization. A value transfer to an empty account adds 183,600 state gas |
| Calldata floor (7623/7976/7981) | 2780 base + 16·(4·calldata bytes + 4·access-list bytes), i.e. 64 per byte, with 20 bytes per address and 32 per key. Refused in the pool, the vote check (`floor_gas`, `p1_includability.rs:180`) and execution |
| Block bytes | `maxBlockBytes` 64 MiB; EIP-7934 not applied |
| Code / initcode | 65,536 / 131,072 (EIP-7954) |
| 7702 run-time out-of-gas | The authorizations and recipient charges revert, and the sender's nonce bump stays. Execution gas is burned; the state reservoir is refunded to the sender (evm2 `eip7702.rs:192-200`, `mod.rs:720-749`; gov5 `state_transition_amsterdam.go:206-244`, `vm/state_gas.go:91-97`) |
| Header-fed opcodes | COINBASE = the view leader; PREVRANDAO = 0 (mixHash 0); SLOTNUM = block number; BLOCKHASH = 256-block window |
| Base fee | EIP-1559 from the parent's gasUsed as written; burned; the tip goes to the coinbase |
| Handlers | Types 0, 1, 2 and 4 only. rs: type 3 refused (`native_tx_rules.rs:61-73`), fast paths off by default. n42-26: fast transfer and direct transfer inactive on P1 (its environment allowlist), and an up-front cost overflow guard |
