# Profile-1 execution surface: three executors compared from code

Status: 2026-12-06, read-only, no test was run for this file. The rules compared are chain 94's Profile 1: every
fork through Amsterdam at 0, deferred depth 1, gasLimit 30,000,000, `maxBlockBytes` 67,108,864.

| Client | Pin | What was read |
|---|---|---|
| rs | `origin/main` `d688a5271` | evm2 `66687c18` as vendored (`vendor/dependency-repairs/evm2-66687c18`, identical to upstream but for the EIP-8282 switch); reth v2.11.0 `b9abbcc1` `crates/ethereum/evm/src/factory.rs`; `crates/n42/engine-types/src/{n42_evm,native_tx_rules,p1_includability}.rs` |
| gov5 | `origin/main` `88ec2bf1` | `internal/vm/contracts.go`, `internal/vm/precompile_policy.go`, `internal/state_transition_amsterdam.go`, `modules/state/intra_block_state.go`; other gov5 lines are taken from gov5's column `/data/blockchain/gov5-work/p1mixed/EIP-MATRIX-gov5-88ec2bf1.md` (cited, not re-read) |
| n42-26 | `origin/main` `3d16f233` | `crates/n42-execution/src/{evm_factory,precompile_random}.rs`; its column `/data/n42-build/audit-notes/devnet/eip-matrix-n42-26.md`. n42-26 runs the same evm2 `66687c18`, so wherever it uses evm2 unchanged the rs reading holds for it too |

The chain-94 system-contract code was compared byte for byte, with the genesis read in place, against
alloy-eips 2.6.1's constants.

## Rows where the three are not identical

1. **0x0302 randomness precompile: n42-26 only.** `evm_factory.rs:15-39,126` adds it to `Precompiles::base(spec)`
   at every spec, with no gate. Inputs and gas: selector 0x00 `keccak256(prevrandao)` 100 gas, 0x01 range 150
   gas, 0x02 seeded 100 gas (`precompile_random.rs:4-6,48-49`).
   - rs: none. It uses reth's default `EvmFactory::precompiles` = `Precompiles::base(spec)`, `factory.rs:81`.
   - gov5: `IsRandomness` false on P1, since `randomnessTime` is refused (`contracts.go:285`).
   - Splits on any CALL/STATICCALL to 0x0302 (gas, return data, success).
   - Also splits on BALANCE/EXTCODE* of 0x0302 and on a later CALL in the same transaction, because 0x0302 is warm
     on n42-26 only (row 2): 100 against 2,600+ gas.
2. **Warm set at transaction start: the precompile part.** It is 18 addresses in rs and gov5 and 19 in n42-26
   (0x0302 added). Everything else in the warm set is the same (section 2).
3. **EIP-4788 mechanism.** rs and n42-26 make the system call into the 4788 contract. gov5 writes the two slots
   directly (`UsesDirectBeaconRootWrites`). The input is the same, Blake3 of the parent's committee evidence
   (rs `hotstuff_consensus.rs:116`, gov5 `adapter.go:564-581`). The same two slots result, and V3 pins this.
   - Residual difference: evm2 skips only at block 0 and calls with a zero root otherwise; gov5 writes only when
     the root is non-nil. On P1 the root is always present, so the results are equal.
4. **No-code behaviour of 2935, 7002 and 7251.**
   - gov5 skips 2935 when it has no code, and makes the block invalid when 7002 or 7251 has none.
   - evm2 calls all three unconditionally and does not check for code (`execution.rs:262-300,480-500`): a call into
     an empty account succeeds with empty output.
   - Moot on chain 94: all four contracts are in the alloc, byte-equal to the canonical code (section 3), and none
     can lose its code (no SELFDESTRUCT path).
5. **End-of-block order.**
   - gov5: 6110 scan, 7002, 7251, then rewards (`state_processor.go:373`, Finalize).
   - evm2 (rs, n42-26): 6110 scan, reward withdrawals, then 7002 and 7251 (`block/ethereum/mod.rs:341-380`).
   - The state is equal unless a reward recipient's balance is read by 7002/7251. Neither contract reads one, and
     their fee comes from the requester's own transaction.
6. **EIP-6110 deposit-log layout.** evm2 refuses a non-canonical DepositEvent, which invalidates the block
   (`execution.rs:338-381`). gov5 accepts a wrong offset word and trailing bytes (V11 README). All three scan the
   mainnet address `0x00000000219ab540356cBB839Cbe05303d7705Fa` by default. **Chain 94 has no account there**, and
   only a CREATE from the mainnet deployer's nonce can put code there, so the difference cannot be reached today.

Every other row below is identical across the three as far as the code read shows.

## 1. Precompiles active under chain 94's rules

rs: evm2 `precompiles/mod.rs:236-290`, Amsterdam = the Osaka set (`mod.rs:216`), addresses in `table.rs:477-523`.
gov5: `PrecompiledContractsOsaka` (`contracts.go:205-225`), chosen by `activeLegacyPrecompileSet` (IsOsaka; IsFusaka,
IsNano and IsMoran false on P1). n42-26: the evm2 base set plus 0x0302.

| Address | Name | Gas rule | rs | gov5 | n42-26 |
|---|---|---|---|---|---|
| 0x01 | ecrecover | 3,000 | ON | ON | ON |
| 0x02 | sha256 | 60 + 12/word | ON | ON | ON |
| 0x03 | ripemd160 | 600 + 120/word | ON | ON | ON |
| 0x04 | identity | 15 + 3/word | ON | ON | ON |
| 0x05 | modexp | EIP-7883 (min 500, ×16 complexity), EIP-7823 1,024-byte operand bound (`modexp.rs:168,304`) | ON | ON (`eip7823`, `eip7883`) | ON |
| 0x06-0x08 | bn254 add / mul / pairing | Istanbul: 150 / 6,000 / 45,000 + 34,000 per pair | ON | ON | ON |
| 0x09 | blake2f | 1 per round | ON | ON | ON |
| 0x0a | KZG point evaluation | 50,000 (live although type 3 is invalid) | ON | ON | ON |
| 0x0b-0x11 | BLS12-381 (EIP-2537) | G1ADD 375, G1MSM 12,000 × discount, G2ADD 600, G2MSM 22,500 × discount, PAIRING 37,700 + 32,600/pair, MAP_G1 5,500, MAP_G2 23,800 | ON | ON (prices in gov5 column) | ON |
| 0x100 | P256VERIFY (EIP-7951) | 6,900 (`secp256r1.rs:21`) | ON | ON | ON |
| **0x0302** | N42 randomness | 100 / 150 / 100 by selector | **absent** | **OFF (nil, refused)** | **ON** |
| 0x14-0x17, 0x0300, 0x0301 | gov5 PQ, CAS and AI extensions | n/a | absent | OFF (nil, refused) | absent |

No client overrides a standard precompile's gas or logic on P1. rs does not route around a precompile: the direct
transfer path refuses any recipient at or below 0x1ff (`direct_transfer.rs:534`), and the fast handler refuses any
recipient in the active set (`fast_handler.rs:209`).

## 2. Addresses warm at transaction start (Amsterdam)

| Entry | rs / n42-26 (evm2) | gov5 |
|---|---|---|
| sender | `validate_sender_and_bump_nonce`, `ethereum/mod.rs:487` | `PrepareAccessList`, `intra_block_state.go:1560` |
| `to` | `warm_base_accounts`, `mod.rs:495-502` | same function |
| coinbase (EIP-3651) | `mod.rs:496-498` | `state_transition_amsterdam.go:126` |
| precompiles | the active set: 18 in rs, 19 in n42-26 (row 2) | `ActivePrecompiles(rules)`: 18 on P1 (`contracts.go:270-288`) |
| access-list addresses and keys | `warm_access_list`, `mod.rs:506` | `PrepareAccessList` |
| 7702 authorities | warmed when the tuple's chain id and nonce pass and the authority recovers (`eip7702.rs:240-256`) | warmed in `applyAuthorizationsAmsterdam` (`state_transition_amsterdam.go:~326`); the exact precondition order is not re-read here |
| delegation target of `to` | not pre-warm: charged warm, then the cold premium at the first frame (EIP-2780, `mod.rs:633-655`) | gov5 column item 7 lists the same Amsterdam runtime charge |
| system contracts, `0xff…fe` | not warm | not warm |

## 3. System contracts on chain 94

Each of the four contracts in the alloc has nonce 1, no storage, and code byte-equal to alloy-eips 2.6.1's
constant (sha256 prefixes are of the raw code).

| EIP | Address | Code on chain 94 | rs / n42-26 | gov5 |
|---|---|---|---|---|
| 4788 | `0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02` | 97 B, canonical (sha256 `cb7bd3e1…`) | system call, input = Blake3(parent evidence); skipped only at block 0 | direct two-slot write, `blockhelp.go:196-215` (row 3) |
| 2935 | `0x0000F90827F1C53a10cb7A02335B175320002935` | 83 B, canonical (`41cd7498…`) | system call with the parent hash, not at block 0 | system call at Amsterdam (`blockhelp.go:307-310`); skipped without code (row 4) |
| 7002 | `0x00000961Ef480Eb55e80D19ad83579A64c007002` | 504 B, canonical (`22ac79b6…`) | end-of-block call; a failing call is fatal | end-of-block call; no code or a failure invalidates the block |
| 7251 | `0x0000BBdDc7CE488642fb579F8B00f3a590007251` | 414 B, canonical (`99e3d84d…`) | as 7002 | as 7002 |
| 6110 | `0x00000000219ab540356cBB839Cbe05303d7705Fa` (default, no `depositContractAddress` on P1) | **no account** | logs scanned, strict layout (row 6) | logs scanned, lenient layout |
| 8282 | `0x0000BFF4…8282`, `0x000064D6…8282` | no account | off (`n42_evm.rs:287`, vendored evm2 switch) | off (`config.go:520`) |

The same holds for n42-26: off through `evm_config.rs:133` and `restored_slots.rs:276-283`.

## 4. N42-specific execution parameters

| Item | rs | gov5 | n42-26 |
|---|---|---|---|
| EIP-8037 CPSB | 1,530, a constant (evm2 `version/mod.rs:451`): new account 120 B, slot 64 B, delegation 23 B, code 1 B/byte; not derived from the gas limit | 1,530, a constant | 1,530 (evm2) |
| Header gasUsed | max(Σ regular, Σ state), pre-refund (7778) | same | same |
| Tx gas | limit up to 2^32-1; regular gas capped at 2^24 - intrinsic, the rest becomes the state reservoir | same | same |
| Calldata floor | EIP-7976/7981: 2780 base + 64 per calldata and access-list byte. Refused in the pool, the vote check (`floor_gas`, `p1_includability.rs:180`) and execution | same three places | same (`deferred_check.rs:142`) |
| max(intrinsic, floor) > 2^24 | refused (`execution_gas_cap`, `p1_includability.rs:183`) | refused (`state_transition_amsterdam.go:113`) | refused (`deferred_check.rs:75`) |
| Block bytes | `maxBlockBytes` 64 MiB at vote and import; EIP-7934 not applied | 64 MiB; 7934 not implemented | 64 MiB; 7934 replaced |
| Code / initcode caps | 65,536 / 131,072 (EIP-7954); pre-Amsterdam native exemption inactive on P1 | same | same |
| Transaction handlers | type 3 refused (`native_tx_rules.rs:61-73`); the fast handler and the direct transfer are off by default and tested equal to evm2 | types 0, 1, 2, 4 | type 3 refused; fast transfer only with `N42_FAST_TRANSFER=1` |
| Base fee | EIP-1559 from the parent's gasUsed as written; burned | same; fee collector refused | same |
