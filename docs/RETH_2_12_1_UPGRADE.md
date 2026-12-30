# reth v2.11.0 → v2.12.1

Dated 2026-12-27, branch `upgrade/reth-v2.12.1`, made from main at fedf83d69. Upstream v2.12.1
(`749867fe`, 2026-12-08) is the latest stable release; v2.12.0 lies in between and is covered by
the same diff.

## Versions moved

| Crate | v2.11.0 | v2.12.1 |
|---|---|---|
| reth (git tag) | v2.11.0 (`b9abbcc1`) | v2.12.1 (`749867fe`) |
| Rust | 1.98 | **1.100** (upstream's `rust-version`) |
| evm2, evm2-inspectors, evm2-jit | git rev `66687c18` | **1.0.0 from crates.io** |
| reth-core crates (`reth-codecs`, `reth-primitives-traits`, …) | 0.8.2 at git rev `275ce4cf` | **0.9.0 from crates.io** |
| alloy (consensus, eips, genesis, rpc-types, …) | 2.5.0 | 2.7.0 |
| alloy-hardforks | 0.4.11 | 0.4.12 |
| tokio / url / interprocess / smolgen | 1.52.3 / 2.3 / 2.4.2 / 0.1.1 | 1.53.3 / 2.5.9 / 2.4.8 / 0.1.2 |
| jsonrpsee | 0.26 from crates.io | reth's own server-only 0.26.1; clients are the published `jsonrpsee-{core,http-client,ws-client}` 0.26.2 |
| new | - | `rpds`, `jiff`, `log`, `reth-concurrency` |
| dropped | `humantime`, `humantime-serde`, `rolling-file` | reth parses durations and rolls its log files itself |

## Patches: dropped, kept, rebased

| Patch | State |
|---|---|
| `[patch."https://github.com/alloy-rs/evm2"]`, `[patch."https://github.com/DaniPopes/evm2"]` | **dropped**: evm2 is a crates.io release now |
| `[patch.crates-io]` of the five reth-core crates to rev `275ce4cf` | **dropped**: 0.9.0 is published |
| `evm2` (EIP-8282 switch, checked up-front cost) | **rebased** onto 1.0.0; upstream has neither yet. New: a call frame's memory limit stays as it was |
| `evm2-inspectors` (`debug_traceCall` beneficiary prestate) | **rebased** onto 1.0.0, same patch |
| `reth-nippy-jar`, `reth-transaction-pool` | **rebased** onto v2.12.1 |
| `alloy-rpc-types-engine`, `alloy-rpc-types-beacon` | **rebased** onto 2.7.0 |
| the vendored reth crates (`chainspec`, `chain-state`, `consensus`, `storage/{db,db-api,provider,storage-api,storage-overlay}`, `node/{core,builder}`, `ethereum/{cli,hardforks,node}`, `net/{network,network-api,peers}`, `bin/reth`) | **kept**, three-way merged |
| the other dependency repairs | **kept**, unchanged |

## Sync (`scripts/reth-sync.py v2.11.0 v2.12.1`)

24 files conflicted. Those that needed a decision:

| Place | Resolution |
|---|---|
| `chain-state` | upstream split `in_memory.rs` into a directory, with a writer (`CanonicalInMemoryStateWriter`) and read snapshots (`InMemoryStateSnapshot`). Taken whole; `N42_CANON_NOTIFY_LEAN`, the completed revert set, the notification backlog and the lag watcher were put back into the new files |
| `provider/.../blockchain_provider.rs` | every state now opens through one `ConsistentProvider`. The layered read of in-memory blocks (`MemoryOverlayStateProvider`) is taken on a QMDB chain only, when the chain's anchor is readable; a Merkle-Patricia chain takes upstream's overlay, whose one consistent view answers a proof after persistence has moved on |
| `storage-overlay` | the manager holds the in-memory state itself; `without_state_trie_overlay` takes it as its argument |
| `provider/.../static_file` | upstream now passes over a static file without a `.conf` and lets the writer make it anew. A start still sets aside a new, empty one and refuses any other: it may hold rows. A read-only open passes over it, as upstream does |
| `ethereum/node/src/engine.rs` | upstream's file |
| `chainspec` | the `dev` preset seals the real hash of its header, as upstream does (its fork id is now upstream's `0x62d16ad0`). No N42 preset changed |

## Code changes the bump required

- **In-process RPC calls.** reth's jsonrpsee has no `Methods::call` / `subscribe`.
  `bin/n42/src/inner_rpc.rs` gives both over `raw_json_request`; the modules that wrap reth's
  handlers use it. Method closures take `(params, ctx)`, subscriptions `(params, pending, ctx)`.
  The `rpc` macro finds its crate by package name, so the published `jsonrpsee` facade must not be a
  dependency beside reth's.
- **Batches** (`rpc_batch.rs`): `RpcServiceT` has no associated types any more. Streamed answers
  are collected inside a batch.
- `convert_payload_to_block` returns an `Arc<SealedBlock>`. It is fresh, so taking the block out
  copies nothing.
- `debug_traceTransaction` returns `DebugTrace`, block traces are streamed; `trace_cache.rs`
  follows, with its own limit on concurrent traces.
- `GasSettlement::state_refund` is gone (below), in the fast handler and the native rules.
- `blob_cell_availability` moved to `PoolTransaction`.

`N42BlockExecutor`, the direct transfer path, the parallel builder and the follower import needed
no other change.

## What changed inside the EVM

Read file by file, evm2 `66687c18` against 1.0.0. What could show in a block:

| Change | Reach |
|---|---|
| the memory of one call frame is limited to 100 MiB (before: 2^32 - 1 bytes) | not taken: the vendored evm2 keeps 2^32 - 1. That much memory costs about 21 G gas, which the built-in `n42.json` (no Osaka cap, a genesis gas limit of 2^56 - 1) lets a transaction pay |
| a sender with EIP-7702 delegation code is exempt from EIP-3607 only from Prague on (before: always) | such code cannot be deployed before Prague; only a genesis alloc could hold it |
| the EIP-7702 state-gas refund of a chain with EIP-8037 and without EIP-2780 is gone | N42's Amsterdam rules have both |
| a refund quotient of 0 turns refunds off | no rule set has 0 |
| `SSTORE`, precheck before a cold load: compares with 2,100 instead of 2,000 gas from Berlin on | the same transactions run out of gas, with the same charge; only the load is saved |
| `MODEXP` whose input ends before the modulus answers zeros without padding the input | same answer, same gas |
| out of gas is reported before the memory limit | the kind of failure only; both take all gas |
| a precompile provider keeps the warm set of moved precompiles | N42 moves none |

A blob schedule without an `osaka` entry now keeps the chain's Prague counts in Osaka. Every N42
genesis names all three entries or none, and with none the values are as before.

## Engine defaults (the reth-bump rule)

| File (upstream) | v2.11.0 → v2.12.1 |
|---|---|
| `engine/primitives/src/config.rs` (`TreeConfig`) | new `bal_prewarm_threads` (unset); no default moved |
| `node/core/src/args/engine.rs` (`EngineArgs`) | durations are parsed by reth itself; no flag or default moved |
| `engine/tree/src/persistence.rs` | a block's access list is flushed before the main commit, no longer after it |

`persistence_threshold` 50, `memory_block_buffer_target` 5, `num_state_masking_blocks` 30 and the
node's QMDB overrides stand. `DB_VERSION` stays 2.

## Old and new version on one chain

A kept chain of contract calls (463 blocks of 8 s, most of them full, made by an earlier build)
went on with four members of fedf83d69 and of this branch:

| Step | Result |
|---|---|
| an observer of the new version, without data, imports every block of the old members | blocks 1 to 478 and their receipts equal at all five nodes; storage as the model of the load says |
| two members change to the new version on their databases, one after SIGTERM, one after SIGKILL; load; then the other two | all at one head after every step |
| two members go back to fedf83d69 on the databases the new version wrote, one after SIGTERM, one after SIGKILL; load | all at one head |
| an observer of fedf83d69, without data, imports the whole chain | blocks 1 to 566, 48,388 transactions: blocks, receipts and storage equal at all five nodes; no error line |

## To take out at the next reth release

| N42 part | Take out when |
|---|---|
| `crates/rpc/rpc-eth-api`, `crates/rpc/rpc-eth-types` (vendored for `use_ethereum_answers`) | reth itself gives these answers of the execution API; its main already refuses an `eth_getStorageValues` request without a slot |
| `raw_transaction_by_prefixed_hash` in `bin/reth/src/main.rs` | reth's `debug_getRawTransaction` refuses a hash without the `0x` prefix |

`crates/ethereum/node/tests/ethereum_answers.rs` and `bin/reth/tests/it` say whether an answer still
differs: with the switch off the first asserts reth's own answers.
