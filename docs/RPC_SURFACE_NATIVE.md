# RPC surface on a native (HotStuff + QMDB) chain

Status 2026-11-19. This is item 7 of `docs/PROTOCOL_CONFORMANCE_2026_11.md`.

The verdicts come from reading the code at reth v2.11.0. No devnet round was run.

## How the RPC is wired

- **Namespaces.** `eth`, `debug` and `trace` are reth's stock v2.11.0 modules, so whatever `--http.api` enables is served. The vendored `crates/n42/reth-rpc` is not in the build: its patch line in `Cargo.toml` is commented out.
- **The node's own add-ons.** `N42Node` wraps reth's `RpcAddOns` with `N42EthApiBuilder` (`crates/n42/engine-types/src/node.rs`). `bin/n42/src/main.rs` `extend_rpc_modules` adds the N42 namespaces and the refusals below.
- **Execution paths use the N42 EVM.** Every method that executes runs on `N42EvmConfig`: call, simulate, trace and access-list creation. So 0x50 transactions and gov5's Amsterdam execution, from `glamsterdamTime`, behave as they do on import. When an inspector is attached, the fast-transfer handler steps aside (`fast_handler.rs`), so traces see the full frames.
- **No usable Merkle-Patricia state.** A QMDB chain does not maintain the Merkle-Patricia trie. Its trie tables stop matching the chain at the first QMDB block (`n42_qmdb_reth::strategy`), and with `N42_HASHED_TABLES=off` the hashed tables are empty. A header's state root is QMDB's.

## Methods

| Method | Verdict | Why |
| --- | --- | --- |
| `eth_getBlockReceipts` | works | Receipts are stored and converted by `engine-types/src/rpc.rs`. The header commits to gov5's receipts root, but fetching receipts does not depend on it. |
| `debug_getRawReceipts` | works | Each receipt is EIP-2718 encoded, so a 0x50 receipt carries its 0x50 type byte. |
| `eth_blobBaseFee` | works (the minimum) | Headers carry blob fields from Cancun on, and every native genesis has a blob schedule. Excess blob gas stays 0, so the answer is 1 wei. |
| `eth_callMany` | works | Stock EVM path on `N42EvmConfig`. Historical state reads go through the overlay provider and its QMDB reader hooks. |
| `eth_createAccessList` | works | Same path as `eth_callMany`. |
| `debug_traceBlockByNumber` | works | Replays the block on `N42EvmConfig` over the parent's state. |
| `trace_block` | works | Same replay. The total difficulty is 0, so the chain is post-Paris and no block-reward traces are added. The dev block reward is paid as withdrawals and is not traced, as on Ethereum. |
| `eth_feeHistory` | works, with a caveat | `gasUsedRatio` reads the header's `gasUsed`. Under deferred execution (`deferredExecutionTime`) the header carries the parent's execution, so the ratio is one block late. Reward percentiles use the block's own receipts and are correct. |
| `eth_simulateV1` | works, with two caveats | (1) On a MobileAnchor-gated chain (`mobileAnchorTime` and `glamsterdamTime` active) it errors. The simulated block is assembled by `N42HeaderAssembler`, which needs the registry root the payload attributes would name ("carries mobileRegistryRoot, and the payload attributes named none", `assembler.rs`). (2) With `--rpc.compute-state-root-for-eth-simulate` the state root is computed from the stale Merkle-Patricia trie and means nothing. It is off by default. |
| `eth_sendRawTransaction`, `eth_sendTransaction` | blob transactions **refused on a native chain** (D4) | A type-3 transaction is invalid on an N42-native chain (`docs/PROTOCOL_CONFORMANCE_2026_11.md` D4): the pool is built with `no_eip4844`, so the method answers reth's "transaction type not supported". gov5's pool refuses it with `ErrTxTypeNotSupported` wrapping "blob (EIP-4844, type 3) transactions are not supported on an N42-native chain". A creation whose initcode is over EIP-3860's 49,152 bytes is admitted on a native chain (D5, as gov5's pool); the 128 KiB transaction size cap still applies. Other chains are unchanged. |
| `eth_call`, `eth_estimateGas`, `eth_callMany`, `eth_simulateV1` (blob fields, large initcode) | **refused / admitted as on import** (D4, D5) | They execute on `N42EvmConfig`, whose registry carries the native rules (`crates/n42/engine-types/src/native_tx_rules.rs`). A request that becomes a type-3 transaction (it names blob hashes) is refused with "blob (EIP-4844, type 3) transactions are not supported on an N42-native chain", at every fork. Before `glamsterdamTime` a creation with initcode over 49,152 bytes runs (the CREATE / CREATE2 opcodes keep their cap); from it, EIP-7954's 131,072 bytes apply. Other chains are unchanged. |
| `eth_getProof` | refused (-32004) | On a QMDB chain it is replaced by a refusal that points to `n42_getProof`, which serves QMDB twig proofs in gov5's v2 layout at persisted blocks (`bin/n42/src/qmdb_proof_ext.rs`). |
| `debug_executionWitness`, `debug_executionWitnessByBlockHash` | **refused (-32004), fixed here** | Before this change they answered with witness nodes built from the trie and hashed tables. Those are stale or empty on a QMDB chain, so the nodes did not verify against the header's state root. They are now refused like `eth_getProof` (`bin/n42/src/native_rpc.rs`). |
| `eth_config` (EIP-7910) | **refused on a native chain, fixed here** | Before this change the method was not registered at all ("method not found"): upstream's Ethereum node merges `EthConfigHandler`, but the N42 add-ons did not. reth's handler would also mislead on a native chain. The fork id and system contracts come from the chain spec, which never schedules Amsterdam from `glamsterdamTime`, while the precompiles come from evm2's Amsterdam. gov5 refuses the method on native chains (`internal/api/eth_config.go`, `errEthConfigNativeChain`). The Rust node now gives the same message with code -32004. A chain that is not native gets reth's handler. |
| `eth_getLogs`, `eth_newFilter` / `eth_getFilterChanges` / `eth_getFilterLogs`, `eth_subscribe("logs")` | **gated on header N+d's bloom, fixed here** | Under deferred execution header N carries block N-d's `logsBloom`, and reth gates block N on header N's bloom (`rpc/eth/filter.rs` range and `blockHash` paths, `rpc-eth-types/src/logs_utils.rs` for subscriptions). A query with an address or topic set missed exactly the block it asked for (chain 4350, block 787: `[787,787]` by address answered `[]`). `bin/n42/src/deferred_logs.rs` answers those queries itself: a range or `blockHash` query reads block N's receipts only when header N+d's bloom matches or N+d is not canonical yet, matches them as reth does and applies `--rpc.max-blocks-per-filter` / `--rpc.max-logs-per-response` to the matches with reth's errors; filters are kept there with their own cursor and reth's five-minute expiry; `logs` subscriptions are matched on canonical-state notifications with no bloom, reverted blocks' logs sent with `removed: true`. Filters without address or topic stay with reth. The header field and the stored bloom are unchanged; receipt `logsBloom` was already computed from the receipt's own logs. |

## Left open

- **`eth_simulateV1` on a gated chain.** It could take the latest registry root, as the leader does. That is left as is, because the root is a validator-side value.
- **The method references.** `docs/rpc.md` and `docs/jsonrpc/*` say nothing about these limits. This page is the reference until they do.
