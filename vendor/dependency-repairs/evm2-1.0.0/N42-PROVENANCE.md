# evm2 EIP-8282 builder-request switch

Base: evm2 1.0.0 from crates.io (sha256 of the .crate
98278115ebae2ab2e5c169e55fdb5698f23ec1aef3438e62b94e24171a9cf646), the version reth
v2.12.1 depends on; `Cargo.toml` is the published one without tests, examples and
dev-dependencies. Upstream licenses retained. `evm2-macros` and `evm2-jit` come from
crates.io at 1.0.0 and are not vendored, so the graph keeps one copy of each evm2 crate.
Until reth v2.11.0 the base was git revision 66687c18.

Patch (`N42-PATCH.diff`, against `src` of the base):

- `block/ethereum/execution.rs`: new
  `post_execution_system_call_state_changes_with_builder_requests(..., builder_requests: bool)`;
  the two EIP-8282 calls (builder deposit `0x0000BFF4…8282`, builder exit
  `0x000064D6…8282`) run only when `builder_requests && spec_id.enables(AMSTERDAM)`.
  The original `post_execution_system_call_state_changes` keeps its signature
  and calls it with `true`.
- `block/ethereum/mod.rs`: `EthBlockExecutor` carries
  `eip8282_builder_requests` (`true` from `new`, kept across `start_block`),
  with `set_eip8282_builder_requests` / `eip8282_builder_requests`, and passes
  it to the function above from `apply_post_execution_changes` (which
  `finish` uses).

Default behaviour is upstream's: nothing changes unless an embedder calls
`set_eip8282_builder_requests(false)`. This repair changes no other system
call, gas rule, signature, wire format or commitment (the up-front cost repair
below is separate).

Why: evm2 gates the EIP-8282 calls on its spec alone, never on the chain.
n42-26 runs evm2's Amsterdam rules on Profile 1 from `amsterdamTime` while the
chain spec carries no reth Amsterdam hardfork (AM1), so unpatched it calls both
predeploy addresses at the end of every such block (n42-rs, on the same evm2
rev since 2026-11-06, does too until its EVM2_PORT_PLAN S1 lands). The
addresses have no code on N42 chains, but the predeploys are deployable by
anyone (Nick's method; native chains admit pre-EIP-155 transactions); from
then on the calls change state and emit requests (or a reverting contract
makes every block invalid), while gov5 never makes them on a native chain
(`UsesEIP8282BuilderRequests` = Glamsterdam and not `IsN42Native`; standard
D2): a chain split. n42-26 sets the switch in
`n42_execution::restored_slots::TrackingBlockExecutorFactory::create_executor`
(the one factory every `N42EvmConfig` executor comes from) to
`n42_execution::eip8282_builder_requests_active(genesis)` =
`!n42_chainspec::native::is_n42_native(genesis)`, gov5's predicate. Tests:
`crates/n42-node/tests/profile1_vectors.rs` (`*eip8282*`: genesis deploy,
mid-chain deploy, non-native counterpart).

Second repair, up-front cost overflow (consensus, every chain; carried by n42-rs and
n42-26):

- `ethereum/mod.rs`: new `checked_max_upfront_cost(gas_limit, max_fee_per_gas,
  max_blob_gas_cost, value)` and `checked_max_blob_gas_cost(blob_gas,
  max_fee_per_blob_gas)`, checked 256-bit arithmetic returning
  `HandlerError::OverflowPaymentInTransaction` on overflow.
- `evm/registry.rs`: the new variant `HandlerError::OverflowPaymentInTransaction`
  ("overflow payment in transaction"); `block/ethereum/execution.rs` classifies
  it as an invalid transaction (`EthInvalidTxError`).
- `ethereum/{legacy,eip2930,eip1559,eip7702,eip4844}.rs`: the up-front cost
  handed to `validate_sender_and_bump_nonce` comes from those functions
  instead of `max_gas_cost.saturating_add(tx.value)` (4844:
  `.saturating_add(max_blob_gas_cost)` too).

Why: upstream saturates the cost, so a sender with a balance of 2^256 - 1
passes the balance check with a value of 2^256 - 1 plus gas and the block is
valid; geth (`ErrInsufficientFunds`, "required balance exceeds 256 bits"),
gov5 and revm (`OverflowPaymentInTransaction`) make the transaction, and so
the block, invalid. A client's own copy of the stock prepare, if it has one,
must call `checked_max_upfront_cost` too. Tests, per client (each type at a
cost of exactly the balance and one wei over; the P1 includability vector
`refuse_balance_value_overflow` executed as a block): n42-rs
`crates/n42/engine-types/src/upfront_overflow.rs`; n42-26
`crates/n42-execution/tests/evm2_upfront_overflow.rs`.
Drop this repair when upstream evm2 checks the cost itself.

Third repair, call-frame memory (consensus, chains without a transaction gas cap):

- `version/mod.rs`: `DEFAULT_MEMORY_LIMIT` is `u32::MAX` bytes, the value of the revision
  used until reth v2.11.0, instead of 100 MiB.

Why: gas alone bounds memory in the rules. 100 MiB cost about 21 G gas, which a transaction
can pay where the block gas limit is higher and Osaka's cap is not active, as in the built-in
`n42.json`; the block would then get another result. Test: `n42-rs`
`crates/n42/engine-types/src/upfront_overflow.rs`, `gas_alone_bounds_the_memory_of_a_frame`.

Fourth repair, request system contracts without code (Ethereum's rule, off by default):

- `block/ethereum/execution.rs`: `enforce_request_contracts` sets a process-wide switch;
  `require_request_contracts` is the check; `block/ethereum/mod.rs`: checked before the system
  calls of `apply_post_execution_changes`.

Why: EIP-7002, EIP-7251 and EIP-8282 make a block invalid whose request contract has no code;
upstream's call to such an address succeeds without output. Found by the execution-spec tests
`test_system_contract_deployment` and `test_builder_exit_contract_deployment`
(`deploy_after_fork`). Only `bin/reth` and `n42-ef-tests` turn it on, at their start: N42's chains
run these forks without the contracts. The executor is made inside upstream's `reth-evm-ethereum`,
so the switch is no parameter of it.

Fifth repair, order of two checks (text of a refusal only):

- `ethereum/eip7702.rs`: the empty authorization list is refused after the chain id is checked,
  as the execution specs do (`check_transaction`), not before it.

Why: a type-4 transaction with both faults is invalid either way, but the reason named differs
from the standard's (EEST `test_invalid_chain_id`, tx_type_4). Tests, both named
`a_wrong_chain_id_is_named_before_an_empty_authorization_list`: n42-rs
`crates/n42/engine-types/src/upfront_overflow.rs`; n42-26
`crates/n42-execution/tests/evm2_upfront_overflow.rs`.

Re-applying on an evm2 upgrade (new version R):

1. If upstream evm2 has gained its own embedder switch for the EIP-8282 calls (or gates
   them on the chain's hardforks) and checks the up-front cost, drop this directory and use
   that switch in the executor factory.
2. Otherwise unpack the published crate R here, rename the directory to `evm2-<R>`, apply
   `N42-PATCH.diff` (`patch -p1` from this directory) and regenerate the diff.
3. Check `cargo tree -i evm2` shows the path package only, `Cargo.lock` has a single `evm2`,
   and the `*_eip8282_*` tests and each client's up-front overflow tests (listed under the
   second repair) pass.

Remove this replacement when the maintained dependency provides the same
switch.
