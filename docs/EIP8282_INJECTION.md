# EIP-8282 predeploy injection: the cross-client check

Purpose: show that no client makes the EIP-8282 builder-request system calls on a native chain
(standard B8 / D2) once code exists at both predeploys. Before the gate in each client, this scenario
splits the chain: a client that makes the calls drains the queue, resets the excess slot and emits a
0x03 / 0x04 request, so its state root and the next header's `requestsHash` differ from gov5's. This is
step S5 / S6 of `docs/EVM2_PORT_PLAN.md`. n42-rs's gate: `N42BlockExecutorFactory::create_executor`
(`crates/n42/engine-types/src/n42_evm.rs`); its unit tests: `profile1_eip8282::*` and
`parallel_build::tests::the_native_amsterdam_paths_make_no_eip8282_calls`.

The tool is `crates/n42/h2-node/examples/eip8282_inject.rs`. It produces signed transactions and alloc
JSON only; it never contacts a node.

```bash
cargo build -p n42-h2-node --example eip8282_inject
target/debug/examples/eip8282_inject factory          # the factory's keyless deployment
target/debug/examples/eip8282_inject create2 ...      # one predeploy through the factory
target/debug/examples/eip8282_inject alloc            # the genesis-variant alloc
```

## Why there is no single "Nick's-method deployment of the predeploys"

EIP-8282 defines no deployment transaction. Both contracts are deployed by `CREATE2` through the
EIP-7997 factory `0x4e59b44847b379578588920cA78FbF26c0B4956C`, with salts mined so that the init code lands
on `0x0000BFF4…8282` and `0x000064D6…8282`. A plain transaction cannot target a fixed address: a
`CREATE` from any sender lands at `keccak(rlp(sender, nonce))`, so only the factory reaches the predeploy
addresses.

Profile 1 does not have the factory (EIP-7997 is absent, standard D2; `profile1_eips::eip7997_the_factory_is_absent`).
But the factory is keyless-deployable. Its Nick's-method transaction is pre-EIP-155 (`v = 27`,
`r = s = 0x22…22`), and native chains admit pre-EIP-155 transactions. `eip8282_inject factory` prints that
transaction after checking it: it recovers to the one-time sender `0x3fab184622dc19b6109349b94811493bf2a45362`,
and its `CREATE` lands on the factory. So the path a user could take on a live native chain has three steps:

1. Send 0.01 ETH (gas 100,000 x 100 gwei) to `0x3fab…5362`, then submit the factory transaction.
2. Call the factory with `salt ‖ initcode` for each predeploy (`eip8282_inject create2`). The tool refuses to
   sign unless `CREATE2(factory, salt, initcode)` equals the target. The salts and the init code are
   EIP-8282's deployment artefacts in ethereum/sys-asm (`src/builder_deposits`, `src/builder_exits`, built by
   its `scripts/`). Neither the EIP text nor alloy-eips carries them, so they are inputs. **Status: not yet
   obtained.** Build them from sys-asm at the EIP's pinned commit (`83f98012…`) before the round.
3. Optionally, make a paid builder-deposit call to `0x0000BFF4…8282` (184 bytes of calldata, per EIP-8282's
   request format), so a client that wrongly makes the calls would also emit a 0x03 request.

If the salts cannot be obtained in time, use the genesis variant below. It tests the same gate, but from
block 0 instead of mid-chain.

## Genesis variant (S5 alternative)

`eip8282_inject alloc` prints `allocAdditions`: alloy-eips' runtime code at both addresses with nonce 1. The
exit contract also gets its excess slot (slot 0) set to the inhibitor 2^256-1, which its constructor leaves.
The deposit contract's constructor leaves its storage at zero. Merge these entries into the round's genesis
alloc (V1 `genesis_8s.json` for a profile-1 round). This changes the genesis hash, so every client must load
the same file. gov5 loads it with its own genesis loader; n42-rs with `--chain <file>`.

## Running a round (submission and comparison)

On a profile-1 round (`genesis_8s.json`, mixed: validators 0-1 gov5, 2-3 n42-rs), after a few blocks:

1. Submit each raw transaction, in order, with `eth_sendRawTransaction`:
   `curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x…"]}' <rpc>`.
   Wait for each receipt (`eth_getTransactionReceipt`) before sending the next. If one client's pool
   refuses a pre-EIP-155 transaction, submit it to the other client. Block validity is the standard; the pool is
   not.
2. Confirm the code landed: `eth_getCode` at both predeploys returns the runtime code on every client.
3. For every block from the deployment to the end of the round, compare across all clients:
   - `eth_getBlockByNumber(n)`: `hash`, `stateRoot`, `receiptsRoot`, `requestsHash` (header n+1 carries block
     n's requests hash under deferred execution, AM25; it stays `sha256("")` =
     `0xe3b0c442…b855` unless a 7002 / 7251 request was made).
   - `eth_getStorageAt` of slots 0-3 at both predeploys. They must not change in any block, except through a
     user's own call such as the paid deposit, and they must be equal across clients.
4. Pass: equal block hashes on every client, every validator keeps committing, no refusals in the logs, and the
   predeploys' storage is left alone by the block's end. Fail, which is the pre-gate behaviour: a client whose
   `stateRoot` differs from the deployment block's successor onward, or a `requestsHash` other than
   `sha256("")` with no 7002 / 7251 activity.
