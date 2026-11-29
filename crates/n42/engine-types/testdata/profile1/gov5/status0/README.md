# Self-contained re-execution samples (R1, R2, R3)

One JSON file per sample. Each holds everything needed to re-execute ONE transaction without the gov5 database:
the pre-state of every account the tx touched, the block environment, the chain config in force, the raw signed tx,
and the result gov5 produced (which equals the stored receipt of the replay target t-full-p1).

| Sample | Block | Tx idx | Tx hash | Gas limit | Expected | Cause |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | 87467 | 0 | 0xf551c912...ec6f9 | 439668 | status 0, gasUsed 439668 | exact gas under London; Shanghai's initcode word cost (EIP-3860) leaves too little for the code deposit (the initcode finishes, RETURN is reached, the code deposit runs out of gas) |
| R2 | 9894927 | 0 | 0x21c4e2c5...c9055 | 46358 | status 0, gasUsed 46358 | EIP-8037 new-slot state gas (+ EIP-8038 SSTORE) |
| R3 | 9894853 | 1 | 0x7504d81e...5236e | 8000000 | status 0, gasUsed 8000000 | initcode finishes (RETURN reached, 6905 B of code); the code deposit (EIP-8037: hash cost + 1530 state gas per byte) runs out of gas |

## Format (`format: "n42-status0-sample/1"`)

All hex is 0x-prefixed lowercase. Addresses are lowercase 20-byte hex. Balances, storage keys and values are
32-byte big-endian hex (zero padded). Fork flags are on from genesis of the scenario (all `*Time` fields are 0),
i.e. Shanghai, Cancun, Prague, Osaka and Amsterdam (Glamsterdam) rules are all active in every sample.

- `pre`: geth-prestateTracer-like map `address -> {balance, nonce, code?, storage?}`. It is the state immediately
  before the tx: after the block's earlier txs and the EIP-4788 / EIP-2935 system calls. It contains every account
  the tx's execution read (sender, recipient, coinbase, create target, callees, code sources) and every storage slot
  it read or wrote. A storage slot that is not listed reads as zero. `code` is the full runtime code (keccak256 is
  the account's code hash).
- `absent`: addresses the execution queried that do not exist (treat as empty; do not create them).
- `env.gasLimit` is authoritative for execution: it is the gas limit of the replayed block in the replay target's own header (30,000,000 for all three; the replay chain re-seals source transactions under its own Profile-1 headers, so this is not the 2015/2020 source-chain limit). `config.hotstuff.gasLimit` is the substituted test-set value and plays no part in executing these samples.
- `env`: block environment. `number`, `timestamp`, `coinbase`, `gasLimit`, `baseFee`, `difficulty` (0),
  `prevRandao`, `parentHash`, `parentBeaconRoot`, `excessBlobGas`, `blobGasUsed`, `slotNumber` (EIP-7843),
  `txIndex`. Block-level gas meters before this tx: `execRemaining` (= gasLimit - blockExecGasBefore), `stateRemaining` (= gasLimit - blockStateGasBefore), `blockExecGasBefore` and
  `blockStateGasBefore` (EIP-8037 two-dimensional counters) and `cumulativeGasUsedBefore`. `blockHashes` lists any
  BLOCKHASH answers the tx needed (empty here).
- `config`: the `config` object of the target's Profile-1 genesis (same keys and notation: chainId 94,
  `n42Profile` 1, fork blocks, `shanghaiTime`..`amsterdamTime` = 0, `blobSchedule`), taken from
  the replay target's genesis, except `hotstuff`: that section is the public V10 standard test set
  (internal/testdata/profile1/standard_genesis.json), not the replay chain's, and does not affect EVM execution
  (see `hotstuffNote`). `rules`: gov5's flat per-fork booleans for this block (informational; gov5 verifies that the
  genesis config reproduces them). `bucket` / `description` give the cause text. Pre-Amsterdam gas schedules are not used: Amsterdam is active, so
  EIP-8037 state gas, EIP-8038 repriced storage/account access gas and EIP-7883 etc. apply.
- `tx`: `raw` is the signed EIP-2718 / legacy RLP (`hash` is its keccak256), `sender` is the recovered sender,
  `type`, `to` (absent for creates), `gas`.
- `expected`: `status`, `gasUsed` (the receipt's per-tx gas used), `returnData` (only on success; omitted on
  failure: gov5 reports the unstored runtime code after a code-deposit OOG, which is not consensus data), `logs` (address, topics, data),
  `post` (per touched address: new `balance`/`nonce`, `code` if deployed, `storage` changed slots, `deleted`; balances
  include the sender's fee debit and the coinbase tip credit), and `receiptStatus` / `receiptGasUsed` (the stored
  receipt of the replay target, equal to `status` / `gasUsed`).

Meters (EIP-8037): block gas is metered in two dimensions, execution and state. Inclusion of a tx is checked per
dimension (worst-case execution reservation <= `execRemaining`, worst-case state reservation <= `stateRemaining`;
gov5 CheckGasAmsterdam, common/gaspool.go), and the block's gasUsed = max(cumulative exec, cumulative state).
`blockExecGasBefore` / `blockStateGasBefore` are the cumulative counters of the earlier txs of the block. In R1 and R2
both are 0; in R3 exec is 21000 and state 0.

## What to check

Load `pre` into an empty state, apply `env` and `config`, execute `tx.raw` as tx `txIndex` of the block, and compare
`status` and `gasUsed` (the pass criterion), then logs and `post` if desired.

## Self-check by gov5 (tool/status0scan, cmd/status0trace)

    status0trace -target <db> -list <block,idx tsv> -prestate out.json   # capture + verify from the written file
    status0trace -verify out.json                                        # no database; uses only the JSON

The verifier re-executes from the JSON alone in an in-memory state with gov5's EVM and compares status, gasUsed,
return data, logs and the post-state diff. All three samples pass.
