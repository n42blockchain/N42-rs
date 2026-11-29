# Self-contained re-execution samples (R1, R2, R3)

One JSON file per sample. Each holds everything needed to re-execute ONE transaction without the gov5 database:
the pre-state of every account the tx touched, the block environment, the chain config in force, the raw signed tx,
and the result gov5 produced (which equals the stored receipt of the replay target t-full-p1).

| Sample | Block | Tx idx | Tx hash | Gas limit | Expected | Cause |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | 87467 | 0 | 0xf551c912...ec6f9 | 439668 | status 0, gasUsed 439668 | EIP-3860 initcode word cost |
| R2 | 9894927 | 0 | 0x21c4e2c5...c9055 | 46358 | status 0, gasUsed 46358 | EIP-8037 new-slot state gas (+ EIP-8038 SSTORE) |
| R3 | 9894853 | 1 | 0x7504d81e...5236e | 8000000 | status 0, gasUsed 8000000 | EIP-8037 code-deposit state gas |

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
- `env`: block environment. `number`, `timestamp`, `coinbase`, `gasLimit`, `baseFee`, `difficulty` (0),
  `prevRandao`, `parentHash`, `parentBeaconRoot`, `excessBlobGas`, `blobGasUsed`, `slotNumber` (EIP-7843),
  `txIndex`. Block-level gas meters before this tx: `gasPoolRemaining`, `blockExecGasBefore` and
  `blockStateGasBefore` (EIP-8037 two-dimensional counters) and `cumulativeGasUsedBefore`. `blockHashes` lists any
  BLOCKHASH answers the tx needed (empty here).
- `config`: gov5 `params.ChainConfig` JSON (chainId 94; fork activation times); `rules`: the flat per-fork booleans
  for this block (IsShanghai ... IsGlamsterdam). Pre-Amsterdam gas schedules are not used: Amsterdam is active, so
  EIP-8037 state gas, EIP-8038 repriced storage/account access gas and EIP-7883 etc. apply.
- `tx`: `raw` is the signed EIP-2718 / legacy RLP (`hash` is its keccak256), `sender` is the recovered sender,
  `type`, `to` (absent for creates), `gas`.
- `expected`: `status`, `gasUsed` (the receipt's per-tx gas used), `returnData`, `logs` (address, topics, data),
  `post` (per touched address: new `balance`/`nonce`, `code` if deployed, `storage` changed slots, `deleted`; balances
  include the sender's fee debit and the coinbase tip credit), and `receiptStatus` / `receiptGasUsed` (the stored
  receipt of the replay target, equal to `status` / `gasUsed`).

## What to check

Load `pre` into an empty state, apply `env` and `config`, execute `tx.raw` as tx `txIndex` of the block, and compare
`status` and `gasUsed` (the pass criterion), then logs and `post` if desired.

## Self-check by gov5 (tool/status0scan, cmd/status0trace)

    status0trace -target <db> -list <block,idx tsv> -prestate out.json   # capture + verify from the written file
    status0trace -verify out.json                                        # no database; uses only the JSON

The verifier re-executes from the JSON alone in an in-memory state with gov5's EVM and compares status, gasUsed,
return data, logs and the post-state diff. All three samples pass.
