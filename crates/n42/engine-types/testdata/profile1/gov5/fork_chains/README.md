# Signed chains over the fork times (Standard Profile 1, AM51)

Made by gov5's replay from a synthetic source, with seven validator keys derived from public strings; checked by its auditor:
`go test -tags nosqlite,noboltdb ./internal/replay -run 'TestProfile1ForkChains$'` (`N42_PROFILE1_VECTORS_UPDATE=1` rewrites the files).

- `fork_chain_t.json`: chain 1373, S = 0, `amsterdamTime` at block 7. Every client imports blocks 1 to 12.
- `fork_chain_s.json`: `shanghaiTime` to `osakaTime` at block 4, `amsterdamTime` at block 8. A client that does not run
  blocks before S accepts the genesis (`genesisHash`) and refuses block 1. gov5 runs all of it.

`genesis` is the genesis file as given to a client. Per block: `rlp` as on the wire (header, transactions, the empty verifier list, the two rewards),
`hash`, `stateRootAfter` (the QMDB root after this block, which block n+1 carries), `receiptsRoot`, `gasUsed` and one row per
transaction. The CommitQC of block n is in the extraData of block n+1; that of block 12 is `headCommitQC`.
