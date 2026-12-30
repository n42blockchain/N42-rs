# eth-cl

Follows the beacon chain of an Ethereum network beside an execution client, over the Engine API.

**The consensus rules are not ours: they are [Lighthouse](https://github.com/sigp/lighthouse) v9.0.0
(Sigma Prime, Apache-2.0, `LICENSE-lighthouse`)**, used unchanged as a library and pinned by commit.
This program only picks the preset, reads the network directory and starts Lighthouse's beacon node
with Lighthouse's own flags. It has no validator duties and no keys, and no other program of this
repository depends on it or starts it.

```bash
cd eth-cl
CXX=clang++ cargo build --release      # LevelDB's build refuses some versions of g++
target/release/eth-cl --datadir <dir> --testnet-dir <network dir> \
  --execution-endpoint http://127.0.0.1:8551 --execution-jwt <file> \
  --checkpoint-sync-url <beacon API>
```

The network directory holds `config.yaml`, `deposit_contract_block.txt` and, unless a beacon API gives
it, `genesis.ssz`. It is required: no public network is followed by default. `--help` lists the flags.
