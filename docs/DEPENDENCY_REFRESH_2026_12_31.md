# Dependency refresh, 2026-12-31

Branch `chore/deps-2026-12-31`. reth v2.12.1 and evm2 1.0.0 are still the newest releases, so they
stay. No database or wire format, consensus answer or default changes.

| Part | From | To |
| --- | --- | --- |
| Rust (`rust-toolchain.toml`) | 1.100.0 | 1.101.0 |
| alloy (every crate, both local copies too) | 2.9.1 | 2.10.0 |
| tokio | 1.55.0 | 1.55.1 |
| hyper-util, reqwest | 0.1.22, 0.13.5 | 0.1.23, 0.13.6 |
| serde_json, thiserror, syn | 1.0.157, 2.0.24, 3.0.10 | 1.0.158, 2.0.28, 3.0.14 |
| flate2, async-compression | 1.1.11, 0.4.55 | 1.2.0, 0.4.58 |
| nix (our use) | 0.31 | 0.32 |
| similar-asserts (tests) | 1.7.0 | 2.0.0 |
| codspeed-criterion-compat (benches) | 4.7.0 | 6.2.0 |
| hash-db `=0.15.2` | pinned | removed, nothing used it |

The rest of `Cargo.lock` moves by patch versions only. `ddn` has a lock file of its own and moves the
same way. The sources of `alloy-rpc-types-engine` and `alloy-rpc-types-beacon` are the same upstream
in 2.9.1 and 2.10.0, so our copies only take the new version number.

Already the newest: blst 0.3.17, c-kzg 2.1.8, secp256k1 0.33.1, curve25519-dalek 5.1.1,
ed25519-dalek 3.0.0, blake3 1.8.9, libp2p 0.57.1, gossipsub 0.50.1.

## Held back

- With reth v2.12.1, which uses the older major version too: base64, itertools, k256, lz4_flex, zstd,
  metrics and its exporters, notify, parking_lot, proptest, rand, roaring, rocksdb, sha2, smallvec,
  strum, sysinfo, tikv-jemallocator, toml. A second version beside reth's would split types, metrics
  registries or linked C libraries.
- `jsonwebtoken` with alloy-rpc-types-engine; `secp256k1` 0.30 in `n42-h2-node` with alloy-consensus.
- `jni` 0.21 in `mobile-sdk`: the new API needs a test on a device.
- `opentelemetry_sdk` 0.30 and `rpassword` 5.0 in `eth-cl`: Lighthouse v9.0.0, still the newest
  release, asks for them; they move with it.
- `docs/sigbench`: its lock file belongs to the figures measured with it.
- `vendor/dependency-repairs`: all 17 stay. No upstream release has the repairs.
