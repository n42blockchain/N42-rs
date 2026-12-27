# Dependency refresh, 2026-12-27

Branch `chore/update-deps`. reth v2.12.1 and evm2 1.0.0 are the newest releases, so they stay.

- `cargo update`: every package goes to the newest version its users allow. The larger moves:
  alloy 2.7.0 to 2.9.1, alloy-primitives and alloy-sol-types 1.7.3 to 1.8.1, alloy-hardforks 0.4.13
  (it schedules Amsterdam on Ethereum mainnet, timestamp 1800974423), curve25519-dalek 5.1.1 (one
  version in the lock instead of two; `n42-tx-types` asks for it by name), tokio 1.55, rustls 0.23.49.
- `alloy-rpc-types-engine` and `alloy-rpc-types-beacon`: upstream's sources are the same in 2.7.0
  and 2.9.1, so our copies only take the new version number.
- Local repairs: `alloy-primitives` is dropped (1.8.1 no longer needs it), `revm-bytecode` is dropped
  (nothing uses it since evm2), `syn-solidity` moves to 1.8.1 and `pprof_util` to 0.8.3 with the same
  patch. The others stay: upstream has no newer release that makes them needless.
- `ddn` has a lock file of its own and is updated the same way.
- `rust-toolchain.toml` names Rust 1.100.0, reth's own floor, for every build.

## Held back

- Newer major versions of crates that reth v2.12.1 uses too (rand, parking_lot, metrics, sha2, k256,
  secp256k1, rocksdb, tikv-jemallocator, strum, notify, roaring, sysinfo, toml, nix and others). A
  second version beside reth's would split types, metrics registries or linked C libraries. They move
  with reth.
- `jni` 0.21 to 0.22 in `mobile-sdk`: a new API for the phone binding, which needs a test on a device.
- `docs/sigbench`: its lock file belongs to the figures measured with it.
- `tests/typescript` has no lock file; an install takes the newest version in each range.
