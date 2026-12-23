# n42-secp256k1-x8

Batched secp256k1 public-key recovery with AVX-512 IFMA: gov5's eight-lane
`recover_x8` kernel behind a safe Rust batch API, with the node's current
libsecp256k1 recovery as fallback and as the differential reference.

Not wired into the node. A caller that wires it in gates it on
`N42_SECP_X8=1` (`knob_enabled()`, default off).

## Provenance of the C kernel

`csrc/recover_x8.c` and `csrc/recover_x8.h` are byte-exact copies of gov5
(`N42-gov5`) commit `c33399c275e202e032aeb49eed8d167137c14996`
(`crypto/secp256k1x8/`), taken with `git show c33399c27:<path> > <file>`.
Do not edit them; replace them the same way and update the hashes.

| file | sha256 |
| --- | --- |
| `csrc/recover_x8.c` | `54f714ad3d6c954d3e533221c2cb1ffca1d74d9e43dee195c7e0d8245d8a11cb` |
| `csrc/recover_x8.h` | `5f1d36c3d1ba02fa7ed65a14fd22440dd3d8752db09b844abcaa2ec3edb760d2` |

```bash
sha256sum crates/n42/secp256k1-x8/csrc/*
git -C ../N42-gov5 show c33399c27:crypto/secp256k1x8/recover_x8.c | sha256sum
```

The kernel has no libsecp256k1 dependency: lanes it does not handle are
reported back (`ok[i] = 0`) and recovered on the Rust side. Algorithm and
measurements: gov5's note `/data/n42-build/perf/gov5/ECRECOVER-NOTE.md`.

## Build

`build.rs` compiles the file with `cc` at `-O3` (gov5's cgo flags) and passes
no `-m` target flags: the file itself enables
`avx512f,avx512ifma,avx512dq,avx512vl,avx512bw,bmi2` with a
`#pragma GCC target` / `#pragma clang attribute` region around the vector code
and keeps its scalar mod-n code on the baseline target on purpose. Only on
`x86_64`; elsewhere every call takes the fallback.

## Runtime selection and fallback

- `x8_supported()`: `is_x86_feature_detected!` for avx512f, avx512ifma,
  avx512dq, avx512vl, avx512bw and bmi2 (gov5's `Supported`). The kernel's
  table (`n42_x8_init`) is built once, under a `OnceLock`, before the first call.
- Fallback and reference: `recover_pubkey_reference`, the body of
  alloy-consensus 2.5.0 `impl_secp256k1::recover_signer_unchecked`
  (secp256k1 0.30 / libsecp256k1, `RecoverableSignature::from_compact` +
  `SECP256K1.recover_ecdsa`), the call behind `recover_signer[_unchecked]`
  that transaction ingest uses today (`PoolTransaction::try_recover`).
  It returns the key instead of the address; `recover_addresses` hashes it.
- `recover_pubkeys` / `recover_addresses` accept high `s` (unchecked);
  `recover_addresses_eip2` applies `recover_signer`'s rule (`s > n/2` is
  `HighS`).
- Inputs go to the kernel in calls of up to 64 (`KERNEL_BATCH`); any input
  length is accepted.

## Tests

```bash
cargo test -p n42-secp256k1-x8                       # 100k differential, edges, FFI proptest
taskset -c 0-98,100-226,228-255 cargo test --release -p n42-secp256k1-x8 \
    --test differential -- --ignored --nocapture     # 10,000,000 differential
```

`N42_SECP_X8_DIFF_N` sets the count, `N42_SECP_X8_SEED` replays a run.
Every item is compared with the reference, including which are rejected,
and (recovery ids 0 and 1) with alloy-consensus's `recover_signer_unchecked`
and `recover_signer`.

Fuzz (cargo-fuzz, not a workspace member):

```bash
cd crates/n42/secp256k1-x8/fuzz
taskset -c 0-98,100-226,228-255 cargo +nightly fuzz run recover -- -max_total_time=1800
```

Bench (one pinned core):

```bash
cargo build --release -p n42-secp256k1-x8 --example bench
taskset -c 8 $CARGO_TARGET_DIR/release/examples/bench
```

On this host never use core 99 (CPUs 99/227): it computes wrongly under
vector load.
