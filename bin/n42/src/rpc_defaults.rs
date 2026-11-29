// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The node's defaults for reth's RPC server flags.
//!
//! Request decompression: Blockscout (v12, PR 14303) sends heavy calls
//! (`debug_*`, `trace_*`, `eth_getBlockReceipts`) with `Content-Encoding: gzip`;
//! gov5 accepts them, reth refuses them unless `--http.decompression` is set.
//! The node turns gzip and deflate on by default; the flag still overrides
//! the list. Upstream's layer (`reth_rpc_layer::DecompressionLayer`) limits the
//! compressed and the decompressed body to `--rpc.max-request-size` (413
//! beyond it), refuses an encoding it was not given with 415, and leaves
//! `identity` and uncompressed requests alone.

use reth_node_core::args::DefaultRpcServerArgs;

/// Request encodings the HTTP RPC server decompresses unless
/// `--http.decompression` names others.
pub const DEFAULT_HTTP_DECOMPRESSION: &[&str] = &["gzip", "deflate"];

/// The node's [`DefaultRpcServerArgs`].
pub fn rpc_server_defaults() -> DefaultRpcServerArgs {
    DefaultRpcServerArgs::default().with_http_decompression_algorithms(Some(
        DEFAULT_HTTP_DECOMPRESSION
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    ))
}

/// Installs [`rpc_server_defaults`] as reth's global RPC defaults. Must run
/// before the command line is parsed (clap reads the defaults then); a second
/// call, or one after the defaults were first read, changes nothing and
/// returns `false`.
pub fn init_rpc_server_defaults() -> bool {
    rpc_server_defaults().try_init().is_ok()
}
