// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The HTTP RPC server, configured from the node's command-line defaults,
//! accepts gzip and deflate request bodies (Blockscout v12 compresses heavy
//! calls), caps the decompressed size at `--rpc.max-request-size` and
//! refuses encodings it does not decode.
//!
//! The server listens on an ephemeral 127.0.0.1 port with a stub module; the
//! layer stack is the one `RpcServerConfig::start` builds for the node.

#![allow(missing_docs, unused_crate_dependencies)]

use clap::Parser;
use flate2::{
    Compression,
    write::{GzEncoder, ZlibEncoder},
};
use jsonrpsee::RpcModule;
use reth_node_core::args::RpcServerArgs;
use reth_rpc_builder::{RpcServerHandle, TransportRpcModules, config::RethRpcServerConfig};
use std::io::Write;

#[derive(Debug, Parser)]
struct Line {
    #[command(flatten)]
    rpc: RpcServerArgs,
}

const RECEIPTS: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockReceipts","params":["0x1"]}"#;
const TRACE: &str = r#"{"jsonrpc":"2.0","id":2,"method":"debug_traceBlockByNumber","params":["0x1",{"tracer":"callTracer"}]}"#;

async fn start(extra: &[&str]) -> RpcServerHandle {
    // `false` when another test in this binary installed them first.
    let _ = n42::rpc_defaults::init_rpc_server_defaults();
    let args = [
        "n42",
        "--ipcdisable",
        "--http",
        "--http.addr",
        "127.0.0.1",
        "--http.port",
        "0",
    ];
    let line = Line::parse_from(args.iter().chain(extra.iter()));
    assert_eq!(
        line.rpc.http_decompression_algorithms.as_deref(),
        Some(&["gzip".to_owned(), "deflate".to_owned()][..]),
        "the node's default must enable gzip and deflate request bodies"
    );
    let mut module = RpcModule::new(());
    module
        .register_method(
            "eth_getBlockReceipts",
            |_, _, _| serde_json::json!([{"status": "0x1"}]),
        )
        .unwrap();
    module
        .register_method(
            "debug_traceBlockByNumber",
            |_, _, _| serde_json::json!([{"result": {}}]),
        )
        .unwrap();
    let modules = TransportRpcModules::default().with_http(module);
    line.rpc
        .rpc_server_config()
        .start(&modules)
        .await
        .expect("start rpc server")
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

async fn post(handle: &RpcServerHandle, encoding: Option<&str>, body: Vec<u8>) -> (u16, String) {
    let url = format!("http://{}", handle.http_local_addr().unwrap());
    let mut req = reqwest::Client::new()
        .post(url)
        .header("content-type", "application/json")
        .body(body);
    if let Some(encoding) = encoding {
        req = req.header("content-encoding", encoding);
    }
    let resp = req.send().await.expect("send");
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap_or_default())
}

fn assert_result(status: u16, body: &str, id: u64) {
    assert_eq!(status, 200, "body: {body}");
    let v: serde_json::Value = serde_json::from_str(body).expect("json response");
    assert_eq!(v["id"], id, "body: {body}");
    assert!(v.get("result").is_some(), "no result: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compressed_and_plain_requests() {
    let handle = start(&[]).await;

    let (s, b) = post(&handle, Some("gzip"), gzip(RECEIPTS.as_bytes())).await;
    assert_result(s, &b, 1);
    let (s, b) = post(&handle, Some("gzip"), gzip(TRACE.as_bytes())).await;
    assert_result(s, &b, 2);
    // Content codings are case-insensitive (RFC 9110 8.4.1).
    let (s, b) = post(&handle, Some("GZIP"), gzip(RECEIPTS.as_bytes())).await;
    assert_result(s, &b, 1);

    let (s, b) = post(&handle, Some("deflate"), deflate(RECEIPTS.as_bytes())).await;
    assert_result(s, &b, 1);

    let (s, b) = post(&handle, None, RECEIPTS.as_bytes().to_vec()).await;
    assert_result(s, &b, 1);
    let (s, b) = post(&handle, Some("identity"), RECEIPTS.as_bytes().to_vec()).await;
    assert_result(s, &b, 1);

    // A gzip batch, the shape Blockscout sends in chunks.
    let batch = format!("[{RECEIPTS},{TRACE}]");
    let (s, b) = post(&handle, Some("gzip"), gzip(batch.as_bytes())).await;
    assert_eq!(s, 200, "body: {b}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&b)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    handle.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_encodings_are_refused() {
    let handle = start(&[]).await;
    let (s, _) = post(&handle, Some("x-bogus"), RECEIPTS.as_bytes().to_vec()).await;
    assert_eq!(s, 415);
    // Brotli is a reth option but not one of the node's defaults.
    let (s, _) = post(&handle, Some("br"), RECEIPTS.as_bytes().to_vec()).await;
    assert_eq!(s, 415);
    // Claims gzip, is not gzip.
    let (s, _) = post(&handle, Some("gzip"), RECEIPTS.as_bytes().to_vec()).await;
    assert_ne!(s, 200);
    handle.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decompression_bomb_is_capped() {
    // A 1 MB request cap; the bomb inflates to 256 MB from ~250 KB.
    let handle = start(&["--rpc.max-request-size", "1"]).await;
    let inflated = 256usize << 20;
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    let chunk = vec![b' '; 1 << 20];
    for _ in 0..(inflated >> 20) {
        enc.write_all(&chunk).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(
        bomb.len() < (1 << 20),
        "the compressed bomb itself fits under the cap"
    );

    let before = std::time::Instant::now();
    let (s, b) = post(&handle, Some("gzip"), bomb).await;
    assert_eq!(s, 413, "body: {b}");
    // The layer stops reading at the cap: it never inflates the whole body.
    assert!(before.elapsed() < std::time::Duration::from_secs(5));

    // A compressed body that inflates to just under the cap still passes.
    let padding = " ".repeat((1 << 20) - RECEIPTS.len() - 1024);
    let near = format!("{RECEIPTS}{padding}");
    let (s, b) = post(&handle, Some("gzip"), gzip(near.as_bytes())).await;
    assert_result(s, &b, 1);
    handle.stop().unwrap();
}
