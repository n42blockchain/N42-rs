// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hammers a node's `eth_sendRawTransaction` with valid transactions whose
//! refusal is known in advance, and counts every answer that differs.
//!
//!   `rawtx_hammer` --rpc <http://127.0.0.1:8545> [--chain-id 1143] [--key <hex>]
//!                  [--batch 500] [--conc 8] [--total 1000000] [--first-nonce 0]
//!
//! Each transaction is a faucet transfer of the faucet's whole balance, so
//! the pool must refuse every one with exactly
//! `insufficient funds for gas * price + value: have <balance> want <cost>`,
//! and nothing is ever admitted: the node's state and pool never change and
//! the run can be as long as wanted. Anything else is an anomaly and printed
//! with the transaction's nonce, hash and raw bytes, then the same bytes are
//! sent again by themselves to say whether it was transient:
//!
//! * `expected a valid hex string` on these bytes: the node misread the JSON;
//! * `invalid transaction signature`: it misdecoded or misrecovered the bytes;
//! * `have <other>`: it recovered another sender (`have 0`) or misread the
//!   faucet's state;
//! * an acceptance: it read a balance larger than the faucet's.
//!
//! This is the funding step of `tx_flood` (batches of the faucet's
//! consecutive nonces, `--batch` elements a JSON-RPC array) with the outcome
//! made deterministic, written to look for the loop351 funding refusals.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{keccak256, Address, TxKind, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use serde_json::{json, Value};

const GAS: u64 = 21_000;
const GAS_PRICE: u128 = 1_000_000_000;

struct Args {
    rpc: String,
    chain_id: u64,
    key: String,
    batch: u64,
    conc: u64,
    total: u64,
    first_nonce: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        rpc: "http://127.0.0.1:8545".into(),
        chain_id: 1143,
        // hardhat account 0, which the devnet genesis funds.
        key: "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".into(),
        batch: 500,
        conc: 8,
        total: 1_000_000,
        first_nonce: 0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        let number = |v: String| v.parse::<u64>().map_err(|e| format!("{flag}: {e}"));
        match flag.as_str() {
            "--rpc" => args.rpc = value()?,
            "--chain-id" => args.chain_id = number(value()?)?,
            "--key" => args.key = value()?,
            "--batch" => args.batch = number(value()?)?.max(1),
            "--conc" => args.conc = number(value()?)?.max(1),
            "--total" => args.total = number(value()?)?,
            "--first-nonce" => args.first_nonce = number(value()?)?,
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(args)
}

fn call(client: &reqwest::blocking::Client, rpc: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let response: Value =
        client.post(rpc).json(&body).send().and_then(|r| r.json()).map_err(|e| format!("{method}: {e}"))?;
    response.get("result").cloned().ok_or_else(|| format!("{method}: {response}"))
}

fn hex_u256(value: &Value) -> Result<U256, String> {
    let text = value.as_str().ok_or("not a string")?;
    U256::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
}

/// The faucet transfer at `nonce` of `value` wei, as `eth_sendRawTransaction`'s hex.
fn signed(key: &PrivateKeySigner, chain_id: u64, nonce: u64, value: U256) -> Result<String, String> {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: GAS,
        max_fee_per_gas: GAS_PRICE,
        max_priority_fee_per_gas: GAS_PRICE / 10,
        // A fixed recipient: the sender is what the run checks.
        to: TxKind::Call(Address::with_last_byte(0x42)),
        value,
        ..Default::default()
    };
    let signature = key.sign_hash_sync(&tx.signature_hash()).map_err(|e| e.to_string())?;
    let envelope: TxEnvelope = tx.into_signed(signature).into();
    Ok(alloy_primitives::hex::encode_prefixed(envelope.encoded_2718()))
}

/// Sends `raws` as one JSON-RPC array and returns each element's answer by id.
fn send_batch(client: &reqwest::blocking::Client, rpc: &str, raws: &[String]) -> Result<Vec<Value>, String> {
    let body: Vec<Value> = raws
        .iter()
        .enumerate()
        .map(|(id, raw)| json!({"jsonrpc": "2.0", "id": id, "method": "eth_sendRawTransaction", "params": [raw]}))
        .collect();
    let response: Value =
        client.post(rpc).json(&body).send().and_then(|r| r.json()).map_err(|e| format!("batch: {e}"))?;
    let Value::Array(results) = response else { return Err(format!("batch refused: {response}")) };
    let mut by_id = vec![Value::Null; raws.len()];
    for result in results {
        if let Some(id) = result.get("id").and_then(Value::as_u64).and_then(|id| usize::try_from(id).ok())
            && id < by_id.len()
        {
            by_id[id] = result;
        }
    }
    Ok(by_id)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args()?;
    let key: PrivateKeySigner = args.key.parse()?;
    let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build()?;
    let balance = hex_u256(&call(&client, &args.rpc, "eth_getBalance", json!([key.address(), "latest"]))?)?;
    let want = balance + U256::from(GAS_PRICE * u128::from(GAS));
    let expected = format!("insufficient funds for gas * price + value: have {balance} want {want}");
    println!(
        "hammer       : {} holds {balance} wei; {} transactions in batches of {} over {} connections",
        key.address(),
        args.total,
        args.batch,
        args.conc
    );

    let batches = args.total.div_ceil(args.batch);
    let next = AtomicU64::new(0);
    let (sent, anomalies, transient) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..args.conc {
            scope.spawn(|| {
                let client = match reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build() {
                    Ok(client) => client,
                    Err(err) => return eprintln!("client: {err}"),
                };
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= batches {
                        return;
                    }
                    let first = args.first_nonce + index * args.batch;
                    let count = args.batch.min(args.total - index * args.batch);
                    let raws: Result<Vec<String>, String> =
                        (first..first + count).map(|nonce| signed(&key, args.chain_id, nonce, balance)).collect();
                    let raws = match raws {
                        Ok(raws) => raws,
                        Err(err) => return eprintln!("sign: {err}"),
                    };
                    let answers = match send_batch(&client, &args.rpc, &raws) {
                        Ok(answers) => answers,
                        Err(err) => {
                            eprintln!("send: {err}");
                            continue;
                        }
                    };
                    sent.fetch_add(count, Ordering::Relaxed);
                    for (id, answer) in answers.iter().enumerate() {
                        let message = answer.pointer("/error/message").and_then(Value::as_str);
                        if message == Some(expected.as_str()) {
                            continue;
                        }
                        anomalies.fetch_add(1, Ordering::Relaxed);
                        let raw = &raws[id];
                        let hash = alloy_primitives::hex::decode(raw).map(keccak256).unwrap_or_default();
                        // The same bytes again, by themselves.
                        let again = send_batch(&client, &args.rpc, std::slice::from_ref(raw))
                            .ok()
                            .and_then(|a| a.into_iter().next())
                            .unwrap_or(Value::Null);
                        let recovered = again.pointer("/error/message").and_then(Value::as_str) == Some(&expected);
                        if recovered {
                            transient.fetch_add(1, Ordering::Relaxed);
                        }
                        println!(
                            "ANOMALY      : nonce {} hash {hash} answer {answer} resend {} raw {raw}",
                            first + id as u64,
                            if recovered { "expected (transient)".to_string() } else { again.to_string() }
                        );
                    }
                }
            });
        }
        scope.spawn(|| {
            let mut last = 0;
            while next.load(Ordering::Relaxed) < batches + args.conc {
                std::thread::sleep(Duration::from_secs(5));
                let now = sent.load(Ordering::Relaxed);
                println!(
                    "hammer +{:4.0}s: sent {now} ({:.0}/s), anomalies {}",
                    started.elapsed().as_secs_f64(),
                    (now - last) as f64 / 5.0,
                    anomalies.load(Ordering::Relaxed)
                );
                last = now;
                if now >= args.total {
                    return;
                }
            }
        });
    });
    let elapsed = started.elapsed().as_secs_f64();
    println!(
        "hammer done  : sent {} in {elapsed:.1}s ({:.0}/s), anomalies {}, transient {}",
        sent.load(Ordering::Relaxed),
        sent.load(Ordering::Relaxed) as f64 / elapsed,
        anomalies.load(Ordering::Relaxed),
        transient.load(Ordering::Relaxed)
    );
    if anomalies.load(Ordering::Relaxed) > 0 {
        std::process::exit(1);
    }
    Ok(())
}
