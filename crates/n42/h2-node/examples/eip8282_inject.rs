// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Produces what a cross-client round needs to put code at the two EIP-8282
//! predeploys on a native chain, the scenario `docs/EVM2_PORT_PLAN.md` S5 / S6
//! use to check that no client makes the builder-request calls there
//! (standard D2). It talks to no node; `docs/EIP8282_INJECTION.md` says how a
//! round submits the output and compares the clients.
//!
//! EIP-8282 defines no deployment transaction of its own: both contracts are
//! deployed by `CREATE2` through EIP-7997's factory at
//! `0x4e59b44847b379578588920cA78FbF26c0B4956C`, with a mined salt. A
//! transaction with an ordinary (or a pre-EIP-155) sender cannot target a
//! fixed address directly, because a plain `CREATE` lands at
//! `keccak(rlp(sender, nonce))`; only the factory reaches the predeploy
//! addresses. The factory itself is keyless-deployable: its Nick's-method
//! transaction is pre-EIP-155 (`v = 27`), so a native chain, which admits
//! such transactions, can be given it by anyone who funds the one-time sender.
//!
//!   `eip8282_inject factory`
//!       the factory's keyless deployment (raw hex), checked here: it recovers
//!       to its one-time sender and its `CREATE` lands on the factory address.
//!       Fund the sender with gas x gas price (0.01 ETH) first.
//!
//!   `eip8282_inject create2 --key <hex> --nonce <n> [--chain-id <id> | --pre155]
//!       [--gas-price <wei>] [--gas <n>] --target deposit|exit --salt <32-byte hex> --initcode <hex>`
//!       a legacy transaction to the factory with `salt ‖ initcode` as data,
//!       refused unless `CREATE2(factory, salt, initcode)` is the target
//!       predeploy. The salt and the init code are EIP-8282's deployment
//!       artefacts (ethereum/sys-asm); they are not in the EIP text, nor in
//!       alloy-eips, so they are inputs here.
//!
//!   `eip8282_inject alloc`
//!       the genesis-variant alternative (S5): `allocAdditions` with the
//!       runtime code alloy-eips ships at both addresses, nonce 1, and the
//!       exit contract's excess slot at the inhibitor 2^256-1 its constructor
//!       leaves (the deposit contract's constructor leaves storage at zero).

use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{address, hex, keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use serde_json::json;

/// EIP-7997's factory (the deterministic-deployment proxy's address).
const FACTORY: Address = address!("0x4e59b44847b379578588920cA78FbF26c0B4956C");
/// The factory's one-time deployer, recovered from [`FACTORY_DEPLOYMENT`].
const FACTORY_DEPLOYER: Address = address!("0x3fab184622dc19b6109349b94811493bf2a45362");
/// The factory's keyless deployment: legacy, nonce 0, gas price 100 gwei,
/// gas 100,000, `v = 27`, `r = s = 0x2222…22` (Nick's method).
const FACTORY_DEPLOYMENT: &str = "f8a58085174876e800830186a08080b853604580600e600039806000f350fe7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf31ba02222222222222222222222222222222222222222222222222222222222222222a02222222222222222222222222222222222222222222222222222222222222222";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn required(args: &[String], name: &str) -> Result<String, Box<dyn std::error::Error>> {
    arg(args, name).ok_or_else(|| format!("{name} is required").into())
}

fn factory() -> Result<(), Box<dyn std::error::Error>> {
    let raw = hex::decode(FACTORY_DEPLOYMENT)?;
    let tx = TxEnvelope::decode_2718(&mut raw.as_slice())?;
    let TxEnvelope::Legacy(signed) = &tx else { return Err("the factory deployment is not a legacy transaction".into()) };
    if signed.tx().chain_id.is_some() {
        return Err("the factory deployment is not pre-EIP-155".into());
    }
    let sender = signed.recover_signer()?;
    if sender != FACTORY_DEPLOYER || sender.create(0) != FACTORY {
        return Err(format!("recovered {sender}, CREATE at {}; expected {FACTORY_DEPLOYER} -> {FACTORY}", sender.create(0)).into());
    }
    let cost = U256::from(signed.tx().gas_price) * U256::from(signed.tx().gas_limit);
    println!("{}", serde_json::to_string_pretty(&json!({
        "what": "EIP-7997 factory, keyless (pre-EIP-155) deployment",
        "factory": FACTORY,
        "sender": sender,
        "fundSenderWithWei": cost.to_string(),
        "txHash": signed.hash(),
        "raw": format!("0x{FACTORY_DEPLOYMENT}"),
    }))?);
    Ok(())
}

fn create2(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let signer: PrivateKeySigner = required(args, "--key")?.trim_start_matches("0x").parse()?;
    let nonce: u64 = required(args, "--nonce")?.parse()?;
    let chain_id = if args.iter().any(|a| a == "--pre155") { None } else { Some(required(args, "--chain-id")?.parse::<u64>()?) };
    let gas_price: u128 = arg(args, "--gas-price").map_or(Ok(1_000_000_000), |v| v.parse())?;
    let gas_limit: u64 = arg(args, "--gas").map_or(Ok(3_000_000), |v| v.parse())?;
    let target = match required(args, "--target")?.as_str() {
        "deposit" => alloy_eips::eip8282::BUILDER_DEPOSIT_CONTRACT_ADDRESS,
        "exit" => alloy_eips::eip8282::BUILDER_EXIT_CONTRACT_ADDRESS,
        other => return Err(format!("--target deposit|exit, not {other}").into()),
    };
    let salt = B256::from_slice(&hex::decode(required(args, "--salt")?)?);
    let initcode = hex::decode(required(args, "--initcode")?)?;
    let lands = FACTORY.create2(salt, keccak256(&initcode));
    if lands != target {
        return Err(format!("CREATE2(factory, salt, initcode) is {lands}, not {target}: wrong salt or init code").into());
    }
    let mut input = salt.to_vec();
    input.extend_from_slice(&initcode);
    let tx = TxLegacy { chain_id, nonce, gas_price, gas_limit, to: TxKind::Call(FACTORY), value: U256::ZERO, input: Bytes::from(input) };
    let signature = signer.sign_hash_sync(&tx.signature_hash())?;
    let envelope = TxEnvelope::from(tx.into_signed(signature));
    println!("{}", serde_json::to_string_pretty(&json!({
        "what": "EIP-8282 predeploy through the EIP-7997 factory",
        "target": target,
        "sender": signer.address(),
        "pre155": chain_id.is_none(),
        "txHash": envelope.tx_hash(),
        "raw": format!("0x{}", hex::encode(envelope.encoded_2718())),
    }))?);
    Ok(())
}

fn alloc() -> Result<(), Box<dyn std::error::Error>> {
    use alloy_eips::eip8282::{
        BUILDER_DEPOSIT_CONTRACT_ADDRESS, BUILDER_DEPOSIT_CONTRACT_CODE, BUILDER_EXIT_CONTRACT_ADDRESS,
        BUILDER_EXIT_CONTRACT_CODE,
    };
    let inhibitor = format!("{:#066x}", U256::MAX);
    println!("{}", serde_json::to_string_pretty(&json!({
        BUILDER_DEPOSIT_CONTRACT_ADDRESS.to_string(): {
            "balance": "0x0", "nonce": "0x1", "code": BUILDER_DEPOSIT_CONTRACT_CODE,
        },
        BUILDER_EXIT_CONTRACT_ADDRESS.to_string(): {
            "balance": "0x0", "nonce": "0x1", "code": BUILDER_EXIT_CONTRACT_CODE,
            "storage": { format!("{:#066x}", 0): inhibitor },
        },
    }))?);
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("factory") => factory(),
        Some("create2") => create2(&args[1..]),
        Some("alloc") => alloc(),
        _ => Err("usage: eip8282_inject factory | create2 ... | alloc (see the file's docs)".into()),
    }
}
