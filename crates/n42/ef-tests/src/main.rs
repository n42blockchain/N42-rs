// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-ef-tests [--exceptions <file>] state|transactions|blocks|engine <results.json> <path>...`: Ethereum's
//! execution-spec tests through the runners of evm2 (state) and reth, transactions
//! as `eth_sendRawTransaction` takes them, on the crates of this workspace.
//!
//! Ends with 1 if a case failed that the exceptions (full names, one a line) do not name, a named one
//! passed, a file could not be read or a collected case has no result.

use alloy_consensus::Transaction;
use alloy_eips::Decodable2718;
use alloy_genesis::Genesis;
use alloy_primitives::{Bytes, U256};
use ef_tests::{
    case::load_json,
    cases::{
        blockchain_test::{remove_shared_rocksdb, BlockchainTests},
        engine_test,
    },
    models::ForkSpec,
    result::FixtureResult,
    suite::find_all_files_with_extension,
    Error,
};
use evm2_eest::execute_state_tests_str;
use eyre::{bail, ensure, eyre, WrapErr as _};
use rayon::prelude::*;
use reth_ethereum_primitives::TransactionSigned;
use reth_evm_ethereum::EthEvmConfig;
use reth_primitives_traits::SignedTransaction;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_transaction_pool::{
    blobstore::InMemoryBlobStore, validate::EthTransactionValidatorBuilder, EthPooledTransaction,
    PoolTransaction, TransactionOrigin, TransactionValidationOutcome,
};
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// Each case alone, so that an error or a panic is that case's failure and no other's.
fn run_state_tests(files: &[PathBuf], on_result: &(dyn Fn(Result<FixtureResult, Error>) + Sync)) {
    files.par_iter().for_each(|path| {
        let cases = match load_json::<BTreeMap<String, Box<RawValue>>>(path) {
            Ok(cases) => cases,
            Err(err) => return on_result(Err(err)),
        };
        for (name, case) in cases {
            let input = serde_json::to_string(&BTreeMap::from([(&name, case)])).expect("one case");
            let run = || execute_state_tests_str(path, &input, Default::default());
            let result = match std::panic::catch_unwind(run) {
                Ok(Ok(summary)) if summary.executed == 1 => Ok(()),
                Ok(Ok(_)) => Err(Error::Skipped),
                Ok(Err(err)) => Err(Error::Assertion(err.to_string())),
                Err(_) => Err(Error::Assertion("panicked".to_string())),
            };
            on_result(Ok(FixtureResult::new(name, String::new(), result)));
        }
    });
}

#[derive(serde::Deserialize)]
struct TransactionTest {
    txbytes: Bytes,
    result: BTreeMap<ForkSpec, TransactionOutcome>,
}

#[derive(serde::Deserialize)]
struct TransactionOutcome {
    exception: Option<String>,
}

/// The steps of `eth_sendRawTransaction`: decode, recover the sender, validate for the pool. The
/// sender has the transaction's nonce and every coin, so that only the transaction itself decides.
fn admit(bytes: &[u8], fork: ForkSpec) -> eyre::Result<()> {
    let tx = TransactionSigned::decode_2718_exact(bytes)?.try_into_recovered().map_err(|_| eyre!("no sender"))?;
    let tx = EthPooledTransaction::try_from_consensus(tx)?;
    let spec = fork.chain_spec_on(Genesis { gas_limit: 30_000_000, ..Default::default() });
    let evm = EthEvmConfig::new(Arc::new(spec.clone()));
    let provider = MockEthProvider::default().with_chain_spec(spec).with_genesis_block();
    provider.add_account(tx.sender(), ExtendedAccount::new(tx.nonce(), U256::MAX));
    let validator = EthTransactionValidatorBuilder::new(provider, evm).build(InMemoryBlobStore::default());
    match validator.validate_one(TransactionOrigin::External, tx) {
        TransactionValidationOutcome::Valid { .. } => Ok(()),
        TransactionValidationOutcome::Invalid(_, err) => Err(err.into()),
        TransactionValidationOutcome::Error(_, err) => panic!("the validator failed: {err}"),
    }
}

/// Prints the expected exception and the reason of each refusal, to be compared by rule.
fn run_transaction_tests(files: &[PathBuf], on_result: &(dyn Fn(Result<FixtureResult, Error>) + Sync)) {
    for path in files {
        let cases = match load_json::<BTreeMap<String, TransactionTest>>(path) {
            Ok(cases) => cases,
            Err(err) => return on_result(Err(err)),
        };
        for (name, case) in cases {
            let mut result = if case.result.is_empty() { Err(Error::Skipped) } else { Ok(()) };
            for (fork, expected) in case.result {
                match (admit(&case.txbytes, fork), expected.exception) {
                    (Ok(()), None) => {}
                    (Err(err), Some(exception)) => println!("REFUSED {exception} BECAUSE {err}"),
                    (admitted, expected) => {
                        result = Err(Error::Assertion(format!("{fork:?}: {admitted:?}, expected {expected:?}")))
                    }
                }
            }
            on_result(Ok(FixtureResult::new(name, String::new(), result)));
        }
    }
}

fn main() -> eyre::Result<()> {
    evm2::block::ethereum::execution::enforce_request_contracts();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (exceptions, args) = match args.as_slice() {
        [flag, file, rest @ ..] if flag == "--exceptions" => (std::fs::read_to_string(file)?, rest),
        rest => (String::new(), rest),
    };
    let [kind, out, paths @ ..] = args else {
        bail!("[--exceptions <file>] state|transactions|blocks|engine <results.json> <path>...")
    };
    let mut files = Vec::new();
    for path in paths {
        files.extend(find_all_files_with_extension(Path::new(path), ".json")?);
    }
    files.sort();
    let mut collected = 0;
    for file in &files {
        let bytes = std::fs::read(file)?;
        let cases: BTreeMap<String, &RawValue> =
            serde_json::from_slice(&bytes).wrap_err_with(|| file.display().to_string())?;
        collected += cases.len();
    }
    ensure!(collected > 0, "no case in {paths:?}");

    let (results, unread) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
    let on_result = |result: Result<FixtureResult, Error>| match result {
        Ok(result) => {
            if !result.pass {
                println!("FAILED {}: {}", result.name, result.error);
            }
            results.lock().expect("results").push(result);
        }
        Err(err) => unread.lock().expect("errors").push(err.to_string()),
    };
    let workers = std::thread::available_parallelism()?.get();
    match kind.as_str() {
        "blocks" => {
            BlockchainTests::run_fixtures(files, Default::default(), workers, &on_result);
            remove_shared_rocksdb();
        }
        "engine" => engine_test::run_fixtures(files, false, reth_provider::StorageSettings::v2(), workers, &on_result)?,
        "state" => run_state_tests(&files, &on_result),
        "transactions" => run_transaction_tests(&files, &on_result),
        _ => bail!("{kind}: state, transactions, blocks or engine"),
    }

    let (results, unread) = (results.into_inner()?, unread.into_inner()?);
    std::fs::write(out, serde_json::to_vec(&results)?)?;
    let known: BTreeSet<&str> = exceptions.lines().filter(|name| !name.starts_with('#')).collect();
    let (passed, failed): (Vec<_>, Vec<_>) = results.iter().partition(|result| result.pass);
    let (named, unnamed): (Vec<_>, Vec<_>) = failed.into_iter().partition(|result| known.contains(&*result.name));
    let revived: Vec<_> = passed.iter().map(|result| &*result.name).filter(|name| known.contains(name)).collect();
    println!(
        "collected {collected}, passed {}, failed {} and {} named exceptions, without a result {}",
        passed.len(),
        unnamed.len(),
        named.len(),
        collected - results.len()
    );
    ensure!(revived.is_empty(), "named exceptions that pass: {revived:?}");
    ensure!(unnamed.is_empty() && results.len() == collected && unread.is_empty(), "not all passed; unread: {unread:?}");
    Ok(())
}
