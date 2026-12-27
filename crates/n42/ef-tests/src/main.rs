// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `n42-ef-tests state|blocks|engine <results.json> <fixture file or directory>...`: Ethereum's
//! execution-spec tests through the runners of evm2 (state) and reth, on the crates of this workspace.
//!
//! Ends with 1 if a case failed, a file could not be read or a collected case has no result.

use ef_tests::{
    case::load_json,
    cases::{
        blockchain_test::{remove_shared_rocksdb, BlockchainTests},
        engine_test,
    },
    result::FixtureResult,
    suite::find_all_files_with_extension,
    Error,
};
use evm2_eest::execute_state_tests_str;
use eyre::{bail, ensure, WrapErr as _};
use rayon::prelude::*;
use serde_json::value::RawValue;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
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

fn main() -> eyre::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [kind, out, paths @ ..] = args.as_slice() else { bail!("state|blocks|engine <results.json> <path>...") };
    let mut files = Vec::new();
    for path in paths {
        files.extend(find_all_files_with_extension(Path::new(path), ".json")?);
    }
    files.sort();
    let mut collected = 0;
    for file in &files {
        let cases: BTreeMap<String, serde::de::IgnoredAny> =
            serde_json::from_slice(&std::fs::read(file)?).wrap_err_with(|| file.display().to_string())?;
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
        _ => bail!("{kind}: state, blocks or engine"),
    }

    let (results, unread) = (results.into_inner()?, unread.into_inner()?);
    std::fs::write(out, serde_json::to_vec(&results)?)?;
    let passed = results.iter().filter(|result| result.pass).count();
    let failed = results.len() - passed;
    println!("collected {collected}, passed {passed}, failed {failed}, without a result {}", collected - results.len());
    ensure!(passed == collected && unread.is_empty(), "not all passed; unread: {unread:?}");
    Ok(())
}
