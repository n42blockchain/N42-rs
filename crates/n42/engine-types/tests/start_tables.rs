// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A process of its own: the tables are built once in a process.

#![allow(unused_crate_dependencies)]

use std::time::{Duration, Instant};

#[test]
fn the_first_call_after_the_start_finds_the_tables_built() {
    let took = n42_engine_types::start_tables::build_point_evaluation_tables().unwrap().join().unwrap().unwrap();
    // The value 2 of the constant polynomial 2: a commitment the start did not
    // see, twice the generator, and the proof at infinity.
    let commitment = alloy_primitives::hex!(
        "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e"
    );
    let mut proof = [0; 48];
    proof[0] = 0xc0;
    let mut two = [0; 32];
    two[31] = 2;
    let started = Instant::now();
    evm2::precompiles::crypto().verify_kzg_proof(&[1; 32], &two, &commitment, &proof).unwrap();
    let first = started.elapsed();
    assert!(first < Duration::from_millis(200), "the first call took {first:?}, the tables {took:?}");
    evm2::precompiles::crypto().verify_kzg_proof(&[1; 32], &[0; 32], &commitment, &proof).unwrap_err();
}
