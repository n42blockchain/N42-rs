// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tables that precompiles build at their first use in a process.

use std::{
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Builds the tables of the point-evaluation precompile (0x0a), which take
/// about two seconds, on a thread of their own, and says how long it took.
/// Verifies the proof of the zero polynomial, whose commitment and proof are
/// the point at infinity, through the function a block uses.
///
/// Join it before the node executes blocks.
pub fn build_point_evaluation_tables() -> std::io::Result<JoinHandle<Result<Duration, String>>> {
    std::thread::Builder::new().name("n42-start-tables".into()).spawn(|| {
        let started = Instant::now();
        let mut infinity = [0; 48];
        infinity[0] = 0xc0;
        evm2::precompiles::crypto()
            .verify_kzg_proof(&[1; 32], &[0; 32], &infinity, &infinity)
            .map_err(|err| format!("{err:?}"))?;
        Ok(started.elapsed())
    })
}
