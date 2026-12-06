// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Writes the light client proof v1 vectors (`docs/spec/LIGHT_CLIENT_PROOF_V1.md`
//! section 6) into `crates/n42/h2-consensus/testdata/`:
//! `light_client_proof_v1.json`, `light_client_phone_v1.json` and
//! `SHA256SUMS`. Deterministic: a rerun writes the same bytes, which the
//! `light_client_proof_v1` test checks.
//!
//! ```text
//! cargo run -p n42-h2-consensus --example light_client_vectors
//! ```

#[path = "../tests/light_client_support/generate.rs"]
mod generate;

fn main() -> std::io::Result<()> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    let generated = generate::generate();
    for (name, bytes) in [
        (generate::PROOF_FILE, &generated.proof_json),
        (generate::PHONE_FILE, &generated.phone_json),
        (generate::SUMS_FILE, &generated.sums),
    ] {
        std::fs::write(dir.join(name), bytes)?;
        println!("wrote {} ({} bytes)", dir.join(name).display(), bytes.len());
    }
    Ok(())
}
