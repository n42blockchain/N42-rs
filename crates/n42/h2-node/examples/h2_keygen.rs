// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generate BLS validator keys and the validator list a fleet is configured with.
//!
//! ```text
//! cargo run -p n42-h2-node --example h2_keygen -- --count 4 --out-dir ./fleet
//! ```
//!
//! Writes `validators.json` (public, shared by every member) and one
//! `validator-N.key` per validator (secret, one per member).
//!
//! **Order is part of the protocol.** A QC's signer bitmap indexes into this
//! array, so every member must load the identical file in the identical order or
//! they will disagree about who signed what. Generate it once and distribute it;
//! do not let each node build its own.

use std::path::PathBuf;

use alloy_primitives::Address;
use n42_h2_consensus::ValidatorInfo;
use n42_h2_primitives::bls::BlsSecretKey;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut count: usize = 4;
    let mut out_dir = PathBuf::from(".");
    let mut seed: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--count" => count = args.next().ok_or("--count needs a value")?.parse()?,
            "--out-dir" => out_dir = PathBuf::from(args.next().ok_or("--out-dir needs a path")?),
            "--seed" => seed = Some(args.next().ok_or("--seed needs a label")?),
            // gov5 keeps its libp2p identity as a hex secp256k1 secret in
            // `<datadir>/network-keys`; this prints the peer id that key
            // yields, so a Rust node can dial a Go node by multiaddr.
            "--libp2p-peer-id" => {
                let hex_key = args.next().ok_or("--libp2p-peer-id needs a hex secp256k1 secret")?;
                let mut bytes = hex::decode(hex_key.trim().trim_start_matches("0x"))?;
                let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(&mut bytes)?;
                let keypair: libp2p::identity::Keypair =
                    libp2p::identity::secp256k1::Keypair::from(secret).into();
                println!("{}", keypair.public().to_peer_id());
                return Ok(());
            }
            // The 48-byte public key of each hex BLS secret that follows, one
            // per line: what a genesis lists as a validator's `blsKey`.
            "--bls-public-key" => {
                let secrets: Vec<String> = args.collect();
                if secrets.is_empty() {
                    return Err("--bls-public-key needs at least one hex BLS secret".into());
                }
                for secret in secrets {
                    let bytes: [u8; 32] = hex::decode(secret.trim().trim_start_matches("0x"))?
                        .try_into()
                        .map_err(|_| "a BLS secret is 32 bytes")?;
                    let key = BlsSecretKey::from_bytes(&bytes)?;
                    println!("0x{}", hex::encode(key.public_key().to_bytes()));
                }
                return Ok(());
            }
            "--help" | "-h" => {
                eprintln!("{USAGE}");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}\n\n{USAGE}").into()),
        }
    }
    if count == 0 {
        return Err("--count must be at least 1".into());
    }

    std::fs::create_dir_all(&out_dir)?;

    let mut validators = Vec::with_capacity(count);
    for index in 0..count {
        // A seeded key is derived, not drawn: `key_gen(keccak256(seed-index))`,
        // so a devnet's validators can be reproduced by anyone with the label —
        // the BLS analogue of a mnemonic-derived dev account. Never seed a
        // production fleet.
        let secret = match &seed {
            Some(label) => {
                let ikm: [u8; 32] = alloy_primitives::keccak256(format!("{label}-{index}")).0;
                BlsSecretKey::key_gen(&ikm)?
            }
            None => BlsSecretKey::random()?,
        };
        let key_path = out_dir.join(format!("validator-{index}.key"));
        // The secret is the whole identity of a validator; leaving it
        // world-readable in a shared directory is how a fleet gets equivocated.
        // Created private (not written first and restricted afterwards, which
        // leaves a window), and never over an existing key.
        write_private(&key_path, format!("0x{}\n", hex::encode(secret.to_bytes())).as_bytes())?;

        validators.push(ValidatorInfo {
            // A placeholder: HotStuff-2 identifies validators by BLS key, and
            // this address is only the fee recipient a proposing node uses.
            address: Address::with_last_byte(index as u8 + 1),
            bls_public_key: secret.public_key(),
            p2p_peer_id: None,
        });
        println!("validator {index}: {}", key_path.display());
    }

    let list_path = out_dir.join("validators.json");
    std::fs::write(&list_path, serde_json::to_string_pretty(&validators)?)?;
    println!("\nvalidator list: {}", list_path.display());
    println!("f = {} (quorum {})", (count - 1) / 3, count - (count - 1) / 3);
    println!("\nEvery member must load this exact file: a QC's signer bitmap indexes into it.");
    Ok(())
}

/// Create `path` with mode 0600 and write `bytes`; refuse an existing file.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

const USAGE: &str = "\
h2_keygen — generate BLS validator keys and a fleet's validator list

  --count <n>       how many validators to generate (default 4)
  --out-dir <path>  where to write them (default .)
  --seed <label>    derive keys from the label instead of randomness (dev only)
  --libp2p-peer-id <hex>       print the peer id of a secp256k1 node key
  --bls-public-key <hex>...    print the BLS public key of each secret, one per line
";
