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

use std::path::{Path, PathBuf};

use alloy_primitives::Address;
use n42_h2_consensus::ValidatorInfo;
use n42_h2_primitives::bls::BlsSecretKey;
use zeroize::Zeroizing;

const ARGV_WARNING: &str = "WARN: the secret is on the command line, where /proc/<pid>/cmdline shows it to every \
local user; use --libp2p-peer-id-file / --bls-public-key-file <path|-> instead";

/// Read a hex secret from `source`: a file that only its owner may read, or
/// stdin for `-`. Either way the secret never reaches argv.
fn read_secret(source: &str) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::Read as _;
    let mut text = String::new();
    if source == "-" {
        std::io::stdin().read_to_string(&mut text)?;
        return Ok(text);
    }
    let path = Path::new(source);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("{source}: cannot read it: {e}"))?
            .permissions()
            .mode()
            & 0o7777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{source}: mode {mode:04o} lets group or other users access the secret; run `chmod 600 {source}`"
            )
            .into());
        }
    }
    std::fs::File::open(path)
        .and_then(|mut f| f.read_to_string(&mut text))
        .map_err(|e| format!("{source}: cannot read it: {e}"))?;
    Ok(text)
}

/// The libp2p peer id of a hex secp256k1 secret (gov5's `network-keys`, rs's `--node-key`).
fn peer_id_of(hex_key: &str) -> Result<libp2p::PeerId, Box<dyn std::error::Error>> {
    let mut bytes = Zeroizing::new(hex::decode(hex_key.trim().trim_start_matches("0x"))?);
    let secret = libp2p::identity::secp256k1::SecretKey::try_from_bytes(&mut *bytes)?;
    let keypair: libp2p::identity::Keypair =
        libp2p::identity::secp256k1::Keypair::from(secret).into();
    Ok(keypair.public().to_peer_id())
}

/// The `0x`-prefixed 48-byte public key of a hex BLS secret.
fn bls_public_key_of(hex_secret: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = n42_h2_node::secret_file::parse_bls_secret_hex(hex_secret)?;
    Ok(format!("0x{}", hex::encode(key.public_key().to_bytes())))
}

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
            //
            // `--libp2p-peer-id-file <path|->` reads the secret from a private
            // file (or stdin); the older `--libp2p-peer-id <hex>` takes it as an
            // argument, where `/proc/<pid>/cmdline` shows it to every local user.
            "--libp2p-peer-id-file" => {
                let source = args
                    .next()
                    .ok_or("--libp2p-peer-id-file needs a path or -")?;
                let secret = Zeroizing::new(read_secret(&source)?);
                println!("{}", peer_id_of(&secret)?);
                return Ok(());
            }
            "--libp2p-peer-id" => {
                let hex_key = Zeroizing::new(
                    args.next()
                        .ok_or("--libp2p-peer-id needs a hex secp256k1 secret")?,
                );
                eprintln!("{ARGV_WARNING}");
                println!("{}", peer_id_of(&hex_key)?);
                return Ok(());
            }
            // The 48-byte public key of each hex BLS secret, one per line: what
            // a genesis lists as a validator's `blsKey`. The `-file` form reads
            // each secret from a private file (or stdin, `-`).
            "--bls-public-key-file" => {
                let sources: Vec<String> = args.collect();
                if sources.is_empty() {
                    return Err("--bls-public-key-file needs at least one path (or -)".into());
                }
                for source in sources {
                    let secret = Zeroizing::new(read_secret(&source)?);
                    println!("{}", bls_public_key_of(&secret)?);
                }
                return Ok(());
            }
            "--bls-public-key" => {
                let secrets: Vec<Zeroizing<String>> = args.map(Zeroizing::new).collect();
                if secrets.is_empty() {
                    return Err("--bls-public-key needs at least one hex BLS secret".into());
                }
                eprintln!("{ARGV_WARNING}");
                for secret in secrets {
                    println!("{}", bls_public_key_of(&secret)?);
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
  --libp2p-peer-id-file <path|->        print the peer id of a secp256k1 node key read from a private
                                       file (mode 0600) or stdin
  --bls-public-key-file <path|->...    print the BLS public key of each secret file, one per line
  --libp2p-peer-id <hex>               the same with the secret as an argument (visible to local users)
  --bls-public-key <hex>...            the same with the secrets as arguments (visible to local users)
";

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const BLS: &str = "0x43a928e4e11e75581a1d58d91f5f8e12fb899c15c27d241ce6724caf308367ad";
    const NODE: &str = "0x8f2a55949038a9610f50fb23b5883af3b4ecb3c3bb792cbcefbd1542c692be63";

    fn file(tag: &str, content: &str, mode: u32) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("n42-keygen-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k");
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn a_private_file_gives_the_same_answers_as_the_argument() {
        let node = file("node", &format!("{NODE}\n"), 0o600);
        let from_file = peer_id_of(&read_secret(node.to_str().unwrap()).unwrap()).unwrap();
        assert_eq!(from_file, peer_id_of(NODE).unwrap());
        let bls = file("bls", BLS, 0o400);
        let from_file = bls_public_key_of(&read_secret(bls.to_str().unwrap()).unwrap()).unwrap();
        assert_eq!(from_file, bls_public_key_of(BLS).unwrap());
        assert_eq!(from_file.len(), 2 + 96);
        for p in [node, bls] {
            std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn a_readable_file_is_refused_without_echoing_the_secret() {
        for mode in [0o640, 0o604, 0o644] {
            let path = file(&format!("wide{mode:o}"), NODE, mode);
            let err = read_secret(path.to_str().unwrap()).unwrap_err().to_string();
            assert!(err.contains("chmod 600"), "{err}");
            assert!(!err.contains(&NODE[2..]), "{err}");
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
        assert!(
            read_secret("/nonexistent/n42/node.key")
                .unwrap_err()
                .to_string()
                .contains("cannot read")
        );
    }

    #[test]
    fn a_bls_secret_above_the_group_order_is_refused() {
        assert!(bls_public_key_of(&format!("0x{}", "ff".repeat(32))).is_err());
    }
}
