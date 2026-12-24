// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reading a validator's BLS secret from a file (`h2_validator --bls-key-file`).
//!
//! A secret passed as a command-line argument is readable by every user on the
//! host through `/proc/<pid>/cmdline`. A key file is readable only by its owner,
//! so the loader refuses a file that is not: one with any group or other
//! permission bit, or one owned by another user than the process's effective uid.

use std::path::{Path, PathBuf};

use n42_h2_primitives::bls::BlsSecretKey;
use zeroize::Zeroize as _;

/// Why a key file was refused. The message names the path and the fix; it never
/// carries the file's content.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// The file could not be read.
    #[error("--bls-key-file {path}: cannot read it: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// Group or other users may access the file.
    #[error(
        "--bls-key-file {path}: mode {mode:04o} lets group or other users access the secret; run `chmod 600 {path}`"
    )]
    Mode {
        /// The file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The file belongs to another user than the process.
    #[error(
        "--bls-key-file {path}: owned by uid {owner}, but the validator runs as uid {euid}; run `chown {euid} {path}` (and `chmod 600`)"
    )]
    Owner {
        /// The file.
        path: PathBuf,
        /// The file's owner.
        owner: u32,
        /// The process's effective uid.
        euid: u32,
    },
    /// The content is not a 32-byte hex BLS secret.
    #[error("--bls-key-file {path}: {reason}")]
    Content {
        /// The file.
        path: PathBuf,
        /// What is wrong, without the content.
        reason: &'static str,
    },
}

/// Read and check a BLS secret key file: `0x`-prefixed or bare hex of 32 bytes,
/// surrounding whitespace allowed. Every intermediate copy of the secret is
/// zeroed before this returns.
pub fn read_bls_key_file(path: &Path) -> Result<BlsSecretKey, KeyFileError> {
    check_private(path)?;
    let mut text = std::fs::read_to_string(path).map_err(|source| KeyFileError::Read {
        path: path.to_owned(),
        source,
    })?;
    let result = parse_bls_secret_hex(&text).map_err(|reason| KeyFileError::Content {
        path: path.to_owned(),
        reason,
    });
    text.zeroize();
    result
}

/// Parse a hex BLS secret (with or without `0x`, whitespace trimmed). The
/// error names what is wrong and never the input.
pub fn parse_bls_secret_hex(text: &str) -> Result<BlsSecretKey, &'static str> {
    let hex_part = text.trim();
    let hex_part = hex_part.strip_prefix("0x").unwrap_or(hex_part);
    if hex_part.len() != 64 {
        return Err("the secret must be 32 bytes of hex (64 hex digits)");
    }
    let mut bytes = [0u8; 32];
    let decoded = decode_hex_into(hex_part, &mut bytes);
    let key = match decoded {
        Ok(()) => BlsSecretKey::from_bytes(&bytes)
            .map_err(|_| "the 32 bytes are not a valid BLS secret key"),
        Err(e) => Err(e),
    };
    bytes.zeroize();
    key
}

fn decode_hex_into(hex_part: &str, out: &mut [u8; 32]) -> Result<(), &'static str> {
    const fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let raw = hex_part.as_bytes();
    for (i, byte) in out.iter_mut().enumerate() {
        match (nibble(raw[2 * i]), nibble(raw[2 * i + 1])) {
            (Some(hi), Some(lo)) => *byte = (hi << 4) | lo,
            _ => return Err("the secret is not valid hex"),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<(), KeyFileError> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).map_err(|source| KeyFileError::Read {
        path: path.to_owned(),
        source,
    })?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    check_mode_owner(path, meta.mode(), meta.uid(), euid)
}

/// The rule itself: no group or other permission bit, and owned by `euid`.
fn check_mode_owner(path: &Path, mode: u32, owner: u32, euid: u32) -> Result<(), KeyFileError> {
    let mode = mode & 0o7777;
    if mode & 0o077 != 0 {
        return Err(KeyFileError::Mode {
            path: path.to_owned(),
            mode,
        });
    }
    if owner != euid {
        return Err(KeyFileError::Owner {
            path: path.to_owned(),
            owner,
            euid,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path) -> Result<(), KeyFileError> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const SECRET: &str = "0x43a928e4e11e75581a1d58d91f5f8e12fb899c15c27d241ce6724caf308367ad";

    fn file(dir: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("n42-bls-key-file-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_private_file_loads_the_same_key_as_the_literal() {
        let dir = tmpdir("good");
        let path = file(&dir, "k", &format!("  {SECRET}\n"), 0o600);
        let from_file = read_bls_key_file(&path).unwrap();
        let literal = parse_bls_secret_hex(SECRET).unwrap();
        assert_eq!(from_file.public_key(), literal.public_key());
        // Bare hex and a read-only owner mode are accepted too.
        let bare = file(&dir, "bare", SECRET.trim_start_matches("0x"), 0o400);
        assert_eq!(
            read_bls_key_file(&bare).unwrap().public_key(),
            literal.public_key()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn group_or_other_bits_are_refused_with_the_fix() {
        let dir = tmpdir("mode");
        for mode in [0o640, 0o604, 0o644, 0o660, 0o610, 0o601] {
            let path = file(&dir, &format!("k{mode:o}"), SECRET, mode);
            let err = read_bls_key_file(&path).unwrap_err();
            assert!(
                matches!(err, KeyFileError::Mode { mode: m, .. } if m == mode),
                "{mode:o}: {err}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("chmod 600") && msg.contains(path.to_str().unwrap()),
                "{msg}"
            );
            assert!(
                !msg.contains(&SECRET[2..]),
                "the error must not carry the secret"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_owned_by_another_user_is_refused() {
        let path = Path::new("/keys/bls.key");
        let err = check_mode_owner(path, 0o100600, 1001, 1000).unwrap_err();
        assert!(
            matches!(
                err,
                KeyFileError::Owner {
                    owner: 1001,
                    euid: 1000,
                    ..
                }
            ),
            "{err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("/keys/bls.key") && msg.contains("chown 1000"),
            "{msg}"
        );
        // The mode rule comes first; the owner's own private file passes.
        assert!(matches!(
            check_mode_owner(path, 0o100644, 1001, 1000),
            Err(KeyFileError::Mode { .. })
        ));
        assert!(check_mode_owner(path, 0o100600, 1000, 1000).is_ok());
        assert!(check_mode_owner(path, 0o100400, 1000, 1000).is_ok());
        // On the real file system: a file this test creates is ours and passes.
        let dir = tmpdir("owner");
        let own = file(&dir, "k", SECRET, 0o600);
        assert!(check_private(&own).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bad_content_is_refused_without_echoing_it() {
        let dir = tmpdir("bad");
        let cases = [
            // Never part of the path, which the error names.
            ("short", "0x12?34"),
            (
                "long",
                "0x43a928e4e11e75581a1d58d91f5f8e12fb899c15c27d241ce6724caf308367adff",
            ),
            (
                "nonhex",
                "0xzz a928e4e11e75581a1d58d91f5f8e12fb899c15c27d241ce6724caf308367a",
            ),
            ("empty", ""),
        ];
        for (name, content) in cases {
            let path = file(&dir, name, content, 0o600);
            let err = read_bls_key_file(&path).unwrap_err();
            assert!(matches!(err, KeyFileError::Content { .. }), "{name}: {err}");
            if !content.is_empty() {
                assert!(
                    !err.to_string().contains(content.trim_start_matches("0x")),
                    "{name}"
                );
            }
        }
        // 32 bytes of hex that are not a BLS scalar (above the group order).
        let path = file(&dir, "overorder", &format!("0x{}", "ff".repeat(32)), 0o600);
        assert!(matches!(
            read_bls_key_file(&path).unwrap_err(),
            KeyFileError::Content { .. }
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_file_names_the_path() {
        let err = read_bls_key_file(Path::new("/nonexistent/n42/bls.key")).unwrap_err();
        assert!(matches!(err, KeyFileError::Read { .. }));
        assert!(err.to_string().contains("/nonexistent/n42/bls.key"));
    }
}
