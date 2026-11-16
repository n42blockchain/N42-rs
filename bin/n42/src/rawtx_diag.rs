// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `eth_sendRawTransaction` with a record of the refusals that valid bytes
//! should never get.
//!
//! The fleet's funding has seen, about once in a million transactions, a
//! valid transfer refused with an error its bytes cannot earn -- `expected a
//! valid hex string` on a string of even length made only of hex digits,
//! `invalid transaction signature`, `insufficient funds ... have 0` from a
//! faucet holding ~7.7e75 wei -- and the same bytes accepted when sent again
//! (loop351 legs SMPABAb, LWa, LZ2, VXa, E110, GA30b, CD0, DAa, H5B0). The
//! client only ever sees the node's words. This method is reth's own
//! (`EthTransactions::send_raw_transaction`, same answer, same error object)
//! with the hex decode taken out of the parameter parser so its failure can
//! be looked at, and on a refusal of one of those three kinds one `warn`
//! line from `n42::rawtx` with what the node had in hand:
//!
//! * a hex failure: the string's length and keccak, whether a scalar check
//!   finds it valid, and whether decoding the same string again succeeds;
//! * a signature or funds refusal: the bytes' keccak (the transaction hash),
//!   the sender recovered from them twice, and that sender's balance read
//!   again from the latest state.
//!
//! Two recoveries that disagree, or a second decode that succeeds, name a
//! fault in this process's computation; a recovered sender other than the
//! signer names the bytes the node held; a balance read again as nonzero
//! names the state read inside the pool's validation.
//!
//! `N42_RAWTX_DIAG=0` leaves reth's method in place.

use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_consensus::transaction::SignerRecoverable;
use jsonrpsee::{
    types::{ErrorObjectOwned, error::INVALID_PARAMS_CODE},
    RpcModule,
};
use n42_tx_types::N42PooledTxEnvelope;
use reth_provider::StateProviderFactory;
use reth_rpc_eth_api::helpers::EthTransactions;
use tracing::warn;

/// Whether the method replaces reth's (`N42_RAWTX_DIAG`, on by default).
pub fn enabled() -> bool {
    n42_env::flag("N42_RAWTX_DIAG", true)
}

/// The refusals worth a line: ones valid bytes from a funded sender cannot earn.
fn suspicious(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("insufficient funds")
        || message.contains("signature")
        || message.contains("invalid sender")
        || message.contains("failed to decode")
}

/// Byte positions where `a` and `b` differ (a length difference counts
/// from the shorter one's end).
pub fn differing_positions(a: &[u8], b: &[u8]) -> Vec<usize> {
    let mut at: Vec<usize> = a.iter().zip(b).enumerate().filter(|(_, (x, y))| x != y).map(|(i, _)| i).collect();
    at.extend(a.len().min(b.len())..a.len().max(b.len()));
    at
}

/// The `have <wei>` of an insufficient-funds refusal.
pub fn reported_balance(message: &str) -> Option<U256> {
    let rest = message.split("have ").nth(1)?;
    rest.split_whitespace().next()?.parse().ok()
}

/// A scalar check of `0x`-prefixed, even-length hex, independent of the decoder.
pub fn plain_hex(raw: &str) -> bool {
    let digits = raw.strip_prefix("0x").unwrap_or(raw);
    digits.len().is_multiple_of(2) && digits.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether the parameter is decoded by the scalar [`scalar_hex`] instead of
/// const-hex's SIMD path (`N42_RAWTX_HEX=scalar`; read once). The A/B for
/// the hm8/hm9 finding: every refusal there was one bit set in the AVX2
/// decode's output.
pub fn scalar_decode() -> bool {
    static SCALAR: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SCALAR.get_or_init(|| std::env::var("N42_RAWTX_HEX").is_ok_and(|v| v.eq_ignore_ascii_case("scalar")))
}

/// A byte-at-a-time hex decode (optional `0x`), no vector registers.
pub fn scalar_hex(raw: &str) -> Result<Vec<u8>, &'static str> {
    const fn nibble(c: u8) -> Result<u8, &'static str> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hex character"),
        }
    }
    let digits = raw.strip_prefix("0x").unwrap_or(raw).as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err("odd length");
    }
    digits.as_chunks::<2>().0.iter().map(|[hi, lo]| Ok(nibble(*hi)? << 4 | nibble(*lo)?)).collect()
}

/// Decodes the parameter as reth's parser would, recording a failure.
pub fn decode(raw: &str) -> Result<Bytes, ErrorObjectOwned> {
    let decoded = if scalar_decode() {
        scalar_hex(raw).map_err(|e| e.to_string())
    } else {
        alloy_primitives::hex::decode(raw).map_err(|e| e.to_string())
    };
    match decoded {
        Ok(bytes) => Ok(bytes.into()),
        Err(err) => {
            let again = alloy_primitives::hex::decode(raw).is_ok();
            if plain_hex(raw) || again {
                warn!(
                    target: "n42::rawtx",
                    len = raw.len(),
                    keccak = %keccak256(raw.as_bytes()),
                    plain_hex = plain_hex(raw),
                    decoded_again = again,
                    %err,
                    raw,
                    "hex decode refused a raw transaction",
                );
            }
            Err(ErrorObjectOwned::owned(
                INVALID_PARAMS_CODE,
                "Invalid params",
                Some(format!("invalid value: string {raw:?}, expected a valid hex string")),
            ))
        }
    }
}

/// The sender of `bytes`, recovered from scratch.
pub fn recover(bytes: &[u8]) -> Result<Address, String> {
    let mut buf = bytes;
    let tx = N42PooledTxEnvelope::decode_2718(&mut buf).map_err(|e| format!("decode: {e}"))?;
    tx.recover_signer().map_err(|e| format!("recover: {e}"))
}

/// One line for a suspicious refusal of `bytes`.
fn report<P: StateProviderFactory>(provider: &P, raw: &str, bytes: &[u8], error: &ErrorObjectOwned) {
    if !suspicious(error.message()) {
        return;
    }
    // A funds refusal reporting a nonzero balance is an ordinary one; only a
    // `have 0` is worth the recoveries and the state read below (doing them
    // on every refusal halved the hammer's rate, hm4).
    if reported_balance(error.message()).is_some_and(|have| !have.is_zero()) {
        return;
    }
    let first = recover(bytes);
    let second = recover(bytes);
    let balance: Option<U256> = first
        .as_ref()
        .ok()
        .and_then(|sender| provider.latest().ok()?.account_balance(sender).ok().flatten());
    let hash: B256 = keccak256(bytes);
    // The bytes the node held against the same string decoded again: which
    // positions differ says whether a vector lane (16/32 aligned bytes) or a
    // stray word was wrong.
    let again = alloy_primitives::hex::decode(raw).unwrap_or_default();
    let differ = differing_positions(bytes, &again);
    warn!(
        target: "n42::rawtx",
        %hash,
        raw_keccak = %keccak256(raw.as_bytes()),
        len = raw.len(),
        sender = ?first,
        sender_again = ?second,
        senders_agree = first == second,
        balance_now = ?balance,
        error = error.message(),
        decoded_again_differs_at = ?differ,
        scalar_decode = scalar_decode(),
        // SAFETY: sched_getcpu takes no arguments.
        cpu = unsafe { libc::sched_getcpu() },
        held = %alloy_primitives::hex::encode(bytes),
        raw,
        "eth_sendRawTransaction refused a transaction",
    );
}

/// The replacement `eth_sendRawTransaction`.
pub fn module<E, P>(eth: E, provider: P) -> Result<RpcModule<()>, jsonrpsee::core::RegisterMethodError>
where
    E: EthTransactions + Clone + Send + Sync + 'static,
    P: StateProviderFactory + Clone + Send + Sync + 'static,
{
    let mut module = RpcModule::new(());
    module.register_async_method("eth_sendRawTransaction", move |params, _, _| {
        let (eth, provider) = (eth.clone(), provider.clone());
        async move {
            let (raw,): (String,) = params.parse()?;
            let bytes = decode(&raw)?;
            match EthTransactions::send_raw_transaction(&eth, bytes.clone()).await {
                Ok(hash) => Ok::<B256, ErrorObjectOwned>(hash),
                Err(err) => {
                    let error: ErrorObjectOwned = err.into();
                    report(&provider, &raw, &bytes, &error);
                    Err(error)
                }
            }
        }
    })?;
    Ok(module)
}

#[cfg(test)]
#[path = "rawtx_diag_tests.rs"]
mod tests;
