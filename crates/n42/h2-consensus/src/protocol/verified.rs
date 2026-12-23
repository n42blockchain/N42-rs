// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! BLS checks that held, by their exact inputs.
//!
//! A consensus message is checked off the loop that holds the engine
//! ([`super::message_check`]); the engine then makes the same checks again on
//! every road the message can take. What has to reach it is not "this message
//! was checked" but the result of each check, so that is what is kept: the
//! hash of the signed bytes, the signature and the public keys. A check is a
//! function of these three alone, so a result found here is the result, for
//! whoever asks and from whatever road, and nothing has to be believed about
//! where the message came from. An entry pushed out costs the check again.
//!
//! Only a check that held is kept: a false one is the budget's business.

use std::collections::{HashSet, VecDeque};
use std::sync::{Mutex, OnceLock, PoisonError};

use alloy_primitives::B256;
use n42_h2_primitives::bls::{BlsPublicKey, BlsSignature};

/// Checks remembered. A view of a hundred members makes some three hundred.
const REMEMBERED: usize = 8192;

#[derive(Debug, Default)]
struct Verified {
    set: HashSet<B256>,
    order: VecDeque<B256>,
}

fn verified() -> &'static Mutex<Verified> {
    static VERIFIED: OnceLock<Mutex<Verified>> = OnceLock::new();
    VERIFIED.get_or_init(Mutex::default)
}

#[cfg(test)]
thread_local! {
    /// Pairing checks this thread has really made.
    static CHECKS_MADE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn checks_made() -> u64 {
    CHECKS_MADE.with(std::cell::Cell::get)
}

fn id(message: &[u8], signature: &BlsSignature, keys: &[&BlsPublicKey]) -> B256 {
    let mut hasher = blake3::Hasher::new();
    // The signature and the keys have one length each, the message has not.
    hasher.update(&(message.len() as u64).to_le_bytes());
    hasher.update(message);
    hasher.update(&signature.to_bytes());
    for key in keys {
        hasher.update(&key.to_bytes());
    }
    B256::from(*hasher.finalize().as_bytes())
}

/// Whether this exact check has held before.
pub(super) fn is_known(message: &[u8], signature: &BlsSignature, keys: &[&BlsPublicKey]) -> bool {
    contains(&id(message, signature, keys))
}

fn contains(id: &B256) -> bool {
    verified().lock().unwrap_or_else(PoisonError::into_inner).set.contains(id)
}

/// The result of `check` over these inputs: from memory when it has held
/// before, else made now and remembered when it holds.
pub(super) fn check(
    message: &[u8],
    signature: &BlsSignature,
    keys: &[&BlsPublicKey],
    check: impl FnOnce() -> bool,
) -> bool {
    let id = id(message, signature, keys);
    if contains(&id) {
        return true;
    }
    #[cfg(test)]
    CHECKS_MADE.with(|made| made.set(made.get() + 1));
    if !check() {
        return false;
    }
    let mut verified = verified().lock().unwrap_or_else(PoisonError::into_inner);
    let Verified { set, order } = &mut *verified;
    if set.insert(id) {
        order.push_back(id);
        if order.len() > REMEMBERED
            && let Some(oldest) = order.pop_front()
        {
            set.remove(&oldest);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use n42_h2_primitives::bls::BlsSecretKey;

    /// Any other input is another check, and a false one is never kept.
    #[test]
    fn only_the_same_inputs_are_known_and_only_when_they_held() {
        let key = |byte: u8| BlsSecretKey::from_bytes(&[byte; 32]).expect("key");
        let (a, b) = (key(0x21), key(0x22));
        let (pa, pb) = (a.public_key(), b.public_key());
        let message = b"verified.rs: a message of this test alone";
        let signature = a.sign_h2_v4(message);

        assert!(!check(message, &signature, &[&pb], || false));
        assert!(!is_known(message, &signature, &[&pb]), "a false check is not kept");
        assert!(!is_known(message, &signature, &[&pa]));
        assert!(check(message, &signature, &[&pa], || true));
        assert!(check(message, &signature, &[&pa], || unreachable!("known")));
        assert!(!is_known(&message[1..], &signature, &[&pa]));
        assert!(!is_known(message, &b.sign_h2_v4(message), &[&pa]));
        assert!(!is_known(message, &signature, &[&pb]));
        assert!(!is_known(message, &signature, &[&pa, &pb]));
    }
}
