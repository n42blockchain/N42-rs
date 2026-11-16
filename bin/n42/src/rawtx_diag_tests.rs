// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// A faucet funding transfer the loop351 leg VXa saw refused as "expected a
/// valid hex string" (and accepted when sent again).
const VXA: &str = "0x02f8888204778209478a152d02c7e14af68000008ad3c21bcecceda100000082520894e1ddd345926b128b24b8e8970f990ab136c5493c8e21247ba790740bf9b8de5000000080c001a0dd83cbf28d3cefbba328dbb0015c0a1ec40b0a7e02ee9a38b328f10aef6ce4dfa03de8e2867c1564eda8e60fc27acc5aac8555f4ce55da0e6e35277fa39794049e";

#[test]
fn the_refused_loop351_string_is_plain_hex_and_decodes() {
    assert!(plain_hex(VXA));
    let bytes = decode(VXA).expect("valid hex decodes");
    assert_eq!(bytes.len(), (VXA.len() - 2) / 2);
}

#[test]
fn the_refused_loop351_transfer_recovers_the_faucet() {
    let bytes = decode(VXA).expect("valid hex decodes");
    let faucet: Address = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".parse().expect("address");
    assert_eq!(recover(&bytes), Ok(faucet));
}

#[test]
fn a_hex_failure_answers_as_reths_parser_does() {
    let error = decode("0x0g").expect_err("not hex");
    assert_eq!(error.code(), INVALID_PARAMS_CODE);
    assert_eq!(error.message(), "Invalid params");
    assert!(!plain_hex("0x0g") && !plain_hex("0x123"));
}

#[test]
fn only_refusals_valid_bytes_cannot_earn_are_reported() {
    assert!(suspicious("insufficient funds for gas * price + value: have 0 want 1"));
    assert!(suspicious("invalid transaction signature"));
    assert!(suspicious("failed to decode signed transaction"));
    assert!(!suspicious("nonce too low: next nonce 5, tx nonce 1"));
    assert!(!suspicious("txpool is full"));
}

#[test]
fn the_reported_balance_is_read_from_a_funds_refusal() {
    let message = "insufficient funds for gas * price + value: have 12 want 34";
    assert_eq!(reported_balance(message), Some(U256::from(12)));
    assert_eq!(reported_balance("txpool is full"), None);
}

#[test]
fn differing_positions_names_each_changed_byte() {
    assert_eq!(differing_positions(&[1, 2, 3], &[1, 9, 3]), vec![1]);
    assert_eq!(differing_positions(&[1, 2], &[1, 2, 3, 4]), vec![2, 3]);
    assert!(differing_positions(&[5], &[5]).is_empty());
}

#[test]
fn the_scalar_decode_agrees_with_const_hex() {
    let scalar = scalar_hex(VXA).expect("scalar decodes");
    assert_eq!(scalar, alloy_primitives::hex::decode(VXA).expect("const-hex decodes"));
    assert!(scalar_hex("0x0g").is_err() && scalar_hex("0x123").is_err());
}
