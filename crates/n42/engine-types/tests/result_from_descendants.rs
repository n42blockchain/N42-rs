// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A block's execution result, read from the headers on top of it, on a chain whose headers carry
//! the 24th field.

use alloy_consensus::Header;
use alloy_primitives::B256;
use n42_engine_types::executed_fields::{
    fields_from_child_header_deferring_requests, fields_from_descendants_deferring_requests,
};
use n42_header::N42Header;

fn header(number: u64, parent: B256, registry_root: Option<B256>) -> N42Header {
    let mut header = N42Header::from(Header {
        number,
        parent_hash: parent,
        state_root: B256::repeat_byte(number as u8),
        gas_used: number * 21_000,
        base_fee_per_gas: Some(7),
        withdrawals_root: Some(B256::ZERO),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        requests_hash: Some(B256::repeat_byte(0xcc)),
        ..Default::default()
    });
    header.mobile_registry_root = registry_root;
    header
}

#[test]
fn the_result_is_read_from_headers_with_and_without_the_registry_root() {
    for registry_root in [None, Some(B256::ZERO), Some(B256::repeat_byte(5))] {
        let block = header(9, B256::repeat_byte(8), registry_root);
        let child = header(10, block.hash_slow(), registry_root);
        let grandchild = header(11, child.hash_slow(), registry_root);
        assert_eq!(
            fields_from_descendants_deferring_requests(&block, std::slice::from_ref(&child), 1, true),
            Some(fields_from_child_header_deferring_requests(&child, true)),
            "{registry_root:?}"
        );
        assert_eq!(
            fields_from_descendants_deferring_requests(&block, &[child.clone(), grandchild.clone()], 2, true),
            Some(fields_from_child_header_deferring_requests(&grandchild, true)),
            "{registry_root:?}"
        );
        // A header that names another parent gives nothing.
        let stranger = header(10, B256::repeat_byte(0x77), registry_root);
        assert_eq!(fields_from_descendants_deferring_requests(&block, &[stranger], 1, true), None);
    }
}
