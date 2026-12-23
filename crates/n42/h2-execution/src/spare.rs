// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two classes of bodies in one store.
//!
//! A block that no consensus message has named may be stored ahead of its
//! proposal, but it must not push out a body the node has to have. So the
//! spare ones are counted by themselves, against a bound of their own.

use std::collections::HashSet;

use alloy_primitives::B256;

/// Bodies of unnamed blocks a store keeps.
pub const SPARE_BODIES: usize = 8;

/// Takes out of `order` (oldest first) what is past the bounds, `most` for
/// the named and [`SPARE_BODIES`] for those in `spare`, and returns it.
pub fn evict(order: &mut Vec<B256>, spare: &HashSet<B256>, most: usize) -> Vec<B256> {
    let mut gone = Vec::new();
    for (class, most) in [(false, most), (true, SPARE_BODIES)] {
        let held = order.iter().filter(|hash| spare.contains(*hash) == class).count();
        for _ in most..held {
            if let Some(at) = order.iter().position(|hash| spare.contains(hash) == class) {
                gone.push(order.remove(at));
            }
        }
    }
    gone
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_class_pushes_out_its_own_oldest_only() {
        let hash = B256::repeat_byte;
        let mut order: Vec<B256> = (0..4).map(hash).collect();
        assert_eq!(evict(&mut order, &HashSet::new(), 3), [hash(0)]);
        let spare: HashSet<B256> = (100..=100 + SPARE_BODIES as u8).map(hash).collect();
        order.extend((100..=100 + SPARE_BODIES as u8).map(hash));
        assert_eq!(evict(&mut order, &spare, 3), [hash(100)], "the named stay");
        order.push(hash(9));
        assert_eq!(evict(&mut order, &spare, 3), [hash(1)], "the spare stay");
        assert_eq!(order.len(), 3 + SPARE_BODIES);
    }
}
