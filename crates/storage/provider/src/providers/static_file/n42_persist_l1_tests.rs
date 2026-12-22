// Copyright (c) 2017-2025 N42 Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! N42: `N42_PERSIST_BULK_CHANGESETS=1` (lever L1) against the path it replaces.
//!
//! The reference is the knob-off path the fleet runs: each block's bundle
//! reverts converted with `to_plain_state_reverts` and written by
//! `append_block_account_changeset` (serial, and the parallel encode with the
//! per-row append). The lever writes from the bundle reverts directly, with the
//! per-row and with the bulk append. Every `AccountChangeSets` file (data,
//! offsets, config, changeset sidecar) is compared byte for byte, across file
//! boundaries, a reopen that mixes the paths and an unwind and rewrite; the
//! storage-only conversion is compared with the full one.

#[cfg(test)]
mod tests {
    use crate::providers::{
        n42_persist::plain_storage_reverts,
        static_file::{
            manager::{StaticFileProviderBuilder, StaticFileWriter},
            n42_sf::{append_block_account_changeset, append_block_account_changeset_from_reverts},
        },
        StaticFileProvider,
    };
    use alloy_primitives::{map::U256Map, Address, B256, U256};
    use evm2::evm::AccountInfo;
    use n42_tx_types::primitives::N42Primitives;
    use reth_db_api::models::AccountBeforeTx;
    use reth_static_file_types::StaticFileSegment;
    use reth_storage_api::ChangeSetReader;
    use reth_trie::bundle_state::{AccountInfoRevert, AccountRevert, AccountStatus, Reverts, RevertToSlot};
    use std::{collections::BTreeMap, path::Path};

    type P = StaticFileProvider<N42Primitives>;

    const CHANGESETS: &str = "static_file_account-change-sets";
    /// Around `PARALLEL_MIN` (8,192), empty and tiny blocks, and one past an encode chunk.
    const SIZES: &[usize] = &[0, 3, 10_000, 1, 0, 20_000, 8_191, 8_192, 12_345, 9_000];

    fn provider(dir: &Path, blocks_per_file: u64) -> P {
        StaticFileProviderBuilder::read_write(dir)
            .with_blocks_per_file(blocks_per_file)
            .build()
            .expect("static file provider")
    }

    /// A block's bundle reverts: `n` entries in hash order over two transitions, with every
    /// `AccountInfoRevert` kind (`DoNothing` ones are not rows), code hashes, storage reverts on
    /// some, and every 1,000th address of the first transition again in the second (the sort is
    /// stable, so their order must survive).
    fn bundle_reverts(block: u64, n: usize) -> Reverts {
        let address = |i: usize| {
            let mut seed = [0u8; 16];
            seed[..8].copy_from_slice(&block.to_le_bytes());
            seed[8..].copy_from_slice(&(i as u64).to_le_bytes());
            Address::from_slice(&alloy_primitives::keccak256(seed)[..20])
        };
        let entry = |i: usize| {
            let account = match i % 11 {
                0 => AccountInfoRevert::DeleteIt,
                5 => AccountInfoRevert::DoNothing,
                _ => AccountInfoRevert::RevertTo(AccountInfo {
                    balance: U256::from(i as u64 * 1_000_003),
                    nonce: i as u64 % 977,
                    code_hash: if i % 7 == 0 { B256::with_last_byte(i as u8) } else { Default::default() },
                    ..Default::default()
                }),
            };
            let mut storage = U256Map::default();
            if i % 13 == 0 {
                storage.insert(U256::from(i), RevertToSlot::Some(U256::from(i * 3)));
                storage.insert(U256::from(i + 1), RevertToSlot::Destroyed);
            }
            (
                address(i),
                AccountRevert {
                    account,
                    storage,
                    previous_status: AccountStatus::Loaded,
                    wipe_storage: i % 17 == 0,
                },
            )
        };
        let split = n / 3;
        let mut second: Vec<_> = (split..n).map(entry).collect();
        for i in (0..split).step_by(1000) {
            second.push((
                address(i),
                AccountRevert {
                    account: AccountInfoRevert::RevertTo(AccountInfo { nonce: 7, ..Default::default() }),
                    ..Default::default()
                },
            ));
        }
        Reverts::new(vec![(0..split).map(entry).collect(), second])
    }

    #[derive(Clone, Copy, Debug)]
    enum Path_ {
        /// Knob off, `N42_SF_PARALLEL_ENCODE` off: converted, then `append_account_changeset`.
        PlainSerial,
        /// Knob off, `N42_SF_PARALLEL_ENCODE=1`: converted, parallel encode, per-row append.
        PlainParallel,
        /// The lever's direct write with the per-row append.
        DirectRows,
        /// The lever as the node runs it: direct write, bulk append.
        DirectBulk,
    }

    fn write(p: &P, sizes: &[usize], first_block: u64, path: Path_) {
        let mut w = p.get_writer(first_block, StaticFileSegment::AccountChangeSets).expect("writer");
        for (i, &n) in sizes.iter().enumerate() {
            let block = first_block + i as u64;
            let reverts = bundle_reverts(block, n);
            match path {
                Path_::PlainSerial | Path_::PlainParallel => append_block_account_changeset(
                    &mut w,
                    &reverts.to_plain_state_reverts(),
                    block,
                    matches!(path, Path_::PlainParallel),
                ),
                Path_::DirectRows | Path_::DirectBulk => append_block_account_changeset_from_reverts(
                    &mut w,
                    &reverts,
                    block,
                    matches!(path, Path_::DirectBulk),
                ),
            }
            .expect("append");
        }
        w.commit().expect("commit");
    }

    fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        for entry in std::fs::read_dir(dir).expect("dir") {
            let path = entry.expect("entry").path();
            let name = path.file_name().expect("name").to_string_lossy().to_string();
            if path.is_file() && name.starts_with(CHANGESETS) {
                out.insert(name, std::fs::read(&path).expect("read"));
            }
        }
        out
    }

    fn assert_same_files(a: &Path, b: &Path, what: &str) {
        let (fa, fb) = (files(a), files(b));
        assert!(!fa.is_empty(), "no changeset files in {a:?}");
        assert_eq!(fa.keys().collect::<Vec<_>>(), fb.keys().collect::<Vec<_>>(), "{what}");
        for (name, bytes) in &fa {
            assert!(bytes == &fb[name], "{what}: {name} differs ({} vs {} bytes)", bytes.len(), fb[name].len());
        }
    }

    fn assert_read_back(p: &P, sizes: &[usize], first_block: u64) {
        for (i, &n) in sizes.iter().enumerate() {
            let block = first_block + i as u64;
            let mut expected: Vec<AccountBeforeTx> = bundle_reverts(block, n)
                .to_plain_state_reverts()
                .accounts
                .iter()
                .flatten()
                .map(|(address, info)| AccountBeforeTx { address: *address, info: info.clone().map(Into::into) })
                .collect();
            expected.sort_by_key(|c| c.address);
            assert_eq!(p.account_block_changeset(block).expect("read"), expected, "block {block}");
        }
    }

    #[test]
    fn direct_and_bulk_changesets_are_byte_identical_to_every_knob_off_path() {
        let paths = [Path_::PlainSerial, Path_::PlainParallel, Path_::DirectRows, Path_::DirectBulk];
        let dirs: Vec<_> = paths.iter().map(|_| tempfile::tempdir().expect("tmp")).collect();
        for (dir, path) in dirs.iter().zip(paths) {
            let p = provider(dir.path(), 4);
            write(&p, SIZES, 0, path);
            assert_read_back(&p, SIZES, 0);
        }
        for (dir, path) in dirs.iter().zip(paths).skip(1) {
            assert_same_files(dirs[0].path(), dir.path(), &format!("{path:?}"));
        }
    }

    #[test]
    fn bulk_and_serial_mix_across_a_reopen() {
        let (a, b) = (tempfile::tempdir().expect("tmp"), tempfile::tempdir().expect("tmp"));
        let (first, second) = SIZES.split_at(4);
        {
            write(&provider(a.path(), 4), first, 0, Path_::PlainSerial);
            write(&provider(b.path(), 4), first, 0, Path_::DirectBulk);
        }
        {
            let (pa, pb) = (provider(a.path(), 4), provider(b.path(), 4));
            write(&pa, second, first.len() as u64, Path_::DirectBulk);
            write(&pb, second, first.len() as u64, Path_::PlainSerial);
            assert_read_back(&pa, SIZES, 0);
            assert_read_back(&pb, SIZES, 0);
        }
        let c = tempfile::tempdir().expect("tmp");
        write(&provider(c.path(), 4), SIZES, 0, Path_::PlainSerial);
        assert_same_files(c.path(), a.path(), "serial then bulk");
        assert_same_files(c.path(), b.path(), "bulk then serial");
    }

    #[test]
    fn unwind_and_rewrite_after_bulk() {
        let (a, b) = (tempfile::tempdir().expect("tmp"), tempfile::tempdir().expect("tmp"));
        for (dir, path) in [(&a, Path_::PlainSerial), (&b, Path_::DirectBulk)] {
            let p = provider(dir.path(), 100);
            write(&p, SIZES, 0, path);
            {
                let mut w = p.latest_writer(StaticFileSegment::AccountChangeSets).expect("writer");
                w.prune_account_changesets(4).expect("unwind to block 4");
                w.commit().expect("commit");
            }
            write(&p, &SIZES[5..], 5, path);
            assert_read_back(&p, SIZES, 0);
        }
        assert_same_files(a.path(), b.path(), "unwind and rewrite");
    }

    #[test]
    fn storage_only_conversion_is_the_full_conversions_storage() {
        for (block, &n) in SIZES.iter().enumerate() {
            let reverts = bundle_reverts(block as u64, n);
            let full = reverts.to_plain_state_reverts();
            let storage_only = plain_storage_reverts(&reverts);
            assert_eq!(storage_only.storage, full.storage, "block {block}");
            assert_eq!(storage_only.accounts.len(), full.accounts.len());
            assert!(storage_only.accounts.iter().all(Vec::is_empty));
        }
    }
}
