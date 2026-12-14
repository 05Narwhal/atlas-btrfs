// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Back-references of data extents: the extent tree's `EXTENT_ITEM` for a
//! data extent counts how often file extent items point at it and names each
//! referrer (subvolume, inode, file offset) as an `EXTENT_DATA_REF`. The four
//! kinds of reference and where they are kept (inline or as items of their
//! own) are in [`super::refs`]; this is the file's side of it.

use super::super::crc;
use super::super::tree::Key;
use super::refs::{self, EXTENT_ITEM, FLAG_DATA, Ref};
use super::roots::Roots;
use super::txn::{Allocator, Txn};
use atlas_fs_core::error::Result;

/// Who points at a data extent: the subvolume, the inode, and the file
/// offset of the extent's first byte (the file extent item's offset minus the
/// `offset` field inside it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataRef {
    pub root: u64,
    pub ino: u64,
    pub offset: u64,
}

impl DataRef {
    /// The hash the kernel keeps inline references sorted by, and keys the
    /// keyed ones with.
    pub fn hash(&self) -> u64 {
        let high = crc::update(!0, &self.root.to_le_bytes());
        let low = crc::update(!0, &self.ino.to_le_bytes());
        let low = crc::update(low, &self.offset.to_le_bytes());
        (u64::from(high) << 31) ^ u64::from(low)
    }
}

/// Records that `count` file extent items of `r` point at the data extent
/// `[bytenr, bytenr + num_bytes)`, making its extent item if it has none.
pub(crate) fn add_data_ref<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    bytenr: u64,
    num_bytes: u64,
    r: DataRef,
    count: u32,
) -> Result<()> {
    let key = Key::new(bytenr, EXTENT_ITEM, num_bytes);
    refs::add_ref(txn, roots, key, FLAG_DATA, Ref::Data(r), count)
}

/// Removes `count` references of `r` from the data extent at `bytenr`.
/// Returns whether that was its last: the item is gone, and the caller frees
/// the extent's space.
pub(crate) fn drop_data_ref<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    bytenr: u64,
    num_bytes: u64,
    r: DataRef,
    count: u32,
) -> Result<bool> {
    let key = Key::new(bytenr, EXTENT_ITEM, num_bytes);
    refs::drop_ref(txn, roots, key, Ref::Data(r), count)
}

/// `DISK_ATLAS_BTRFS_REFLINK=<image>`: every extent item of a kernel-made
/// volume parses and encodes back to the same bytes, so the order of inline
/// references (kind up, offset down) is the kernel's. The image should hold
/// reflinked files or snapshots.
#[cfg(test)]
#[test]
#[ignore = "reads the image named by DISK_ATLAS_BTRFS_REFLINK"]
fn kernel_made_extent_items_round_trip() {
    use super::super::bytes::le64;
    use super::super::open_trees;
    use super::refs::{Extent, METADATA_ITEM};
    use super::roots::EXTENT_TREE_ID;
    let path = std::env::var("DISK_ATLAS_BTRFS_REFLINK").expect("DISK_ATLAS_BTRFS_REFLINK");
    let source = std::sync::Arc::new(
        atlas_fs_core::io::file::FileSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let trees = open_trees(source).unwrap();
    let roots = Roots::load(&trees).unwrap();
    let mut cursor = trees
        .seek_ge(roots.get(EXTENT_TREE_ID).unwrap().root, Key::new(0, 0, 0))
        .unwrap();
    let (mut items, mut several, mut shared) = (0, 0, 0);
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item().unwrap();
        if key.ty == EXTENT_ITEM || key.ty == METADATA_ITEM {
            let item = Extent::parse(data).unwrap_or_else(|e| panic!("{key:?}: {e}"));
            assert_eq!(item.encode(), data, "{key:?}");
            let total: u64 = item.inline.iter().map(|&(_, n)| u64::from(n)).sum();
            assert!(total <= le64(data, 0).unwrap(), "{key:?}");
            items += 1;
            if item.inline.len() > 1 {
                several += 1;
            }
            if item
                .inline
                .iter()
                .any(|(r, _)| matches!(r, Ref::SharedData(_) | Ref::SharedBlock(_)))
            {
                shared += 1;
            }
        }
        if !c.next().unwrap() {
            break;
        }
    }
    assert!(items > 0 && several > 0, "items {items}, several {several}");
    // The oracle holds the kernel's own reference layout to be right.
    super::check::backrefs(&trees, &roots, true).unwrap();
    #[allow(clippy::print_stdout)]
    {
        println!(
            "{items} extent items, {several} with several inline references, {shared} with shared ones: all round-trip"
        );
    }
}
