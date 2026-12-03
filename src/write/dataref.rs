// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Back-references of data extents: the extent tree's `EXTENT_ITEM` for a
//! data extent counts how often file extent items point at it and names each
//! referrer (subvolume, inode, file offset) as an inline `EXTENT_DATA_REF`.
//!
//! This is the plain case: a handful of inline references. Keyed references
//! (`EXTENT_DATA_REF` items of their own, for extents with very many
//! referrers) and `SHARED_DATA_REF` (relocation, snapshots) belong to B4;
//! an extent that has them is refused, not guessed at.

use super::super::bytes::{le32, le64, u8_at};
use super::super::crc;
use super::super::tree::Key;
use super::super::{invalid, other, unsupported};
use super::roots::{EXTENT_TREE_ID, Roots};
use super::space::{EXTENT_ITEM, FLAG_DATA};
use super::txn::{Allocator, Txn};
use atlas_fs_core::error::Result;

pub(crate) const EXTENT_DATA_REF: u8 = 178;
/// Bytes of the item before its inline references.
const HEAD: usize = 24;
/// An inline data reference: its type byte and `btrfs_extent_data_ref`.
const INLINE: usize = 29;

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

/// A data extent's item: its references, in the order they are stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DataItem {
    pub refs: u64,
    pub generation: u64,
    pub inline: Vec<(DataRef, u32)>,
}

impl DataItem {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if le64(data, 16)? != FLAG_DATA {
            return Err(unsupported(
                "an extent item that is not a plain data extent",
            ));
        }
        let mut inline = Vec::new();
        let mut at = HEAD;
        let mut total = 0u64;
        while at < data.len() {
            if u8_at(data, at)? != EXTENT_DATA_REF {
                return Err(unsupported(
                    "shared data references (snapshots: Y4 unit B4)",
                ));
            }
            let body = at.saturating_add(1);
            let count = le32(data, body.saturating_add(24))?;
            inline.push((
                DataRef {
                    root: le64(data, body)?,
                    ino: le64(data, body.saturating_add(8))?,
                    offset: le64(data, body.saturating_add(16))?,
                },
                count,
            ));
            total = total.saturating_add(u64::from(count));
            at = at.saturating_add(INLINE);
        }
        let refs = le64(data, 0)?;
        if total != refs {
            return Err(unsupported(
                "data extents with keyed back-references (Y4 unit B4)",
            ));
        }
        Ok(Self {
            refs,
            generation: le64(data, 8)?,
            inline,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HEAD.saturating_add(INLINE.saturating_mul(self.inline.len())));
        out.extend_from_slice(&self.refs.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&FLAG_DATA.to_le_bytes());
        for (r, count) in &self.inline {
            out.push(EXTENT_DATA_REF);
            out.extend_from_slice(&r.root.to_le_bytes());
            out.extend_from_slice(&r.ino.to_le_bytes());
            out.extend_from_slice(&r.offset.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
        }
        out
    }

    /// Adds `count` references from `r`.
    pub fn add(&mut self, r: DataRef, count: u32) -> Result<()> {
        self.refs = self
            .refs
            .checked_add(u64::from(count))
            .ok_or_else(|| other("extent reference count overflows"))?;
        if let Some((_, n)) = self.inline.iter_mut().find(|(x, _)| *x == r) {
            *n = n
                .checked_add(count)
                .ok_or_else(|| other("extent reference count overflows"))?;
        } else {
            let at = self.inline.partition_point(|(x, _)| x.hash() > r.hash());
            self.inline.insert(at, (r, count));
        }
        Ok(())
    }

    /// Removes `count` references from `r`.
    pub fn remove(&mut self, r: DataRef, count: u32) -> Result<()> {
        let at = self
            .inline
            .iter()
            .position(|(x, _)| *x == r)
            .ok_or_else(|| other("a data extent has no such reference"))?;
        let entry = self
            .inline
            .get_mut(at)
            .ok_or_else(|| other("a data extent has no such reference"))?;
        entry.1 = entry
            .1
            .checked_sub(count)
            .ok_or_else(|| invalid("data reference count", u64::from(count)))?;
        if entry.1 == 0 {
            self.inline.remove(at);
        }
        self.refs = self.refs.saturating_sub(u64::from(count));
        Ok(())
    }
}

/// The most inline references an extent item holds before the kernel moves
/// the rest into items of their own.
fn most_inline(node_size: u32) -> usize {
    let data = usize::try_from(node_size).unwrap_or(0).saturating_sub(101);
    (data / 16)
        .saturating_sub(25)
        .saturating_sub(HEAD)
        .checked_div(INLINE)
        .unwrap_or(0)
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
    let tree = roots.get(EXTENT_TREE_ID)?;
    let (mut item, new) = match txn.get(&tree, key)? {
        Some(data) => (DataItem::parse(&data)?, false),
        None => (
            DataItem {
                refs: 0,
                generation: txn.generation(),
                inline: Vec::new(),
            },
            true,
        ),
    };
    item.add(r, count)?;
    if item.inline.len() > most_inline(txn.trees().superblock().node_size) {
        return Err(unsupported(
            "data extents with very many references (keyed back-references, Y4 unit B4)",
        ));
    }
    let data = item.encode();
    let tree = roots.tree_mut(EXTENT_TREE_ID)?;
    if new {
        txn.insert(tree, key, &data)
    } else if txn.update(tree, key, &data)? {
        Ok(())
    } else {
        Err(other("a data extent item vanished"))
    }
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
    let tree = roots.get(EXTENT_TREE_ID)?;
    let data = txn
        .get(&tree, key)?
        .ok_or_else(|| other("a data extent has no extent item"))?;
    let mut item = DataItem::parse(&data)?;
    item.remove(r, count)?;
    let tree = roots.tree_mut(EXTENT_TREE_ID)?;
    if item.refs == 0 {
        if !txn.delete(tree, key)? {
            return Err(other("a data extent item vanished"));
        }
        return Ok(true);
    }
    if !txn.update(tree, key, &item.encode())? {
        return Err(other("a data extent item vanished"));
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(ino: u64) -> DataRef {
        DataRef {
            root: 5,
            ino,
            offset: 0,
        }
    }

    #[test]
    fn references_are_kept_in_descending_hash_order_and_counted() {
        let mut item = DataItem {
            refs: 0,
            generation: 9,
            inline: Vec::new(),
        };
        for ino in [300, 257, 258, 259, 400] {
            item.add(r(ino), 1).unwrap();
        }
        item.add(r(258), 2).unwrap();
        assert_eq!(item.refs, 7);
        let hashes: Vec<u64> = item.inline.iter().map(|(x, _)| x.hash()).collect();
        assert!(hashes.windows(2).all(|w| w[0] > w[1]));
        let again = DataItem::parse(&item.encode()).unwrap();
        assert_eq!(again, item);
        item.remove(r(258), 3).unwrap();
        assert_eq!(item.inline.len(), 4);
        assert_eq!(item.refs, 4);
        assert!(item.remove(r(258), 1).is_err());
        assert!(item.remove(r(257), 2).is_err());
    }

    #[test]
    fn an_item_with_keyed_or_shared_references_is_refused() {
        let mut data = DataItem {
            refs: 2,
            generation: 1,
            inline: vec![(r(257), 1)],
        }
        .encode();
        assert!(DataItem::parse(&data).is_err());
        data[0] = 1;
        data.push(184);
        data.extend_from_slice(&[0; 12]);
        assert!(DataItem::parse(&data).is_err());
    }
}

/// `DISK_ATLAS_BTRFS_REFLINK=<image>`: every data extent item of a kernel-made
/// volume parses and encodes back to the same bytes, so the hash order of
/// inline references is the kernel's. The image should hold reflinked files.
#[cfg(test)]
#[test]
#[ignore = "reads the image named by DISK_ATLAS_BTRFS_REFLINK"]
fn kernel_made_data_items_round_trip() {
    use super::super::open_trees;
    use super::super::tree;
    let path = std::env::var("DISK_ATLAS_BTRFS_REFLINK").expect("DISK_ATLAS_BTRFS_REFLINK");
    let source = std::sync::Arc::new(
        atlas_fs_core::io::file::FileSource::open(std::path::Path::new(&path)).unwrap(),
    );
    let trees = open_trees(source).unwrap();
    let roots = Roots::load(&trees).unwrap();
    let mut cursor = trees
        .seek_ge(roots.get(EXTENT_TREE_ID).unwrap().root, Key::new(0, 0, 0))
        .unwrap();
    let (mut items, mut shared) = (0, 0);
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item().unwrap();
        if key.ty == EXTENT_ITEM && le64(data, 16).unwrap() == FLAG_DATA {
            let item = DataItem::parse(data).unwrap_or_else(|e| panic!("{key:?}: {e}"));
            assert_eq!(item.encode(), data, "{key:?}");
            // Rebuilt by adding the references in the opposite order: only
            // the hash order can put them back where the kernel keeps them.
            let mut rebuilt = DataItem {
                refs: 0,
                generation: item.generation,
                inline: Vec::new(),
            };
            for (r, count) in item.inline.iter().rev() {
                rebuilt.add(*r, *count).unwrap();
            }
            assert_eq!(rebuilt.encode(), data, "{key:?}: hash order");
            let hashes: Vec<u64> = item.inline.iter().map(|(r, _)| r.hash()).collect();
            assert!(hashes.windows(2).all(|w| w[0] > w[1]), "{key:?}");
            items += 1;
            if item.inline.len() > 1 {
                shared += 1;
            }
        }
        if !c.next().unwrap() {
            break;
        }
    }
    let _ = tree::MAX_LEVEL;
    assert!(
        items > 0 && shared > 0,
        "items {items}, with several references {shared}"
    );
    #[allow(clippy::print_stdout)]
    {
        println!(
            "{items} data extent items, {shared} with several inline references: all round-trip"
        );
    }
}
