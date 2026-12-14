// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Back-references in the extent tree, in all four kinds and both places.
//!
//! An extent item (`EXTENT_ITEM` for data, `METADATA_ITEM` for a tree block)
//! counts the references to its extent and lists them. A reference is one of
//!
//! - `TREE_BLOCK_REF(root)`: the tree `root` points at this block, through a
//!   block it owns whose children are not accounted by the block itself;
//! - `SHARED_BLOCK_REF(parent)`: the block at `parent`, which has the
//!   `FULL_BACKREF` flag, points at this block;
//! - `EXTENT_DATA_REF(root, inode, offset)`: a file extent item of that file
//!   points at this data extent (counted, a file can name an extent twice);
//! - `SHARED_DATA_REF(parent)`: the leaf at `parent`, which has the flag,
//!   holds file extent items that point at this data extent (counted).
//!
//! The first few are stored inline in the item, sorted by kind and then by
//! descending offset (the hash for `EXTENT_DATA_REF`, as measured on
//! kernel-made volumes); the rest are items of their own right behind it,
//! keyed `(extent, kind, offset)`. Both places are read and written here.

use super::super::bytes::{le32, le64, u8_at};
use super::super::tree::Key;
use super::super::{invalid, other, unsupported};
use super::dataref::DataRef;
use super::roots::{EXTENT_TREE_ID, Roots};
use super::txn::{Allocator, Txn};
use atlas_fs_core::error::Result;

pub(crate) const TREE_BLOCK_REF: u8 = 176;
pub(crate) const EXTENT_DATA_REF: u8 = 178;
pub(crate) const SHARED_BLOCK_REF: u8 = 182;
pub(crate) const SHARED_DATA_REF: u8 = 184;
pub(crate) const EXTENT_ITEM: u8 = 168;
pub(crate) const METADATA_ITEM: u8 = 169;
pub(crate) const FLAG_DATA: u64 = 1;
pub(crate) const FLAG_TREE_BLOCK: u64 = 2;
pub(crate) const FLAG_FULL_BACKREF: u64 = 0x100;
/// Bytes of an extent item before its inline references.
const HEAD: usize = 24;

/// One kind of reference, with what names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ref {
    Tree(u64),
    SharedBlock(u64),
    Data(DataRef),
    SharedData(u64),
}

impl Ref {
    pub fn ty(self) -> u8 {
        match self {
            Self::Tree(_) => TREE_BLOCK_REF,
            Self::SharedBlock(_) => SHARED_BLOCK_REF,
            Self::Data(_) => EXTENT_DATA_REF,
            Self::SharedData(_) => SHARED_DATA_REF,
        }
    }

    /// What the reference is sorted and keyed by.
    pub fn offset(self) -> u64 {
        match self {
            Self::Tree(n) | Self::SharedBlock(n) | Self::SharedData(n) => n,
            Self::Data(d) => d.hash(),
        }
    }

    /// Whether the reference carries a count (the others are single).
    fn counted(self) -> bool {
        matches!(self, Self::Data(_) | Self::SharedData(_))
    }

    /// Bytes the reference takes inline.
    fn inline_len(self) -> usize {
        match self {
            Self::Tree(_) | Self::SharedBlock(_) => 9,
            Self::Data(_) => 29,
            Self::SharedData(_) => 13,
        }
    }

    /// The value of the reference as an item of its own.
    fn keyed_value(self, count: u32) -> Vec<u8> {
        match self {
            Self::Tree(_) | Self::SharedBlock(_) => Vec::new(),
            Self::Data(d) => {
                let mut v = Vec::with_capacity(28);
                v.extend_from_slice(&d.root.to_le_bytes());
                v.extend_from_slice(&d.ino.to_le_bytes());
                v.extend_from_slice(&d.offset.to_le_bytes());
                v.extend_from_slice(&count.to_le_bytes());
                v
            }
            Self::SharedData(_) => count.to_le_bytes().to_vec(),
        }
    }
}

/// The order inline references are kept in: kind up, offset down.
fn before(a: Ref, b: Ref) -> bool {
    (a.ty(), std::cmp::Reverse(a.offset())) < (b.ty(), std::cmp::Reverse(b.offset()))
}

/// An extent item and its inline references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Extent {
    /// The total over inline and keyed references.
    pub refs: u64,
    pub generation: u64,
    pub flags: u64,
    pub inline: Vec<(Ref, u32)>,
}

impl Extent {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut inline = Vec::new();
        let mut at = HEAD;
        while at < data.len() {
            let body = at.saturating_add(1);
            let (r, count, len) = match u8_at(data, at)? {
                TREE_BLOCK_REF => (Ref::Tree(le64(data, body)?), 1, 9),
                SHARED_BLOCK_REF => (Ref::SharedBlock(le64(data, body)?), 1, 9),
                EXTENT_DATA_REF => (
                    Ref::Data(DataRef {
                        root: le64(data, body)?,
                        ino: le64(data, body.saturating_add(8))?,
                        offset: le64(data, body.saturating_add(16))?,
                    }),
                    le32(data, body.saturating_add(24))?,
                    29,
                ),
                SHARED_DATA_REF => (
                    Ref::SharedData(le64(data, body)?),
                    le32(data, body.saturating_add(8))?,
                    13,
                ),
                other_kind => {
                    return Err(unsupported(match other_kind {
                        172 => "an extent item with an owner reference (quotas)",
                        _ => "an extent item with a reference of an unknown kind",
                    }));
                }
            };
            if count == 0 {
                return Err(invalid("back-reference count", 0));
            }
            inline.push((r, count));
            at = at.saturating_add(len);
        }
        Ok(Self {
            refs: le64(data, 0)?,
            generation: le64(data, 8)?,
            flags: le64(data, 16)?,
            inline,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEAD);
        out.extend_from_slice(&self.refs.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        for (r, count) in &self.inline {
            out.push(r.ty());
            match r {
                Ref::Tree(n) | Ref::SharedBlock(n) => out.extend_from_slice(&n.to_le_bytes()),
                Ref::Data(d) => {
                    out.extend_from_slice(&d.root.to_le_bytes());
                    out.extend_from_slice(&d.ino.to_le_bytes());
                    out.extend_from_slice(&d.offset.to_le_bytes());
                    out.extend_from_slice(&count.to_le_bytes());
                }
                Ref::SharedData(n) => {
                    out.extend_from_slice(&n.to_le_bytes());
                    out.extend_from_slice(&count.to_le_bytes());
                }
            }
        }
        out
    }

    fn size(&self) -> usize {
        HEAD.saturating_add(
            self.inline
                .iter()
                .map(|(r, _)| r.inline_len())
                .sum::<usize>(),
        )
    }
}

/// The most bytes an extent item may take before further references go into
/// items of their own.
fn most_item(node_size: u32) -> usize {
    (usize::try_from(node_size).unwrap_or(0).saturating_sub(101) / 16).saturating_sub(25)
}

fn keyed(bytenr: u64, r: Ref) -> Key {
    Key::new(bytenr, r.ty(), r.offset())
}

/// Reads the extent item at `key`.
pub(crate) fn load<A: Allocator>(txn: &Txn<A>, roots: &Roots, key: Key) -> Result<Option<Extent>> {
    match txn.get(&roots.get(EXTENT_TREE_ID)?, key)? {
        Some(data) => Ok(Some(Extent::parse(&data)?)),
        None => Ok(None),
    }
}

fn store<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    key: Key,
    extent: &Extent,
    new: bool,
) -> Result<()> {
    let tree = roots.tree_mut(EXTENT_TREE_ID)?;
    let data = extent.encode();
    if new {
        txn.insert(tree, key, &data)
    } else if txn.update(tree, key, &data)? {
        Ok(())
    } else {
        Err(other("an extent item vanished"))
    }
}

/// Adds `count` references of kind `r` to the extent at `key`, making the
/// item (with `flags`) if the extent has none yet.
pub(crate) fn add_ref<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    key: Key,
    flags: u64,
    r: Ref,
    count: u32,
) -> Result<()> {
    let (mut item, new) = match load(txn, roots, key)? {
        Some(item) => (item, false),
        None => (
            Extent {
                refs: 0,
                generation: txn.generation(),
                flags,
                inline: Vec::new(),
            },
            true,
        ),
    };
    let more = |n: u64| {
        n.checked_add(u64::from(count))
            .ok_or_else(|| other("extent reference count overflows"))
    };
    item.refs = more(item.refs)?;
    if let Some((_, n)) = item.inline.iter_mut().find(|(x, _)| *x == r) {
        if !r.counted() {
            return Err(other("a block already has this reference"));
        }
        *n = n
            .checked_add(count)
            .ok_or_else(|| other("extent reference count overflows"))?;
        return store(txn, roots, key, &item, false);
    }
    let item_key = keyed(key.objectid, r);
    if let Some(data) = txn.get(&roots.get(EXTENT_TREE_ID)?, item_key)? {
        // Already an item of its own: one more count.
        if !r.counted() {
            return Err(other("a block already has this reference"));
        }
        let at = match r {
            Ref::Data(_) => 24,
            _ => 0,
        };
        let have = le32(&data, at)?;
        let mut data = data;
        let bytes = have
            .checked_add(count)
            .ok_or_else(|| other("extent reference count overflows"))?
            .to_le_bytes();
        data.get_mut(at..at.saturating_add(4))
            .ok_or_else(|| invalid("back-reference item", key.objectid))?
            .copy_from_slice(&bytes);
        if !txn.update(roots.tree_mut(EXTENT_TREE_ID)?, item_key, &data)? {
            return Err(other("an extent reference item vanished"));
        }
        return store(txn, roots, key, &item, false);
    }
    let room = most_item(txn.trees().superblock().node_size);
    if item.size().saturating_add(r.inline_len()) <= room {
        let at = item.inline.partition_point(|(x, _)| !before(r, *x));
        item.inline.insert(at, (r, count));
    } else {
        txn.insert(
            roots.tree_mut(EXTENT_TREE_ID)?,
            item_key,
            &r.keyed_value(count),
        )?;
    }
    store(txn, roots, key, &item, new)
}

/// Removes `count` references of kind `r` from the extent at `key`. Returns
/// whether that was the last reference: the item is then gone.
pub(crate) fn drop_ref<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    key: Key,
    r: Ref,
    count: u32,
) -> Result<bool> {
    let mut item = load(txn, roots, key)?.ok_or_else(|| other("an extent has no extent item"))?;
    item.refs = item
        .refs
        .checked_sub(u64::from(count))
        .ok_or_else(|| invalid("back-reference count", u64::from(count)))?;
    if let Some(at) = item.inline.iter().position(|(x, _)| *x == r) {
        let entry = item
            .inline
            .get_mut(at)
            .ok_or_else(|| other("an extent has no such reference"))?;
        entry.1 = entry
            .1
            .checked_sub(count)
            .ok_or_else(|| invalid("back-reference count", u64::from(count)))?;
        if entry.1 == 0 {
            item.inline.remove(at);
        }
    } else {
        let item_key = keyed(key.objectid, r);
        let data = txn
            .get(&roots.get(EXTENT_TREE_ID)?, item_key)?
            .ok_or_else(|| other("an extent has no such reference"))?;
        let at = match r {
            Ref::Data(_) => 24,
            _ => 0,
        };
        let have = if r.counted() { le32(&data, at)? } else { 1 };
        let left = have
            .checked_sub(count)
            .ok_or_else(|| invalid("back-reference count", u64::from(count)))?;
        let tree = roots.tree_mut(EXTENT_TREE_ID)?;
        if left == 0 {
            if !txn.delete(tree, item_key)? {
                return Err(other("an extent reference item vanished"));
            }
        } else {
            let mut data = data;
            data.get_mut(at..at.saturating_add(4))
                .ok_or_else(|| invalid("back-reference item", key.objectid))?
                .copy_from_slice(&left.to_le_bytes());
            if !txn.update(tree, item_key, &data)? {
                return Err(other("an extent reference item vanished"));
            }
        }
    }
    if item.refs == 0 {
        if !txn.delete(roots.tree_mut(EXTENT_TREE_ID)?, key)? {
            return Err(other("an extent item vanished"));
        }
        return Ok(true);
    }
    store(txn, roots, key, &item, false)?;
    Ok(false)
}

/// Sets the flag `FULL_BACKREF` (the children's references are now counted
/// by this block) on the tree block at `key`.
pub(crate) fn set_full_backref<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    key: Key,
) -> Result<()> {
    let mut item =
        load(txn, roots, key)?.ok_or_else(|| other("a tree block has no extent item"))?;
    item.flags |= FLAG_FULL_BACKREF;
    store(txn, roots, key, &item, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(ino: u64) -> Ref {
        Ref::Data(DataRef {
            root: 256,
            ino,
            offset: 0,
        })
    }

    #[test]
    fn inline_references_sort_by_kind_then_descending_offset_and_round_trip() {
        let mut item = Extent {
            refs: 0,
            generation: 9,
            flags: FLAG_DATA,
            inline: Vec::new(),
        };
        let refs = [
            Ref::SharedData(5000),
            d(300),
            Ref::SharedData(9000),
            d(257),
            d(400),
        ];
        for r in refs {
            let at = item.inline.partition_point(|(x, _)| !before(r, *x));
            item.inline.insert(at, (r, 1));
            item.refs += 1;
        }
        let kinds: Vec<u8> = item.inline.iter().map(|(r, _)| r.ty()).collect();
        assert_eq!(kinds, [178, 178, 178, 184, 184]);
        let hashes: Vec<u64> = item.inline[..3].iter().map(|(r, _)| r.offset()).collect();
        assert!(hashes.windows(2).all(|w| w[0] > w[1]));
        assert_eq!(item.inline[3].0, Ref::SharedData(9000));
        assert_eq!(Extent::parse(&item.encode()).unwrap(), item);
    }

    #[test]
    fn a_tree_block_with_two_trees_keeps_the_higher_root_first() {
        let a = Ref::Tree(257);
        let b = Ref::Tree(256);
        assert!(before(a, b) && !before(b, a));
        let mut data = Vec::new();
        data.extend_from_slice(&2u64.to_le_bytes());
        data.extend_from_slice(&11u64.to_le_bytes());
        data.extend_from_slice(&FLAG_TREE_BLOCK.to_le_bytes());
        for n in [257u64, 256] {
            data.push(TREE_BLOCK_REF);
            data.extend_from_slice(&n.to_le_bytes());
        }
        let item = Extent::parse(&data).unwrap();
        assert_eq!(item.inline, vec![(a, 1), (b, 1)]);
        assert_eq!(item.encode(), data);
    }

    #[test]
    fn unknown_kinds_and_zero_counts_are_refused() {
        let mut data = vec![0u8; 24];
        data.push(99);
        data.extend_from_slice(&[0; 12]);
        assert!(Extent::parse(&data).is_err());
        let mut data = vec![0u8; 24];
        data.push(SHARED_DATA_REF);
        data.extend_from_slice(&[0; 12]);
        assert!(Extent::parse(&data).is_err());
    }
}
