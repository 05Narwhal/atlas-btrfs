// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Copy on write of a block other trees may share.
//!
//! A snapshot copies only its root block; every other block is shared with
//! the tree it was taken from, which the extent tree records as one more
//! reference on each (see [`super::refs`]). Copying a shared block for a
//! change then has to keep every reference right, for the block and for what
//! it points at, in the order the measurements of Y4 unit B4 show (see
//! "Changes during build" in `y4-writers.md`):
//!
//! - the block is shared and its owner is the tree copying it, and its
//!   children are not yet counted by the block itself: each child gains a
//!   reference *by the block* (`SHARED_BLOCK_REF` / `SHARED_DATA_REF`), and
//!   the block gets the flag `FULL_BACKREF`. The reference each child had now
//!   stands for the copy;
//! - the block is shared otherwise (another tree owns it, or it already has
//!   the flag): each child gains the copy's own reference
//!   (`TREE_BLOCK_REF(tree)` / `EXTENT_DATA_REF`);
//! - the block has one reference and the flag: its children lose the
//!   reference by the block and gain the copy's own;
//! - in every case the block loses `TREE_BLOCK_REF(tree)`, and with its last
//!   reference its item.
//!
//! This runs while the transaction is edited (see [`super::tx::Tx`]), so that
//! the leaf's references are right before the change drops any of them.

use super::super::bytes::le64;
use super::super::tree::{EXTENT_DATA, Key, Node};
use super::super::{invalid, other};
use super::dataref::DataRef;
use super::refs::{
    self, EXTENT_ITEM, FLAG_DATA, FLAG_FULL_BACKREF, FLAG_TREE_BLOCK, METADATA_ITEM, Ref,
};
use super::roots::Roots;
use super::txn::{Allocator, BlockRef, Txn};
use atlas_fs_core::error::Result;

/// Whether blocks of tree `tree` can be shared: file trees only.
pub(crate) fn shareable(tree: u64) -> bool {
    tree == 5 || tree >= 256
}

/// Which way to account a node's children.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    /// By the block that holds them (`SHARED_*`), named by its address.
    By(u64),
    /// By the tree that owns the block holding them.
    Own(u64),
}

/// Adds (`add`) or removes the reference of `way` on everything `node`
/// points at.
fn children<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    node: &Node,
    way: Way,
    add: bool,
) -> Result<()> {
    for i in 0..node.len() {
        if node.level > 0 {
            let at = node.child(i)?;
            let key = Key::new(at, METADATA_ITEM, u64::from(node.level.saturating_sub(1)));
            let r = match way {
                Way::By(parent) => Ref::SharedBlock(parent),
                Way::Own(tree) => Ref::Tree(tree),
            };
            change(txn, roots, key, FLAG_TREE_BLOCK, r, add)?;
            continue;
        }
        let (key, item) = node.item(i)?;
        if key.ty != EXTENT_DATA || item.len() < 53 || item.get(20).copied().unwrap_or(0) == 0 {
            continue;
        }
        let (at, len, inside) = (le64(item, 21)?, le64(item, 29)?, le64(item, 37)?);
        if at == 0 {
            continue; // a hole
        }
        let r = match way {
            Way::By(parent) => Ref::SharedData(parent),
            Way::Own(tree) => Ref::Data(DataRef {
                root: tree,
                ino: key.objectid,
                offset: key.offset.wrapping_sub(inside),
            }),
        };
        change(
            txn,
            roots,
            Key::new(at, EXTENT_ITEM, len),
            FLAG_DATA,
            r,
            add,
        )?;
    }
    Ok(())
}

fn change<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    key: Key,
    flags: u64,
    r: Ref,
    add: bool,
) -> Result<()> {
    if add {
        refs::add_ref(txn, roots, key, flags, r, 1)
    } else if refs::drop_ref(txn, roots, key, r, 1)? {
        Err(other(
            "a shared extent lost its last reference while it was being copied",
        ))
    } else {
        Ok(())
    }
}

/// Accounts the copy of the committed block `old`, made for tree `tree`.
/// Returns whether `old` has no reference left: its space is free.
pub(crate) fn copy_of_shared<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    old: BlockRef,
    tree: u64,
) -> Result<bool> {
    let key = Key::new(old.bytenr, METADATA_ITEM, u64::from(old.level));
    let item =
        refs::load(txn, roots, key)?.ok_or_else(|| other("a tree block has no extent item"))?;
    let full = item.flags & FLAG_FULL_BACKREF != 0;
    let shared = item.refs > 1;
    if shared || full {
        let node = txn.trees().read_node(old.bytenr, old.level)?;
        if node.owner()? != old.owner {
            return Err(invalid("tree block owner", old.bytenr));
        }
        if shared && old.owner == tree && !full {
            children(txn, roots, &node, Way::By(old.bytenr), true)?;
            refs::set_full_backref(txn, roots, key)?;
        } else if shared {
            children(txn, roots, &node, Way::Own(tree), true)?;
        } else {
            children(txn, roots, &node, Way::Own(tree), true)?;
            children(txn, roots, &node, Way::By(old.bytenr), false)?;
        }
    }
    refs::drop_ref(txn, roots, key, Ref::Tree(tree), 1)
}
