// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The trees of a volume by id, and the root items that say where they are.
//!
//! A tree that changes in a transaction gets a new root block, so its root
//! item (in the root tree) must say so before the commit. The root tree and
//! the chunk tree have no root item: the superblock names them, and the
//! commit (B3) writes those two pointers.

use std::collections::BTreeMap;

use super::super::bytes::{le64, slice, u8_at};
use super::super::sb::TreeRoot;
use super::super::tree::{Key, ROOT_ITEM, Trees};
use super::super::{invalid, limit, other};
use super::txn::{Allocator, CHUNK_TREE_ID, Tree, Txn};
use atlas_fs_core::error::Result;

pub(crate) const ROOT_TREE_ID: u64 = 1;
pub(crate) const EXTENT_TREE_ID: u64 = 2;
pub(crate) const DEV_TREE_ID: u64 = 4;
pub(crate) const FS_TREE_ID: u64 = 5;
pub(crate) const FREE_SPACE_TREE_ID: u64 = 10;
pub(crate) const BLOCK_GROUP_TREE_ID: u64 = 11;

/// The most trees a volume may have (every subvolume has one).
const MAX_TREES: usize = 1 << 20;

/// Byte offsets inside a root item (`btrfs_root_item`).
const GENERATION: usize = 160;
const BYTENR: usize = 176;
const BYTES_USED: usize = 192;
const LEVEL: usize = 238;
const GENERATION_V2: usize = 239;
const ROOT_ITEM_MIN: usize = 240;

/// What a root item said when the volume was last committed.
#[derive(Debug, Clone, Copy)]
struct Committed {
    /// The key offset of the root item (0, or the creation generation of a snapshot).
    offset: u64,
    root: TreeRoot,
    bytes_used: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Roots {
    trees: BTreeMap<u64, Tree>,
    committed: BTreeMap<u64, Committed>,
}

impl Roots {
    /// Every tree of the volume: the root tree and the chunk tree from the
    /// superblock, the rest from the root tree's items.
    pub fn load(trees: &Trees) -> Result<Self> {
        let sb = trees.superblock();
        let mut map = BTreeMap::new();
        let mut committed = BTreeMap::new();
        map.insert(
            ROOT_TREE_ID,
            Tree {
                id: ROOT_TREE_ID,
                root: sb.root,
            },
        );
        map.insert(
            CHUNK_TREE_ID,
            Tree {
                id: CHUNK_TREE_ID,
                root: sb.chunk_root,
            },
        );
        let mut cursor = trees.seek_ge(sb.root, Key::new(0, 0, 0))?;
        while let Some(c) = cursor.as_mut() {
            let (key, data) = c.item()?;
            if key.ty == ROOT_ITEM {
                if map.len() >= MAX_TREES {
                    return Err(limit("trees", MAX_TREES as u64));
                }
                let root = TreeRoot {
                    bytenr: le64(data, BYTENR)?,
                    level: u8_at(data, LEVEL)?,
                };
                if data.len() < ROOT_ITEM_MIN || root.level > super::super::tree::MAX_LEVEL {
                    return Err(invalid("root item", key.objectid));
                }
                map.insert(
                    key.objectid,
                    Tree {
                        id: key.objectid,
                        root,
                    },
                );
                committed.insert(
                    key.objectid,
                    Committed {
                        offset: key.offset,
                        root,
                        bytes_used: le64(data, BYTES_USED)?,
                    },
                );
            }
            if !c.next()? {
                break;
            }
        }
        Ok(Self {
            trees: map,
            committed,
        })
    }

    pub fn has(&self, id: u64) -> bool {
        self.trees.contains_key(&id)
    }

    pub fn get(&self, id: u64) -> Result<Tree> {
        self.trees
            .get(&id)
            .copied()
            .ok_or_else(|| other("a tree the volume needs has no root item"))
    }

    pub fn tree_mut(&mut self, id: u64) -> Result<&mut Tree> {
        self.trees
            .get_mut(&id)
            .ok_or_else(|| other("a tree the volume needs has no root item"))
    }

    /// Every tree, the root tree and chunk tree included.
    pub fn all(&self) -> impl Iterator<Item = &Tree> {
        self.trees.values()
    }

    /// Writes into each root item (in the root tree, so this edits the root
    /// tree too) where its tree starts now and how many bytes of blocks it
    /// holds, for every tree that changed in this transaction. `delta` is
    /// the change in blocks per tree, in bytes. Returns whether anything was
    /// written; the caller settles the blocks that made and repeats.
    pub fn sync_root_items<A: Allocator>(
        &mut self,
        txn: &mut Txn<A>,
        delta: &BTreeMap<u64, i64>,
    ) -> Result<bool> {
        let generation = txn.generation();
        let mut changed = false;
        let ids: Vec<u64> = self.committed.keys().copied().collect();
        for id in ids {
            let (Some(now), Some(then)) = (self.trees.get(&id), self.committed.get(&id)) else {
                continue;
            };
            let moved = now.root.bytenr != then.root.bytenr || now.root.level != then.root.level;
            let grown = delta.get(&id).copied().unwrap_or(0);
            if !moved && grown == 0 {
                continue;
            }
            let (root, bytes) = (now.root, then.bytes_used);
            let key = Key::new(id, ROOT_ITEM, then.offset);
            let mut item = self
                .trees
                .get(&ROOT_TREE_ID)
                .and_then(|t| txn.get(t, key).transpose())
                .transpose()?
                .ok_or_else(|| other("a root item vanished"))?;
            let was = item.clone();
            put(&mut item, BYTENR, &root.bytenr.to_le_bytes())?;
            put(&mut item, LEVEL, &[root.level])?;
            let used = if grown >= 0 {
                bytes.saturating_add(grown.unsigned_abs())
            } else {
                bytes.saturating_sub(grown.unsigned_abs())
            };
            put(&mut item, BYTES_USED, &used.to_le_bytes())?;
            if moved || grown != 0 {
                put(&mut item, GENERATION, &generation.to_le_bytes())?;
                put(&mut item, GENERATION_V2, &generation.to_le_bytes())?;
            }
            if item != was {
                let root_tree = self.tree_mut(ROOT_TREE_ID)?;
                if !txn.update(root_tree, key, &item)? {
                    return Err(other("a root item vanished"));
                }
                changed = true;
            }
        }
        Ok(changed)
    }

    /// The root item `id` as the committed volume holds it.
    #[cfg(test)]
    pub fn committed_root(&self, id: u64) -> Option<TreeRoot> {
        self.committed.get(&id).map(|c| c.root)
    }
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    let end = at
        .checked_add(bytes.len())
        .ok_or_else(|| other("root item offset overflows"))?;
    buf.get_mut(at..end)
        .ok_or_else(|| other("a root item is shorter than its fields"))?
        .copy_from_slice(bytes);
    let _ = slice(buf, at, bytes.len())?;
    Ok(())
}
