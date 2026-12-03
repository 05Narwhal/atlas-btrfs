// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The structural check of one tree: what `btrfs check` holds against a
//! block beyond what reading it needs. Reading already verifies each block's
//! checksum, volume id, address and key order.

use std::collections::{BTreeMap, HashSet};

use super::super::bytes::{le64, u8_at};
use super::super::sb::TreeRoot;
use super::super::tree::{self, Key, MAX_LEVEL, Node, NodeSource, Trees};
use super::super::{invalid, limit, other};
use super::roots::{EXTENT_TREE_ID, Roots};
use super::space::{self, EXTENT_ITEM, METADATA_ITEM, Space};
use atlas_fs_core::error::Result;

/// What a checked tree holds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shape {
    pub blocks: u64,
    pub items: u64,
}

struct Walk<'a> {
    src: &'a dyn NodeSource,
    seen: HashSet<u64>,
    /// The most blocks a tree of this volume could hold.
    most: u64,
    last: Option<Key>,
    shape: Shape,
}

/// Walks the tree at `root` and checks that every block's layout is sound,
/// every child is what its parent records (level, generation, first key),
/// no block below the root is empty, no block is used twice, and the keys
/// increase across the whole tree.
pub(crate) fn tree(src: &dyn NodeSource, root: TreeRoot, most: u64) -> Result<Shape> {
    if root.level > MAX_LEVEL {
        return Err(invalid("tree level", u64::from(root.level)));
    }
    let mut walk = Walk {
        src,
        seen: HashSet::new(),
        most,
        last: None,
        shape: Shape::default(),
    };
    walk.block(root.bytenr, root.level, None)?;
    Ok(walk.shape)
}

impl Walk<'_> {
    /// Checks the block at `bytenr`. Each call goes one level down, so the
    /// recursion is at most [`MAX_LEVEL`] deep.
    fn block(&mut self, bytenr: u64, level: u8, parent: Option<(u64, Key)>) -> Result<()> {
        if !self.seen.insert(bytenr) {
            return Err(invalid("tree block used twice", bytenr));
        }
        self.shape.blocks = self.shape.blocks.saturating_add(1);
        if self.shape.blocks > self.most {
            return Err(limit("tree blocks", self.most));
        }
        let node = self.src.node(bytenr, level)?;
        node.check_layout()?;
        if node.bytenr()? != bytenr {
            return Err(invalid("tree block bytenr", bytenr));
        }
        if let Some((generation, first)) = parent {
            if node.generation()? != generation {
                return Err(invalid("tree block generation (parent disagrees)", bytenr));
            }
            if node.len() == 0 || node.key(0)? != first {
                return Err(other(
                    "a tree block's first key is not the one its parent records",
                ));
            }
        }
        self.contents(&node)
    }

    fn contents(&mut self, node: &Node) -> Result<()> {
        for i in 0..node.len() {
            if node.level == 0 {
                let key = node.key(i)?;
                if self.last.is_some_and(|last| last >= key) {
                    return Err(other("the keys of a tree do not increase"));
                }
                self.last = Some(key);
                self.shape.items = self.shape.items.saturating_add(1);
            } else {
                let below = node.level.saturating_sub(1);
                let expect = (node.child_generation(i)?, node.key(i)?);
                self.block(node.child(i)?, below, Some(expect))?;
            }
        }
        Ok(())
    }
}

/// Every tree block of every tree: address to (level, owner).
fn all_blocks(src: &dyn NodeSource, roots: &Roots) -> Result<BTreeMap<u64, (u8, u64)>> {
    fn down(
        src: &dyn NodeSource,
        out: &mut BTreeMap<u64, (u8, u64)>,
        at: u64,
        level: u8,
        tree: u64,
    ) -> Result<()> {
        let node = src.node(at, level)?;
        if node.owner()? != tree {
            return Err(invalid("tree block owner", at));
        }
        if out.insert(at, (level, tree)).is_some() {
            return Err(invalid("tree block used twice", at));
        }
        if node.level > 0 {
            for i in 0..node.len() {
                down(src, out, node.child(i)?, node.level.saturating_sub(1), tree)?;
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    for tree in roots.all() {
        down(src, &mut out, tree.root.bytenr, tree.root.level, tree.id)?;
    }
    Ok(out)
}

/// Checks that the extent tree, the block group items and the free space
/// tree describe exactly the space the trees use, as `src` shows the volume
/// (a committed volume, or a transaction not yet written).
///
/// - every tree block has one METADATA_ITEM with the right level, generation
///   and owner reference, and every METADATA_ITEM names a tree block;
/// - each block group's `used` is the sum of its extent items;
/// - each group's free ranges are the gaps between its extent items;
/// - `expect_used`, when given, is the superblock's `bytes_used`.
pub(crate) fn space(
    src: &dyn NodeSource,
    trees: &Trees,
    roots: &Roots,
    expect_used: Option<u64>,
) -> Result<()> {
    let blocks = all_blocks(src, roots)?;
    let node_size = u64::from(trees.superblock().node_size);
    let mut extents: Vec<(u64, u64)> = Vec::new();
    let mut seen_blocks = 0usize;
    let mut have = std::collections::BTreeSet::new();
    let mut cursor = tree::seek_ge(src, roots.get(EXTENT_TREE_ID)?.root, Key::new(0, 0, 0))?;
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item()?;
        match key.ty {
            METADATA_ITEM => {
                let (level, owner) = blocks
                    .get(&key.objectid)
                    .copied()
                    .ok_or_else(|| invalid("extent item for no tree block", key.objectid))?;
                let node = src.node(key.objectid, level)?;
                let ok = u64::from(level) == key.offset
                    && data.len() == 33
                    && le64(data, 0)? == 1
                    && le64(data, 8)? == node.generation()?
                    && le64(data, 16)? == space::FLAG_TREE_BLOCK
                    && u8_at(data, 24)? == space::TREE_BLOCK_REF
                    && le64(data, 25)? == owner;
                if !ok {
                    return Err(invalid("extent item of a tree block", key.objectid));
                }
                seen_blocks = seen_blocks.saturating_add(1);
                have.insert(key.objectid);
                extents.push((key.objectid, node_size));
            }
            EXTENT_ITEM => extents.push((key.objectid, key.offset)),
            _ => {}
        }
        if !c.next()? {
            break;
        }
    }
    if seen_blocks != blocks.len() {
        let missing = blocks
            .keys()
            .find(|b| !have.contains(b))
            .copied()
            .unwrap_or(0);
        return Err(invalid("tree block without an extent item", missing));
    }
    extents.sort_unstable();
    let space = Space::load_with(trees, src, roots)?;
    for g in space.groups_view() {
        let (start, end) = (g.start, g.start.saturating_add(g.len));
        let inside: Vec<(u64, u64)> = extents
            .iter()
            .copied()
            .filter(|&(s, _)| s >= start && s < end)
            .collect();
        let used: u64 = inside.iter().map(|e| e.1).sum();
        if used != g.used {
            return Err(invalid("block group used", start));
        }
        let mut free = BTreeMap::new();
        let mut at = start;
        for (s, l) in inside {
            if s < at || s.saturating_add(l) > end {
                return Err(invalid("extent item overlaps or leaves its group", s));
            }
            if s > at {
                free.insert(at, s.saturating_sub(at));
            }
            at = s.saturating_add(l);
        }
        if at < end {
            free.insert(at, end.saturating_sub(at));
        }
        if free != g.free {
            return Err(invalid("free space tree disagrees with the extents", start));
        }
    }
    if let Some(used) = expect_used
        && space.bytes_used() != used
    {
        return Err(invalid("superblock bytes_used", used));
    }
    Ok(())
}
