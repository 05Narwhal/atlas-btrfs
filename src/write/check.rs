// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
    ) -> Result<()> {
        let node = src.node(at, level)?;
        let owner = node.owner()?;
        // A block shared by snapshots is reached from several trees.
        if let Some(&(was, by)) = out.get(&at) {
            if was != level || by != owner {
                return Err(invalid("tree block used twice", at));
            }
            return Ok(());
        }
        out.insert(at, (level, owner));
        if node.level > 0 {
            for i in 0..node.len() {
                down(src, out, node.child(i)?, node.level.saturating_sub(1))?;
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    for tree in roots.all() {
        down(src, &mut out, tree.root.bytenr, tree.root.level)?;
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
    space_with(src, trees, roots, expect_used, true)
}

/// As [`space`]; with `files` false the data extents are not held to the
/// file extent items (a test that adds references no file names).
pub(crate) fn space_with(
    src: &dyn NodeSource,
    trees: &Trees,
    roots: &Roots,
    expect_used: Option<u64>,
    files: bool,
) -> Result<()> {
    backrefs(src, roots, files)?;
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
                let _ = owner;
                // The references are judged by `backrefs`.
                let ok = u64::from(level) == key.offset
                    && le64(data, 8)? == node.generation()?
                    && le64(data, 16)? & space::FLAG_TREE_BLOCK != 0;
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

/// Checks every back-reference of every extent against the trees: walking
/// each tree from its root item, a block's pointers to its children (and a
/// leaf's file extent items) are references of the kind the block's own
/// extent flags say, `SHARED_*` by the block when it has `FULL_BACKREF`, else
/// by its owner. What this expects is what the extent items must list, inline
/// and as items of their own, and nothing else.
pub(crate) fn backrefs(src: &dyn NodeSource, roots: &Roots, files: bool) -> Result<()> {
    use super::refs::{
        EXTENT_DATA_REF, EXTENT_ITEM, Extent, FLAG_FULL_BACKREF, METADATA_ITEM, Ref,
        SHARED_BLOCK_REF, SHARED_DATA_REF, TREE_BLOCK_REF,
    };
    type Refs = BTreeMap<String, u32>;
    fn name(r: Ref) -> String {
        format!("{r:?}")
    }
    fn add(map: &mut BTreeMap<(u64, u8, u64), Refs>, key: (u64, u8, u64), r: Ref, n: u32) {
        let slot = map.entry(key).or_default().entry(name(r)).or_insert(0);
        *slot = slot.saturating_add(n);
    }
    // What the extent tree lists.
    let mut have: BTreeMap<(u64, u8, u64), Refs> = BTreeMap::new();
    let mut full: HashSet<u64> = HashSet::new();
    let mut totals: BTreeMap<(u64, u8, u64), u64> = BTreeMap::new();
    let mut at: Option<(u64, u8, u64)> = None;
    let mut cursor = tree::seek_ge(src, roots.get(EXTENT_TREE_ID)?.root, Key::new(0, 0, 0))?;
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item()?;
        match key.ty {
            EXTENT_ITEM | METADATA_ITEM => {
                let item = Extent::parse(data)?;
                let id = (key.objectid, key.ty, key.offset);
                at = Some(id);
                if key.ty == METADATA_ITEM && item.flags & FLAG_FULL_BACKREF != 0 {
                    full.insert(key.objectid);
                }
                have.entry(id).or_default();
                for (r, n) in &item.inline {
                    add(&mut have, id, *r, *n);
                }
                // The keyed references follow and are added as they come.
                totals.insert(id, item.refs);
            }
            TREE_BLOCK_REF | SHARED_BLOCK_REF | EXTENT_DATA_REF | SHARED_DATA_REF => {
                let id = at.filter(|a| a.0 == key.objectid).ok_or_else(|| {
                    invalid("a reference item without its extent item", key.objectid)
                })?;
                let (r, n) = match key.ty {
                    TREE_BLOCK_REF => (Ref::Tree(key.offset), 1),
                    SHARED_BLOCK_REF => (Ref::SharedBlock(key.offset), 1),
                    SHARED_DATA_REF => (
                        Ref::SharedData(key.offset),
                        super::super::bytes::le32(data, 0)?,
                    ),
                    _ => (
                        Ref::Data(super::dataref::DataRef {
                            root: le64(data, 0)?,
                            ino: le64(data, 8)?,
                            offset: le64(data, 16)?,
                        }),
                        super::super::bytes::le32(data, 24)?,
                    ),
                };
                add(&mut have, id, r, n);
            }
            _ => {}
        }
        if !c.next()? {
            break;
        }
    }
    // What the trees say.
    let mut want: BTreeMap<(u64, u8, u64), Refs> = BTreeMap::new();
    let mut seen: HashSet<u64> = HashSet::new();
    fn walk(
        src: &dyn NodeSource,
        full: &HashSet<u64>,
        want: &mut BTreeMap<(u64, u8, u64), Refs>,
        seen: &mut HashSet<u64>,
        bytenr: u64,
        level: u8,
    ) -> Result<()> {
        if !seen.insert(bytenr) {
            return Ok(());
        }
        let node = src.node(bytenr, level)?;
        let owner = node.owner()?;
        let by = full.contains(&bytenr);
        for i in 0..node.len() {
            if node.level > 0 {
                let child = node.child(i)?;
                let below = node.level.saturating_sub(1);
                let r = if by {
                    Ref::SharedBlock(bytenr)
                } else {
                    Ref::Tree(owner)
                };
                add(want, (child, METADATA_ITEM, u64::from(below)), r, 1);
                walk(src, full, want, seen, child, below)?;
            } else {
                let (key, item) = node.item(i)?;
                if key.ty != tree::EXTENT_DATA || item.len() < 53 || u8_at(item, 20)? == 0 {
                    continue;
                }
                let (disk, len, inside) = (le64(item, 21)?, le64(item, 29)?, le64(item, 37)?);
                if disk == 0 {
                    continue;
                }
                let r = if by {
                    Ref::SharedData(bytenr)
                } else {
                    Ref::Data(super::dataref::DataRef {
                        root: owner,
                        ino: key.objectid,
                        offset: key.offset.wrapping_sub(inside),
                    })
                };
                add(want, (disk, EXTENT_ITEM, len), r, 1);
            }
        }
        Ok(())
    }
    for t in roots.all() {
        add(
            &mut want,
            (t.root.bytenr, METADATA_ITEM, u64::from(t.root.level)),
            Ref::Tree(t.id),
            1,
        );
        walk(
            src,
            &full,
            &mut want,
            &mut seen,
            t.root.bytenr,
            t.root.level,
        )?;
    }
    for (id, refs) in &have {
        let listed: u64 = refs.values().map(|&n| u64::from(n)).sum();
        if totals.get(id) != Some(&listed) {
            return Err(invalid("an extent item's reference count", id.0));
        }
    }
    for (id, refs) in &have {
        if !files && id.1 == EXTENT_ITEM {
            continue;
        }
        if want.get(id) != Some(refs) {
            return Err(invalid("back-references of an extent", id.0));
        }
    }
    for id in want.keys() {
        if !have.contains_key(id) {
            return Err(invalid("an extent used and not recorded", id.0));
        }
    }
    Ok(())
}
