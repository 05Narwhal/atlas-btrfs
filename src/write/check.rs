// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The structural check of one tree: what `btrfs check` holds against a
//! block beyond what reading it needs. Reading already verifies each block's
//! checksum, volume id, address and key order.

use std::collections::HashSet;

use super::super::sb::TreeRoot;
use super::super::tree::{Key, MAX_LEVEL, Node, NodeSource};
use super::super::{invalid, limit, other};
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
