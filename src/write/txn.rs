// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One transaction's changes to the trees, by copy on write.
//!
//! A tree block of the committed volume is never changed. The first edit that
//! reaches it copies it to a new address, points its parent (copied the same
//! way, up to the root) at the copy with this transaction's generation, and
//! edits the copy in memory from then on. [`Txn::write_out`] writes every new
//! block, both copies of a DUP chunk, to addresses the committed superblock
//! does not reach, so the volume is unchanged until a new superblock is
//! written.
//!
//! Space is not decided here. New addresses come from an [`Allocator`], and
//! every block taken or given up is recorded as an [`Event`] for the caller
//! to apply to the extent tree, which itself changes through this
//! transaction.
//!
//! An edit that fails part way leaves blocks half changed, so the whole
//! transaction is then refused: nothing more can be edited or written, and
//! the volume stays as it was committed.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use super::super::chunk::{ChunkMap, Copies, TYPE_METADATA, TYPE_SYSTEM};
use super::super::sb::{SB_OFFSETS, TreeRoot};
use super::super::tree::{self, Cursor, ITEM, Key, MAX_LEVEL, Node, NodeSource, Trees};
use super::super::{invalid, limit, other};
use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockTarget;

/// The id of the chunk tree, whose blocks live in SYSTEM chunks.
pub(crate) const CHUNK_TREE_ID: u64 = 3;
/// The bytes kept free around each superblock copy.
const SUPER_STRIPE: u64 = 64 << 10;

/// A tree being changed: its id (the owner of the blocks written for it) and
/// where it starts now.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tree {
    pub id: u64,
    pub root: TreeRoot,
}

/// A tree block as its header described it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockRef {
    pub bytenr: u64,
    pub level: u8,
    pub generation: u64,
    pub owner: u64,
    pub flags: u64,
}

impl BlockRef {
    fn of(node: &Node) -> Result<Self> {
        Ok(Self {
            bytenr: node.bytenr()?,
            level: node.level,
            generation: node.generation()?,
            owner: node.owner()?,
            flags: node.flags()?,
        })
    }
}

/// What became of the block a copy replaced, once its references are
/// accounted ([`super::share`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fate {
    /// Not looked at: the extent item of the old block is still to be removed.
    Pending,
    /// No reference left: the extent item is gone and the space is free.
    Freed,
    /// Another tree still uses the block.
    Kept,
}

/// A change in which blocks the trees use, in the order it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    /// A new block of tree `tree` that replaces nothing (a split, a new
    /// root).
    Added { bytenr: u64, level: u8, tree: u64 },
    /// Tree `tree` now uses `new` where it used the committed block `old`.
    /// Whether `old` is free afterwards depends on its other references.
    Replaced {
        old: BlockRef,
        new: u64,
        tree: u64,
        fate: Fate,
    },
    /// Tree `tree` no longer uses `block` (emptied, merged away, or a root
    /// that had one child). A block of this transaction's generation was
    /// never committed.
    Dropped { block: BlockRef, tree: u64 },
}

/// A chunk the allocator made during the transaction: its logical start and
/// the chunk item (the value of its key in the chunk tree). The transaction
/// must be able to map addresses in it before the chunk tree says so.
#[derive(Debug, Clone)]
pub(crate) struct NewChunk {
    pub logical: u64,
    pub item: Vec<u8>,
}

/// Where new tree blocks go.
pub(crate) trait Allocator {
    /// The chunks made since the last call.
    fn take_new_chunks(&mut self) -> Vec<NewChunk> {
        Vec::new()
    }

    /// The logical address, a multiple of the node size, of a free block for
    /// tree `tree`: in a SYSTEM chunk for the chunk tree, a METADATA chunk
    /// for every other. Never a block the committed volume uses, including
    /// one this transaction gave up; a block taken and given up within the
    /// transaction may be handed out again.
    fn tree_block(&mut self, tree: u64) -> Result<u64>;
}

/// One step of a path from a root: a block of this transaction and the entry
/// in it.
#[derive(Debug, Clone, Copy)]
struct Step {
    bytenr: u64,
    slot: usize,
}

#[derive(Clone)]
pub(crate) struct Txn<A> {
    trees: Arc<Trees>,
    generation: u64,
    /// The blocks written in this transaction, by logical address.
    dirty: BTreeMap<u64, Arc<Node>>,
    /// Committed blocks this transaction copied away: never handed out again
    /// before it commits.
    retired: HashSet<u64>,
    events: Vec<Event>,
    /// Chunks the allocator made in this transaction.
    added: ChunkMap,
    /// An edit failed part way: nothing of this transaction may be written.
    broken: bool,
    pub alloc: A,
}

impl<A: Allocator> NodeSource for Txn<A> {
    fn node(&self, bytenr: u64, level: u8) -> Result<Arc<Node>> {
        match self.dirty.get(&bytenr) {
            Some(node) if node.level == level => Ok(Arc::clone(node)),
            Some(node) => Err(invalid("tree block level", u64::from(node.level))),
            None => self.trees.read_node(bytenr, level),
        }
    }
}

impl<A: Allocator> Txn<A> {
    /// A transaction on the volume of `trees`, which must be one whose chunks
    /// can be written.
    pub fn new(trees: Arc<Trees>, alloc: A) -> Result<Self> {
        trees.chunks().check_writable(trees.device_len())?;
        let generation = trees
            .superblock()
            .generation
            .checked_add(1)
            .ok_or_else(|| other("the generation overflows"))?;
        Ok(Self {
            trees,
            generation,
            dirty: BTreeMap::new(),
            retired: HashSet::new(),
            events: Vec::new(),
            added: ChunkMap::default(),
            broken: false,
            alloc,
        })
    }

    /// Where a write of `len` bytes at `logical` goes: in a chunk made in
    /// this transaction, or one of the volume.
    pub fn copies(&self, logical: u64, len: u64) -> Result<Copies> {
        match self.added.copies(logical, len) {
            Ok(copies) => Ok(copies),
            Err(_) => self.trees.chunks().copies(logical, len),
        }
    }

    /// Maps the chunks the allocator made since the last call.
    pub(super) fn adopt_chunks(&mut self) -> Result<()> {
        let devid = self.trees.superblock().devid;
        for chunk in self.alloc.take_new_chunks() {
            self.added.add(chunk.logical, &chunk.item, devid)?;
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn trees(&self) -> &Arc<Trees> {
        &self.trees
    }

    /// How many blocks wait to be written.
    pub fn dirty_blocks(&self) -> usize {
        self.dirty.len()
    }

    /// The changes in block use since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// A cursor on the first item of `tree` at or after `key`, as the tree is
    /// now.
    pub fn seek_ge(&self, tree: &Tree, key: Key) -> Result<Option<Cursor<'_>>> {
        tree::seek_ge(self, tree.root, key)
    }

    /// A cursor on the last item of `tree` at or before `key`.
    pub fn seek_le(&self, tree: &Tree, key: Key) -> Result<Option<Cursor<'_>>> {
        tree::seek_le(self, tree.root, key)
    }

    /// The data of the item with `key`.
    pub fn get(&self, tree: &Tree, key: Key) -> Result<Option<Vec<u8>>> {
        match tree::find(self, tree.root, key)? {
            Some(c) => Ok(Some(c.item()?.1.to_vec())),
            None => Ok(None),
        }
    }

    fn usable(&self) -> Result<()> {
        if self.broken {
            return Err(other("an earlier edit of this transaction failed"));
        }
        Ok(())
    }

    /// Runs an edit; if it fails, the transaction is not usable any more.
    fn edit<T>(&mut self, change: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.usable()?;
        let done = change(self);
        self.broken = done.is_err();
        done
    }

    fn contains(&self, tree: &Tree, key: Key) -> Result<bool> {
        Ok(tree::find(self, tree.root, key)?.is_some())
    }

    fn dirty(&self, bytenr: u64) -> Result<&Arc<Node>> {
        self.dirty
            .get(&bytenr)
            .ok_or_else(|| other("a block on the write path is not part of the transaction"))
    }

    fn dirty_mut(&mut self, bytenr: u64) -> Result<&mut Node> {
        self.dirty
            .get_mut(&bytenr)
            .map(Arc::make_mut)
            .ok_or_else(|| other("a block on the write path is not part of the transaction"))
    }

    /// A new address for a block of tree `tree`, checked against everything
    /// this layer can see.
    fn new_address(&mut self, tree: u64) -> Result<u64> {
        let at = self.alloc.tree_block(tree)?;
        self.adopt_chunks()?;
        let size = u64::from(self.trees.superblock().node_size);
        if at == 0 || at.checked_rem(size) != Some(0) {
            return Err(invalid("new tree block address", at));
        }
        if self.dirty.contains_key(&at) || self.retired.contains(&at) {
            return Err(invalid("new tree block address (in use)", at));
        }
        let copies = self.copies(at, size)?;
        let wanted = if tree == CHUNK_TREE_ID {
            TYPE_SYSTEM
        } else {
            TYPE_METADATA
        };
        if copies.flags & wanted == 0 {
            return Err(invalid("new tree block address (wrong chunk type)", at));
        }
        for physical in copies.at.into_iter().flatten() {
            let end = physical.saturating_add(size);
            for sb in SB_OFFSETS {
                if physical < sb.saturating_add(SUPER_STRIPE) && end > sb {
                    return Err(invalid("new tree block address (over a superblock)", at));
                }
            }
        }
        Ok(at)
    }

    /// The block of this transaction that stands for `bytenr`, a block of
    /// tree `tree` at `level`: itself if already new, else a fresh copy.
    /// `expect` is the generation and first key its parent records.
    fn copy(
        &mut self,
        tree: u64,
        bytenr: u64,
        level: u8,
        expect: Option<(u64, Key)>,
    ) -> Result<u64> {
        if let Some(node) = self.dirty.get(&bytenr) {
            if node.level != level {
                return Err(invalid("tree block level", u64::from(node.level)));
            }
            if expect.is_some_and(|(generation, _)| generation != self.generation) {
                return Err(invalid("a pointer to a new block (generation)", bytenr));
            }
            return Ok(bytenr);
        }
        let node = self.trees.read_node(bytenr, level)?;
        node.check_layout()?;
        let written = node.generation()?;
        if written > self.trees.superblock().generation {
            return Err(invalid("tree block generation (from the future)", written));
        }
        if let Some((generation, first)) = expect {
            if written != generation {
                return Err(invalid("tree block generation (parent disagrees)", written));
            }
            if node.len() == 0 || node.key(0)? != first {
                return Err(other(
                    "a tree block's first key is not the one its parent records",
                ));
            }
        }
        let old = BlockRef::of(&node)?;
        // Retired before asking, so the copy cannot land on its original.
        self.retired.insert(bytenr);
        let new = self.new_address(tree)?;
        let mut copy = Node::clone(&node);
        copy.move_to(new, self.generation, tree)?;
        self.dirty.insert(new, Arc::new(copy));
        self.events.push(Event::Replaced {
            old,
            new,
            tree,
            fate: Fate::Pending,
        });
        Ok(new)
    }

    /// A new empty block of tree `tree` at `level`, like the block at `like`.
    /// The caller fills it and puts it into `dirty`.
    fn empty_block(&mut self, tree: u64, level: u8, like: u64) -> Result<(u64, Node)> {
        let at = self.new_address(tree)?;
        let mut node = Node::empty_like(self.dirty(like)?.as_ref(), level)?;
        node.move_to(at, self.generation, tree)?;
        self.events.push(Event::Added {
            bytenr: at,
            level,
            tree,
        });
        Ok((at, node))
    }

    /// Gives up the block of this transaction at `bytenr`.
    fn drop_block(&mut self, tree: u64, bytenr: u64) -> Result<()> {
        let node = self
            .dirty
            .remove(&bytenr)
            .ok_or_else(|| other("a block on the write path is not part of the transaction"))?;
        self.events.push(Event::Dropped {
            block: BlockRef::of(&node)?,
            tree,
        });
        Ok(())
    }

    /// Copies the path from the root of `tree` down to the block at `stop`
    /// levels above the leaves where `key` belongs. The last step's slot is
    /// the first entry at or after `key`; the others', the child followed.
    fn path(&mut self, tree: &mut Tree, key: Key, stop: u8) -> Result<Vec<Step>> {
        if tree.root.level < stop || tree.root.level > MAX_LEVEL {
            return Err(invalid("tree level", u64::from(tree.root.level)));
        }
        let mut at = self.copy(tree.id, tree.root.bytenr, tree.root.level, None)?;
        tree.root.bytenr = at;
        let mut level = tree.root.level;
        let mut path = Vec::with_capacity(usize::from(level).saturating_add(1));
        while level > stop {
            let node = self.dirty(at)?;
            // The last child whose first key is at most `key`.
            let slot = node.search(&key, true)?.saturating_sub(1);
            let child = node.child(slot)?;
            let expect = (node.child_generation(slot)?, node.key(slot)?);
            let below = level.saturating_sub(1);
            let new = self.copy(tree.id, child, below, Some(expect))?;
            if new != child {
                let generation = self.generation;
                self.dirty_mut(at)?.set_child(slot, new, generation)?;
            }
            path.push(Step { bytenr: at, slot });
            at = new;
            level = below;
        }
        let slot = self.dirty(at)?.search(&key, false)?;
        path.push(Step { bytenr: at, slot });
        Ok(path)
    }

    /// Records the first key of the last block of `path` in its parent, and
    /// on up while that changes a parent's first key.
    fn fix_keys(&mut self, path: &[Step]) -> Result<()> {
        let mut below = path.iter().rev();
        let Some(mut child) = below.next() else {
            return Ok(());
        };
        for parent in below {
            let first = self.dirty(child.bytenr)?.key(0)?;
            self.dirty_mut(parent.bytenr)?.set_key(parent.slot, first)?;
            if parent.slot != 0 {
                break;
            }
            child = parent;
        }
        Ok(())
    }

    fn check_item_len(&self, data: &[u8]) -> Result<()> {
        let node_size = usize::try_from(self.trees.superblock().node_size).unwrap_or(0);
        let most = node_size.saturating_sub(tree::HEADER).saturating_sub(ITEM);
        if data.len() > most {
            return Err(limit("item length", u64::try_from(most).unwrap_or(0)));
        }
        Ok(())
    }

    /// Adds an item. A tree holds one item per key.
    pub fn insert(&mut self, tree: &mut Tree, key: Key, data: &[u8]) -> Result<()> {
        self.usable()?;
        self.check_item_len(data)?;
        if self.contains(tree, key)? {
            return Err(other("the tree already holds this key"));
        }
        self.edit(|txn| {
            let path = txn.path(tree, key, 0)?;
            txn.put_at(tree, &path, key, data)
        })
    }

    /// Puts the item into the leaf at the end of `path`, splitting it if it
    /// does not fit.
    fn put_at(&mut self, tree: &mut Tree, path: &[Step], key: Key, data: &[u8]) -> Result<()> {
        let step = *path.last().ok_or_else(|| other("an empty tree path"))?;
        let need = ITEM.saturating_add(data.len());
        if need <= self.dirty(step.bytenr)?.free_space()? {
            self.dirty_mut(step.bytenr)?
                .insert_item(step.slot, key, data)?;
            if step.slot == 0 {
                self.fix_keys(path)?;
            }
            return Ok(());
        }
        self.split_leaf(tree, path, key, data)
    }

    /// Moves the items of the leaf at `from` from `first` on into `to`.
    fn move_items(&mut self, from: u64, first: usize, to: &mut Node) -> Result<()> {
        let source = Arc::clone(self.dirty(from)?);
        for i in first..source.len() {
            let (key, data) = source.item(i)?;
            to.insert_item(to.len(), key, data)?;
        }
        let count = source.len().saturating_sub(first);
        drop(source);
        self.dirty_mut(from)?.remove_items(first, count)
    }

    /// Splits a leaf that has no room for a new item at the end of `path`:
    /// into two where two hold everything, into three when the new item is
    /// too large to share either half, and into the old leaf and a new one
    /// for the item alone when it goes at the end (so keys added in order
    /// leave full leaves behind them).
    fn split_leaf(&mut self, tree: &mut Tree, path: &[Step], key: Key, data: &[u8]) -> Result<()> {
        let step = *path.last().ok_or_else(|| other("an empty tree path"))?;
        let (leaf, slot) = (step.bytenr, step.slot);
        let node = Arc::clone(self.dirty(leaf)?);
        let n = node.len();
        let room = node.body();
        let new_size = ITEM.saturating_add(data.len());
        let mut sizes = Vec::with_capacity(n.saturating_add(1));
        for i in 0..n {
            sizes.push(ITEM.saturating_add(node.item_size(i)?));
        }
        sizes.insert(slot.min(sizes.len()), new_size);
        drop(node);
        let total: usize = sizes.iter().sum();
        // Where to cut the items, the new one included, into two halves that
        // fit and are as even as they can be.
        let mut cut: Option<(usize, usize)> = None;
        let mut left = 0usize;
        for (k, size) in sizes.iter().enumerate().take(n) {
            left = left.saturating_add(*size);
            let right = total.saturating_sub(left);
            if left <= room && right <= room {
                let worst = left.max(right);
                if cut.is_none_or(|(_, best)| worst < best) {
                    cut = Some((k.saturating_add(1), worst));
                }
            }
        }
        let mut pieces = Vec::with_capacity(2);
        if slot == n {
            let (at, mut right) = self.empty_block(tree.id, 0, leaf)?;
            right.insert_item(0, key, data)?;
            pieces.push((at, right));
        } else if let Some((cut, _)) = cut {
            let (at, mut right) = self.empty_block(tree.id, 0, leaf)?;
            if slot < cut {
                self.move_items(leaf, cut.saturating_sub(1), &mut right)?;
                self.dirty_mut(leaf)?.insert_item(slot, key, data)?;
            } else {
                self.move_items(leaf, cut, &mut right)?;
                right.insert_item(slot.saturating_sub(cut), key, data)?;
            }
            pieces.push((at, right));
        } else if slot == 0 {
            // The new item alone stays in this leaf; everything else moves.
            let (at, mut right) = self.empty_block(tree.id, 0, leaf)?;
            self.move_items(leaf, 0, &mut right)?;
            self.dirty_mut(leaf)?.insert_item(0, key, data)?;
            pieces.push((at, right));
        } else {
            let (at, mut right) = self.empty_block(tree.id, 0, leaf)?;
            self.move_items(leaf, slot, &mut right)?;
            let (middle_at, mut middle) = self.empty_block(tree.id, 0, leaf)?;
            middle.insert_item(0, key, data)?;
            pieces.push((middle_at, middle));
            pieces.push((at, right));
        }
        self.fix_keys(path)?;
        for (at, node) in pieces {
            let first = node.key(0)?;
            self.dirty.insert(at, Arc::new(node));
            self.link(tree, 0, first, at)?;
        }
        Ok(())
    }

    /// Adds a pointer to the new block `child` at `level`, whose first key is
    /// `first`, right after its left neighbour; splits parents, and grows a
    /// new root, as needed.
    fn link(&mut self, tree: &mut Tree, level: u8, first: Key, child: u64) -> Result<()> {
        let above = level.saturating_add(1);
        if above > MAX_LEVEL {
            return Err(limit("tree depth", u64::from(MAX_LEVEL)));
        }
        let generation = self.generation;
        if tree.root.level == level {
            let old = tree.root.bytenr;
            let old_first = self.dirty(old)?.key(0)?;
            let (at, mut root) = self.empty_block(tree.id, above, old)?;
            root.insert_child(0, old_first, old, generation)?;
            root.insert_child(1, first, child, generation)?;
            self.dirty.insert(at, Arc::new(root));
            tree.root = TreeRoot {
                bytenr: at,
                level: above,
            };
            return Ok(());
        }
        // A parent that is full splits once and then has room.
        for _ in 0..2 {
            let path = self.path(tree, first, above)?;
            let step = *path.last().ok_or_else(|| other("an empty tree path"))?;
            let node = self.dirty(step.bytenr)?;
            if node.len() < node.ptr_capacity() {
                self.dirty_mut(step.bytenr)?
                    .insert_child(step.slot, first, child, generation)?;
                if step.slot == 0 {
                    self.fix_keys(&path)?;
                }
                return Ok(());
            }
            self.split_node(tree, step.bytenr)?;
        }
        Err(other("a split parent block has no room"))
    }

    /// Moves the upper half of a full internal block into a new block beside
    /// it.
    fn split_node(&mut self, tree: &mut Tree, bytenr: u64) -> Result<()> {
        let node = Arc::clone(self.dirty(bytenr)?);
        let (n, level) = (node.len(), node.level);
        let half = n / 2;
        if half == 0 {
            return Err(other("an internal tree block is too small to split"));
        }
        let (at, mut right) = self.empty_block(tree.id, level, bytenr)?;
        for i in half..n {
            right.insert_child(
                right.len(),
                node.key(i)?,
                node.child(i)?,
                node.child_generation(i)?,
            )?;
        }
        drop(node);
        self.dirty_mut(bytenr)?
            .remove_children(half, n.saturating_sub(half))?;
        let first = right.key(0)?;
        self.dirty.insert(at, Arc::new(right));
        self.link(tree, level, first, at)
    }

    /// Replaces the data of the item with `key`, whatever its new length.
    /// `false` when the tree has no such item.
    pub fn update(&mut self, tree: &mut Tree, key: Key, data: &[u8]) -> Result<bool> {
        self.usable()?;
        self.check_item_len(data)?;
        if !self.contains(tree, key)? {
            return Ok(false);
        }
        self.edit(|txn| txn.replace(tree, key, data))?;
        Ok(true)
    }

    fn replace(&mut self, tree: &mut Tree, key: Key, data: &[u8]) -> Result<()> {
        let path = self.path(tree, key, 0)?;
        let step = *path.last().ok_or_else(|| other("an empty tree path"))?;
        let node = self.dirty(step.bytenr)?;
        let (old, free) = (node.item_size(step.slot)?, node.free_space()?);
        if data.len().saturating_sub(old) <= free {
            let leaf = self.dirty_mut(step.bytenr)?;
            leaf.resize_item(step.slot, data.len())?;
            leaf.item_mut(step.slot)?.copy_from_slice(data);
            return Ok(());
        }
        self.dirty_mut(step.bytenr)?.remove_items(step.slot, 1)?;
        self.put_at(tree, &path, key, data)
    }

    /// Removes the item with `key`. `false` when the tree has no such item.
    pub fn delete(&mut self, tree: &mut Tree, key: Key) -> Result<bool> {
        self.usable()?;
        if !self.contains(tree, key)? {
            return Ok(false);
        }
        self.edit(|txn| txn.remove(tree, key))?;
        Ok(true)
    }

    fn remove(&mut self, tree: &mut Tree, key: Key) -> Result<()> {
        let mut path = self.path(tree, key, 0)?;
        let step = *path.last().ok_or_else(|| other("an empty tree path"))?;
        self.dirty_mut(step.bytenr)?.remove_items(step.slot, 1)?;
        // From the leaf up: remove empty blocks, join underfull ones with a
        // neighbour, and keep the parents' keys.
        while let Some(step) = path.last().copied() {
            let Some(parent) = path.iter().rev().nth(1).copied() else {
                break;
            };
            let node = self.dirty(step.bytenr)?;
            if node.len() == 0 {
                self.dirty_mut(parent.bytenr)?
                    .remove_children(parent.slot, 1)?;
                self.drop_block(tree.id, step.bytenr)?;
                path.pop();
                if parent.slot == 0 && self.dirty(parent.bytenr)?.len() > 0 {
                    self.fix_keys(&path)?;
                }
                continue;
            }
            let underfull = if node.level == 0 {
                node.body().saturating_sub(node.free_space()?) < node.body() / 4
            } else {
                node.len() < node.ptr_capacity() / 4
            };
            // The removal may have taken the block's first entry.
            self.fix_keys(&path)?;
            if !underfull || !self.join(tree.id, parent, step.bytenr)? {
                break;
            }
            path.pop();
        }
        self.shorten(tree)
    }

    /// Joins the block `bytenr`, child `parent.slot` of `parent`, with the
    /// neighbour on its left or right, if the two fit in one block.
    fn join(&mut self, tree: u64, parent: Step, bytenr: u64) -> Result<bool> {
        let above = Arc::clone(self.dirty(parent.bytenr)?);
        let here = Arc::clone(self.dirty(bytenr)?);
        let level = here.level;
        let left = parent.slot.checked_sub(1);
        let right = Some(parent.slot.saturating_add(1)).filter(|&s| s < above.len());
        for other_slot in [left, right].into_iter().flatten() {
            let address = above.child(other_slot)?;
            let neighbour = self.node(address, level)?;
            let fits = if level == 0 {
                let used =
                    |n: &Node| -> Result<usize> { Ok(n.body().saturating_sub(n.free_space()?)) };
                used(&here)?.saturating_add(used(&neighbour)?) <= here.body()
            } else {
                here.len().saturating_add(neighbour.len()) <= here.ptr_capacity()
            };
            if !fits {
                continue;
            }
            drop(neighbour);
            let expect = (above.child_generation(other_slot)?, above.key(other_slot)?);
            let copy = self.copy(tree, address, level, Some(expect))?;
            if copy != address {
                let generation = self.generation;
                self.dirty_mut(parent.bytenr)?
                    .set_child(other_slot, copy, generation)?;
            }
            let (keep, gone, gone_slot) = if other_slot < parent.slot {
                (copy, bytenr, parent.slot)
            } else {
                (bytenr, copy, other_slot)
            };
            drop(here);
            drop(above);
            self.append(keep, gone)?;
            self.dirty_mut(parent.bytenr)?
                .remove_children(gone_slot, 1)?;
            self.drop_block(tree, gone)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Adds every entry of the block `from` to the end of the block `to`.
    fn append(&mut self, to: u64, from: u64) -> Result<()> {
        let source = Arc::clone(self.dirty(from)?);
        let target = self.dirty_mut(to)?;
        for i in 0..source.len() {
            if source.level == 0 {
                let (key, data) = source.item(i)?;
                target.insert_item(target.len(), key, data)?;
            } else {
                target.insert_child(
                    target.len(),
                    source.key(i)?,
                    source.child(i)?,
                    source.child_generation(i)?,
                )?;
            }
        }
        Ok(())
    }

    /// While the root has a single child, that child becomes the root; a
    /// root with none becomes an empty leaf.
    fn shorten(&mut self, tree: &mut Tree) -> Result<()> {
        while tree.root.level > 0 {
            let root = self.dirty(tree.root.bytenr)?;
            match root.len() {
                0 => {
                    self.dirty_mut(tree.root.bytenr)?.clear_to_leaf()?;
                    tree.root.level = 0;
                }
                1 => {
                    let child = root.child(0)?;
                    let expect = (root.child_generation(0)?, root.key(0)?);
                    let level = tree.root.level.saturating_sub(1);
                    let new = self.copy(tree.id, child, level, Some(expect))?;
                    self.drop_block(tree.id, tree.root.bytenr)?;
                    tree.root = TreeRoot { bytenr: new, level };
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// Writes every block of the transaction, with its checksum, to every
    /// copy its chunk keeps. Nothing the committed superblock reaches is
    /// touched; the caller flushes and then writes the superblock.
    pub fn write_out(&mut self, target: &dyn BlockTarget) -> Result<()> {
        self.usable()?;
        let csum = self.trees.superblock().csum;
        let size = u64::from(self.trees.superblock().node_size);
        for (&bytenr, node) in &mut self.dirty {
            let copies = if let Ok(c) = self.added.copies(bytenr, size) {
                c
            } else {
                self.trees.chunks().copies(bytenr, size)?
            };
            let node = Arc::make_mut(node);
            csum.stamp(&mut node.buf);
            // A block read at this address earlier is about to be replaced.
            self.trees.forget(bytenr);
            for physical in copies.at.into_iter().flatten() {
                target.write_at(physical, &node.buf)?;
            }
        }
        Ok(())
    }
}
