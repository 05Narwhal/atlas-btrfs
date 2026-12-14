// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One transaction on a volume: the trees being changed, the allocator, and
//! the commit. A [`Tx`] can be cloned, which is the savepoint a failed
//! operation goes back to when other operations of a batch are pending in the
//! same transaction. Nothing a transaction does reaches the committed volume
//! before [`Tx::commit`]; the only early writes are file data into space the
//! committed volume does not use.

use std::sync::Arc;

use super::super::other;
use super::super::sb::Superblock;
use super::super::tree::{Key, Trees};
use super::commit::{Commit, RawSuper};
use super::roots::{ROOT_TREE_ID, Roots};
use super::share::{copy_of_shared, shareable};
use super::space::{Space, settle};
use super::txn::{CHUNK_TREE_ID, Event, Fate, Txn};
use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::BlockTarget;

#[derive(Clone)]
pub(crate) struct Tx {
    pub txn: Txn<Space>,
    pub roots: Roots,
    /// Incompat bits the superblock must carry after this transaction (the
    /// first zstd or LZO data or attribute); never cleared.
    pub incompat: u64,
}

impl Tx {
    pub fn begin(trees: Arc<Trees>) -> Result<Self> {
        let roots = Roots::load(&trees)?;
        let space = Space::load(&trees, &roots)?;
        let txn = Txn::new(trees, space)?;
        Ok(Self {
            txn,
            roots,
            incompat: 0,
        })
    }

    pub fn get(&self, tree: u64, key: Key) -> Result<Option<Vec<u8>>> {
        self.txn.get(&self.roots.get(tree)?, key)
    }

    /// The items of `tree` from `from` on, in key order, for as long as
    /// `keep` says. Copies, so the tree can be changed afterwards.
    pub fn items(
        &self,
        tree: u64,
        from: Key,
        mut keep: impl FnMut(Key) -> bool,
    ) -> Result<Vec<(Key, Vec<u8>)>> {
        let root = self.roots.get(tree)?;
        let mut out = Vec::new();
        let mut cursor = self.txn.seek_ge(&root, from)?;
        while let Some(c) = cursor.as_mut() {
            let (key, data) = c.item()?;
            if !keep(key) {
                break;
            }
            out.push((key, data.to_vec()));
            if !c.next()? {
                break;
            }
        }
        Ok(out)
    }

    /// The last item of `tree` at or before `key`.
    pub fn at_or_before(&self, tree: u64, key: Key) -> Result<Option<(Key, Vec<u8>)>> {
        let root = self.roots.get(tree)?;
        match self.txn.seek_le(&root, key)? {
            Some(c) => {
                let (key, data) = c.item()?;
                Ok(Some((key, data.to_vec())))
            }
            None => Ok(None),
        }
    }

    /// Accounts the blocks the edits since the last call copied, before the
    /// operation goes on to drop or add references of its own: a copy of a
    /// shared leaf gives its data extents references that keep them alive.
    fn settle_shares(&mut self) -> Result<()> {
        loop {
            let events = self.txn.take_events();
            if events.is_empty() {
                return Ok(());
            }
            for event in events {
                let event = match event {
                    Event::Replaced {
                        old,
                        new,
                        tree,
                        fate: Fate::Pending,
                    } if shareable(tree) => {
                        let freed = copy_of_shared(&mut self.txn, &mut self.roots, old, tree)?;
                        Event::Replaced {
                            old,
                            new,
                            tree,
                            fate: if freed { Fate::Freed } else { Fate::Kept },
                        }
                    }
                    other => other,
                };
                self.txn.alloc.note(event)?;
            }
        }
    }

    pub fn insert(&mut self, tree: u64, key: Key, data: &[u8]) -> Result<()> {
        self.txn.insert(self.roots.tree_mut(tree)?, key, data)?;
        self.settle_shares()
    }

    pub fn update(&mut self, tree: u64, key: Key, data: &[u8]) -> Result<()> {
        if self.txn.update(self.roots.tree_mut(tree)?, key, data)? {
            self.settle_shares()
        } else {
            Err(other("an item to update is missing"))
        }
    }

    pub fn delete(&mut self, tree: u64, key: Key) -> Result<()> {
        if self.txn.delete(self.roots.tree_mut(tree)?, key)? {
            self.settle_shares()
        } else {
            Err(other("an item to remove is missing"))
        }
    }

    /// Inserts `data`, or replaces what `key` holds.
    pub fn put(&mut self, tree: u64, key: Key, data: &[u8]) -> Result<()> {
        if self.get(tree, key)?.is_some() {
            self.update(tree, key, data)
        } else {
            self.insert(tree, key, data)
        }
    }

    /// Makes the transaction the volume's state: brings the space bookkeeping
    /// up to date, writes the new tree blocks, flushes, writes the
    /// superblocks and flushes. Returns the new first superblock.
    pub fn commit(mut self, target: &dyn BlockTarget) -> Result<Superblock> {
        let trees = Arc::clone(self.txn.trees());
        let mounted = trees.superblock();
        let raw = RawSuper::read(target, mounted)?;
        settle(&mut self.txn, &mut self.roots)?;
        let root = self.roots.get(ROOT_TREE_ID)?.root;
        let chunk_root = self.roots.get(CHUNK_TREE_ID)?.root;
        let commit = Commit {
            generation: self.txn.generation(),
            root,
            chunk_root,
            chunk_root_moved: chunk_root.bytenr != mounted.chunk_root.bytenr,
            bytes_used: self.txn.alloc.bytes_used(),
            device_used: self.txn.alloc.device_used(),
            incompat: mounted.incompat | self.incompat,
        };
        self.txn.write_out(target)?;
        target.flush()?;
        raw.commit(target, &commit)
    }

    /// Whether the transaction changed anything.
    pub fn changed(&self) -> bool {
        self.txn.dirty_blocks() > 0
    }
}
