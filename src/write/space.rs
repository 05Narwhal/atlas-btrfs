// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Space: which bytes of the volume are in use, kept right while a
//! transaction changes the trees.
//!
//! Four things record the same fact and must agree at every commit:
//!
//! - the **extent tree**: one item per tree block (skinny metadata: the key is
//!   `(bytenr, METADATA_ITEM, level)`, one inline back-reference naming the
//!   tree that owns the block) and per data extent;
//! - each **block group item**: how many bytes of its range are used;
//! - the **free space tree**: the free ranges of every block group, as extent
//!   items (a group stored as bitmaps is rewritten as extents the first time
//!   it changes);
//! - the **superblock**'s `bytes_used`, the sum of the groups' used counts.
//!
//! [`Space`] is the transaction's allocator. It keeps each block group's free
//! ranges in memory, loaded once from the free space tree, and hands out
//! blocks from them. It does not read the trees it is about to change.
//! [`settle`] turns what the transaction did (the [`Event`]s of
//! [`Txn`]) into edits of those four records, through the same `Txn`; those
//! edits move more blocks, so it repeats until nothing changes.
//!
//! A block a transaction copied away is free in the new trees but stays out
//! of reach until the commit ("retired"): the committed volume still points at
//! it. A block made and given up inside one transaction was never committed
//! and is reused at once.

use std::collections::{BTreeMap, BTreeSet};

use super::super::bytes::{le32, le64, slice, u8_at};
use super::super::chunk::{ChunkMap, TYPE_DUP, TYPE_METADATA, TYPE_SYSTEM};
use super::super::sb::{
    COMPAT_RO_BLOCK_GROUP_TREE, COMPAT_RO_FREE_SPACE_TREE, COMPAT_RO_FREE_SPACE_TREE_VALID,
    INCOMPAT_SKINNY, SB_OFFSETS,
};
use super::super::tree::{self, Key, MAX_LEVEL, NodeSource, Trees};
use super::super::{invalid, limit, other, unsupported};
use super::roots::DEV_TREE_ID;
use super::roots::{BLOCK_GROUP_TREE_ID, EXTENT_TREE_ID, FREE_SPACE_TREE_ID, Roots};
use super::txn::{Allocator, BlockRef, CHUNK_TREE_ID, Event, Fate, NewChunk, Txn};
use atlas_fs_core::error::{Error, Result};

pub(crate) const EXTENT_ITEM: u8 = 168;
pub(crate) const METADATA_ITEM: u8 = 169;
pub(crate) const TREE_BLOCK_REF: u8 = 176;
pub(crate) const BLOCK_GROUP_ITEM: u8 = 192;
pub(crate) const CHUNK_ITEM: u8 = 228;
pub(crate) const DEV_ITEM: u8 = 216;
pub(crate) const DEV_EXTENT: u8 = 204;
/// The object id of device items in the chunk tree.
const DEV_ITEMS: u64 = 1;
pub(crate) const FREE_SPACE_INFO: u8 = 198;
pub(crate) const FREE_SPACE_EXTENT: u8 = 199;
pub(crate) const FREE_SPACE_BITMAP: u8 = 200;

pub(crate) const TYPE_DATA: u64 = 1;
/// Extent item flags.
pub(crate) const FLAG_DATA: u64 = 1;
pub(crate) const FLAG_TREE_BLOCK: u64 = 2;
/// Size of a skinny metadata item: the item header and one inline reference.
const SKINNY_LEN: usize = 33;
/// A free space info item with this flag keeps the group's space as bitmaps.
const INFO_BITMAPS: u32 = 1;
/// The bytes kept free around each superblock copy.
const SUPER_STRIPE: u64 = 64 << 10;
/// The most rounds [`settle`] runs before it gives up.
const MAX_ROUNDS: usize = 64;
/// The most block groups a volume may have.
const MAX_GROUPS: usize = 1 << 20;

type Ranges = BTreeMap<u64, u64>;

/// Adds `[start, start + len)` to a set of disjoint ranges, merging
/// neighbours. The range must not overlap one already there.
fn add_range(map: &mut Ranges, start: u64, len: u64) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let mut end = start
        .checked_add(len)
        .ok_or_else(|| other("a free range overflows"))?;
    let mut from = start;
    if let Some((&s, &l)) = map.range(..=start).next_back() {
        let e = s.saturating_add(l);
        if e > start {
            return Err(other("free space overlaps itself"));
        }
        if e == start {
            map.remove(&s);
            from = s;
        }
    }
    if let Some((&s, &l)) = map.range(start..).next() {
        if s < end {
            return Err(other("free space overlaps itself"));
        }
        if s == end {
            map.remove(&s);
            end = s.saturating_add(l);
        }
    }
    map.insert(from, end.saturating_sub(from));
    Ok(())
}

/// Removes `[start, start + len)`, which must lie inside one range.
fn take_range(map: &mut Ranges, start: u64, len: u64) -> Result<()> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| other("a free range overflows"))?;
    let (&s, &l) = map
        .range(..=start)
        .next_back()
        .ok_or_else(|| other("space taken that was not free"))?;
    let e = s.saturating_add(l);
    if e < end {
        return Err(other("space taken that was not free"));
    }
    map.remove(&s);
    if start > s {
        map.insert(s, start.saturating_sub(s));
    }
    if e > end {
        map.insert(end, e.saturating_sub(end));
    }
    Ok(())
}

fn no_space(needed: u64, what: &'static str) -> Error {
    Error::NoSpace {
        needed,
        free: 0,
        what,
    }
}

/// One block group: a stretch of the logical address space of one type.
#[derive(Debug, Clone)]
struct Group {
    start: u64,
    len: u64,
    flags: u64,
    chunk_objectid: u64,
    used: u64,
    /// `used` as the block group item holds it now.
    synced_used: u64,
    /// Free and allocatable now.
    free: Ranges,
    /// Free once the transaction commits (copied-away blocks).
    retired: Ranges,
    /// The free ranges as extent items of the free space tree hold them now.
    synced: Ranges,
    /// Bitmap items of the group in the tree, to remove when the group is
    /// rewritten as extents.
    bitmaps: Vec<Key>,
    /// The info item is in the tree and says this many extents.
    info: Option<u32>,
    dirty: bool,
    /// Made in this transaction: its block group item is not in the tree.
    created: bool,
}

impl Group {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// A change to a tree item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Edit {
    Insert(Vec<u8>),
    Update(Vec<u8>),
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Op {
    pub tree: u64,
    pub key: Key,
    pub edit: Edit,
}

/// Changes to tree blocks' extent items.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Add { level: u8, tree: u64 },
    Remove { block: BlockRef, tree: u64 },
}

/// What [`Space`] wants done to the trees.
#[derive(Debug, Default)]
pub(crate) struct Plan {
    blocks: Vec<(u64, Block)>,
    ops: Vec<Op>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.ops.is_empty()
    }
}

#[derive(Clone)]
pub(crate) struct Space {
    node: u64,
    sector: u64,
    generation: u64,
    chunks: ChunkMap,
    groups: BTreeMap<u64, Group>,
    /// The tree that holds block group items.
    group_tree: u64,
    /// Extent items to add: block, level, owner.
    to_add: BTreeMap<u64, (u8, u64)>,
    to_remove: BTreeMap<u64, (BlockRef, u64)>,
    /// Blocks of this transaction that have an extent item now.
    applied: BTreeSet<u64>,
    /// The change in bytes of tree blocks, by owner tree.
    delta: BTreeMap<u64, i64>,
    dev: Device,
    /// Chunks made in this transaction, not yet in the chunk tree.
    fresh: Vec<Fresh>,
    /// The same, as the transaction must see them to map addresses.
    announce: Vec<NewChunk>,
}

/// The one device: what the chunk tree and the device tree say of it.
#[derive(Debug, Clone)]
struct Device {
    id: u64,
    total: u64,
    uuid: [u8; 16],
    chunk_tree_uuid: [u8; 16],
    /// The device item (chunk tree) as it is now.
    item: Vec<u8>,
    /// `bytes_used` of the device item as the tree holds it.
    synced_used: u64,
    used: u64,
    /// Device ranges no chunk uses.
    free: Ranges,
}

/// A chunk made by this transaction.
#[derive(Debug, Clone)]
struct Fresh {
    logical: u64,
    len: u64,
    item: Vec<u8>,
    /// The device offset of each stripe.
    stripes: Vec<u64>,
}

impl Space {
    /// Reads the block groups and their free space, ready to allocate for a
    /// transaction on `trees`. Refuses what this writer does not keep right:
    /// no free space tree (the old v1 cache) and no skinny metadata.
    pub fn load(trees: &Trees, roots: &Roots) -> Result<Self> {
        Self::load_with(trees, trees, roots)
    }

    /// As [`Space::load`], reading the trees through `src` (a transaction, to
    /// see its changes).
    pub fn load_with(trees: &Trees, src: &dyn NodeSource, roots: &Roots) -> Result<Self> {
        let sb = trees.superblock();
        let wanted = COMPAT_RO_FREE_SPACE_TREE | COMPAT_RO_FREE_SPACE_TREE_VALID;
        if sb.compat_ro & wanted != wanted {
            return Err(unsupported(
                "writing a Btrfs volume without the free space tree (enable it on Linux first)",
            ));
        }
        if sb.incompat & INCOMPAT_SKINNY == 0 {
            return Err(unsupported(
                "writing an older Btrfs volume (without skinny metadata): write it on Linux",
            ));
        }
        let group_tree = if sb.compat_ro & COMPAT_RO_BLOCK_GROUP_TREE != 0 {
            BLOCK_GROUP_TREE_ID
        } else {
            EXTENT_TREE_ID
        };
        let mut groups: BTreeMap<u64, Group> = BTreeMap::new();
        let mut cursor = tree::seek_ge(src, roots.get(group_tree)?.root, Key::new(0, 0, 0))?;
        while let Some(c) = cursor.as_mut() {
            let (key, data) = c.item()?;
            if key.ty == BLOCK_GROUP_ITEM {
                if groups.len() >= MAX_GROUPS {
                    return Err(limit("block groups", MAX_GROUPS as u64));
                }
                let used = le64(data, 0)?;
                if key.offset == 0 || used > key.offset {
                    return Err(invalid("block group used", used));
                }
                groups.insert(
                    key.objectid,
                    Group {
                        start: key.objectid,
                        len: key.offset,
                        flags: le64(data, 16)?,
                        chunk_objectid: le64(data, 8)?,
                        used,
                        synced_used: used,
                        free: Ranges::new(),
                        retired: Ranges::new(),
                        synced: Ranges::new(),
                        bitmaps: Vec::new(),
                        info: None,
                        dirty: false,
                        created: false,
                    },
                );
            }
            if !c.next()? {
                break;
            }
        }
        let sector = u64::from(sb.sector_size);
        Self::load_free_space(src, roots, &mut groups, sector)?;
        Ok(Self {
            node: u64::from(sb.node_size),
            sector,
            generation: sb
                .generation
                .checked_add(1)
                .ok_or_else(|| other("the generation overflows"))?,
            chunks: trees.chunks().clone(),
            groups,
            group_tree,
            to_add: BTreeMap::new(),
            to_remove: BTreeMap::new(),
            applied: BTreeSet::new(),
            delta: BTreeMap::new(),
            dev: Self::load_device(trees, src, roots)?,
            fresh: Vec::new(),
            announce: Vec::new(),
        })
    }

    fn load_free_space(
        src: &dyn NodeSource,
        roots: &Roots,
        groups: &mut BTreeMap<u64, Group>,
        sector: u64,
    ) -> Result<()> {
        let mut counts: BTreeMap<u64, u32> = BTreeMap::new();
        let mut cursor =
            tree::seek_ge(src, roots.get(FREE_SPACE_TREE_ID)?.root, Key::new(0, 0, 0))?;
        while let Some(c) = cursor.as_mut() {
            let (key, data) = c.item()?;
            let group = groups
                .range_mut(..=key.objectid)
                .next_back()
                .map(|(_, g)| g)
                .filter(|g| key.objectid < g.end())
                .ok_or_else(|| other("a free space item outside every block group"))?;
            match key.ty {
                FREE_SPACE_INFO => {
                    if key.objectid != group.start || key.offset != group.len {
                        return Err(other("a free space info item does not match its group"));
                    }
                    let count = le32(data, 0)?;
                    let flags = le32(data, 4)?;
                    if flags & !INFO_BITMAPS != 0 {
                        return Err(invalid("free space info flags", u64::from(flags)));
                    }
                    group.info = Some(count);
                    counts.insert(group.start, flags);
                }
                FREE_SPACE_EXTENT => {
                    if key.objectid.saturating_add(key.offset) > group.end() {
                        return Err(other("a free extent runs past its block group"));
                    }
                    add_range(&mut group.synced, key.objectid, key.offset)?;
                }
                FREE_SPACE_BITMAP => {
                    if key.objectid.saturating_add(key.offset) > group.end() {
                        return Err(other("a free bitmap runs past its block group"));
                    }
                    let sectors = key
                        .offset
                        .checked_div(sector)
                        .ok_or_else(|| other("sector size"))?;
                    let bytes = usize::try_from(sectors.div_ceil(8))
                        .map_err(|_| other("a free bitmap is too long"))?;
                    let bits = slice(data, 0, bytes)?;
                    let mut run: Option<u64> = None;
                    for i in 0..=sectors {
                        let set = i < sectors
                            && u8_at(bits, usize::try_from(i / 8).unwrap_or(usize::MAX))
                                .is_ok_and(|b| b >> (i % 8) & 1 == 1);
                        let at = key.objectid.saturating_add(i.saturating_mul(sector));
                        match (set, run) {
                            (true, None) => run = Some(at),
                            (false, Some(from)) => {
                                add_range(&mut group.free, from, at.saturating_sub(from))?;
                                run = None;
                            }
                            _ => {}
                        }
                    }
                    group.bitmaps.push(key);
                }
                other_type => {
                    return Err(invalid("free space tree item type", u64::from(other_type)));
                }
            }
            if !c.next()? {
                break;
            }
        }
        for group in groups.values_mut() {
            let flags = counts.get(&group.start).copied();
            let Some(flags) = flags else {
                return Err(other("a block group has no free space info item"));
            };
            if flags & INFO_BITMAPS == 0 {
                if group.info != Some(u32::try_from(group.synced.len()).unwrap_or(u32::MAX)) {
                    return Err(other("a free space info count disagrees with its extents"));
                }
                group.free = group.synced.clone();
            }
        }
        Ok(())
    }

    /// The change in bytes of tree blocks of tree `id` in this transaction.
    pub fn tree_delta(&self) -> &BTreeMap<u64, i64> {
        &self.delta
    }

    /// The bytes used across every block group, for the superblock.
    pub fn bytes_used(&self) -> u64 {
        self.groups.values().map(|g| g.used).sum()
    }

    /// Free bytes, counting what the commit will free.
    #[cfg(test)]
    pub fn free_bytes(&self) -> u64 {
        self.groups
            .values()
            .flat_map(|g| g.free.values().chain(g.retired.values()))
            .sum()
    }

    fn group_of(&mut self, at: u64) -> Result<&mut Group> {
        self.groups
            .range_mut(..=at)
            .next_back()
            .map(|(_, g)| g)
            .filter(|g| at < g.end())
            .ok_or_else(|| other("a block outside every block group"))
    }

    /// The next address at or after `at`, aligned to `align`, where a write
    /// of `len` bytes touches no superblock copy; `None` when `at` is fine.
    fn clear_of_supers(&self, at: u64, len: u64, align: u64) -> Option<u64> {
        let Ok(copies) = self.chunks.copies(at, len) else {
            return Some(at.saturating_add(align));
        };
        let mut bump = 0u64;
        for physical in copies.at.into_iter().flatten() {
            let end = physical.saturating_add(len);
            for sb in SB_OFFSETS {
                let stripe_end = sb.saturating_add(SUPER_STRIPE);
                if physical < stripe_end && end > sb {
                    bump = bump.max(stripe_end.saturating_sub(physical));
                }
            }
        }
        if bump == 0 {
            return None;
        }
        let next = at.saturating_add(bump);
        Some(next.div_ceil(align).saturating_mul(align))
    }

    /// Takes `len` bytes, aligned to `align`, from a group whose type has a
    /// bit of `wanted`.
    fn take(&mut self, wanted: u64, len: u64, align: u64) -> Result<u64> {
        let found = match self.find(wanted, len, align) {
            Some(found) => found,
            None => {
                self.grow(wanted)?;
                self.find(wanted, len, align)
                    .ok_or_else(|| no_space(len, "no free block group space"))?
            }
        };
        let (group, at) = found;
        let g = self
            .groups
            .get_mut(&group)
            .ok_or_else(|| other("a block group vanished"))?;
        take_range(&mut g.free, at, len)?;
        g.used = g.used.saturating_add(len);
        g.dirty = true;
        Ok(at)
    }

    /// The first place in a group of type `wanted` with `len` free bytes at
    /// `align` clear of the superblock copies: its group and address.
    fn find(&self, wanted: u64, len: u64, align: u64) -> Option<(u64, u64)> {
        let mut found = None;
        'groups: for group in self.groups.values().filter(|g| g.flags & wanted != 0) {
            for (&start, &size) in &group.free {
                let end = start.saturating_add(size);
                let mut at = start.div_ceil(align).saturating_mul(align);
                while at.saturating_add(len) <= end {
                    match self.clear_of_supers(at, len, align) {
                        None => {
                            found = Some((group.start, at));
                            break 'groups;
                        }
                        Some(next) => at = next,
                    }
                }
            }
        }
        found
    }

    /// Notes that the tree block `bytenr` is in the extent tree's way no more
    /// once this transaction commits.
    fn retire(&mut self, at: u64) -> Result<()> {
        let node = self.node;
        let g = self.group_of(at)?;
        add_range(&mut g.retired, at, node)?;
        g.used = g.used.saturating_sub(node);
        g.dirty = true;
        Ok(())
    }

    /// Takes a block made and given up in this transaction back for reuse.
    fn recycle(&mut self, at: u64) -> Result<()> {
        let node = self.node;
        let g = self.group_of(at)?;
        add_range(&mut g.free, at, node)?;
        g.used = g.used.saturating_sub(node);
        g.dirty = true;
        Ok(())
    }

    fn account(&mut self, tree: u64, by: i64) {
        let slot = self.delta.entry(tree).or_insert(0);
        *slot = slot.saturating_add(by);
    }

    /// Records what the transaction did to the trees' blocks.
    pub fn note(&mut self, event: Event) -> Result<()> {
        let size = i64::try_from(self.node).unwrap_or(i64::MAX);
        match event {
            Event::Added {
                bytenr,
                level,
                tree,
            } => {
                self.to_add.insert(bytenr, (level, tree));
                self.account(tree, size);
            }
            Event::Replaced {
                old,
                new,
                tree,
                fate,
            } => {
                self.to_add.insert(new, (old.level, tree));
                match fate {
                    Fate::Pending => {
                        self.to_remove.insert(old.bytenr, (old, tree));
                        self.retire(old.bytenr)?;
                    }
                    // Its extent item went with its last reference.
                    Fate::Freed => self.retire(old.bytenr)?,
                    // Another tree uses it still.
                    Fate::Kept => {}
                }
            }
            Event::Dropped { block, tree } => {
                self.account(tree, size.saturating_neg());
                if block.generation == self.generation {
                    if self.to_add.remove(&block.bytenr).is_none() {
                        self.to_remove.insert(block.bytenr, (block, tree));
                    }
                    self.recycle(block.bytenr)?;
                } else {
                    self.to_remove.insert(block.bytenr, (block, tree));
                    self.retire(block.bytenr)?;
                }
            }
        }
        Ok(())
    }

    /// What to change in the trees so that they describe the space as it is
    /// now. Marks it all done: the caller applies every operation or drops
    /// the transaction.
    pub fn plan(&mut self) -> Plan {
        let mut plan = Plan::default();
        // Removals first: a block given up and handed out again in one round
        // has to lose its old item before it gets the new one.
        for (at, (block, tree)) in std::mem::take(&mut self.to_remove) {
            self.applied.remove(&at);
            plan.blocks.push((at, Block::Remove { block, tree }));
        }
        for (at, (level, tree)) in std::mem::take(&mut self.to_add) {
            self.applied.insert(at);
            plan.blocks.push((at, Block::Add { level, tree }));
        }
        let group_tree = self.group_tree;
        for chunk in std::mem::take(&mut self.fresh) {
            let devid = self.dev.id;
            plan.ops.push(Op {
                tree: CHUNK_TREE_ID,
                key: Key::new(256, CHUNK_ITEM, chunk.logical),
                edit: Edit::Insert(chunk.item.clone()),
            });
            for physical in &chunk.stripes {
                plan.ops.push(Op {
                    tree: DEV_TREE_ID,
                    key: Key::new(devid, DEV_EXTENT, *physical),
                    edit: Edit::Insert(dev_extent(&self.dev, chunk.logical, chunk.len)),
                });
            }
        }
        if self.dev.used != self.dev.synced_used {
            self.dev.synced_used = self.dev.used;
            plan.ops.push(Op {
                tree: CHUNK_TREE_ID,
                key: Key::new(DEV_ITEMS, DEV_ITEM, self.dev.id),
                edit: Edit::Update(self.dev.item.clone()),
            });
        }
        for g in self.groups.values_mut() {
            if g.created {
                g.created = false;
                g.synced_used = g.used;
                plan.ops.push(Op {
                    tree: group_tree,
                    key: Key::new(g.start, BLOCK_GROUP_ITEM, g.len),
                    edit: Edit::Insert(group_item(g)),
                });
            } else if g.used != g.synced_used {
                plan.ops.push(Op {
                    tree: group_tree,
                    key: Key::new(g.start, BLOCK_GROUP_ITEM, g.len),
                    edit: Edit::Update(group_item(g)),
                });
                g.synced_used = g.used;
            }
            if g.dirty {
                g.dirty = false;
                free_space_ops(g, &mut plan.ops);
            }
        }
        plan
    }
}

/// The edits of the free space tree that make it list `g`'s free ranges
/// (free now and free after the commit), as extent items.
fn free_space_ops(g: &mut Group, ops: &mut Vec<Op>) {
    let mut target = g.free.clone();
    for (&s, &l) in &g.retired {
        // Retired ranges never touch a free one's bytes; merging is only for
        // adjacency.
        if add_range(&mut target, s, l).is_err() {
            // Overlap would be a bug in the bookkeeping; leave the group
            // untouched so the check at the end reports it.
            return;
        }
    }
    let mut was_bitmaps = false;
    if !g.bitmaps.is_empty() {
        was_bitmaps = true;
        for key in g.bitmaps.drain(..) {
            ops.push(Op {
                tree: FREE_SPACE_TREE_ID,
                key,
                edit: Edit::Delete,
            });
        }
        g.synced.clear();
    }
    let op = |key, edit| Op {
        tree: FREE_SPACE_TREE_ID,
        key,
        edit,
    };
    for (&s, &l) in &g.synced {
        if target.get(&s) != Some(&l) {
            ops.push(op(Key::new(s, FREE_SPACE_EXTENT, l), Edit::Delete));
        }
    }
    for (&s, &l) in &target {
        if g.synced.get(&s) != Some(&l) {
            ops.push(op(
                Key::new(s, FREE_SPACE_EXTENT, l),
                Edit::Insert(Vec::new()),
            ));
        }
    }
    let count = u32::try_from(target.len()).unwrap_or(u32::MAX);
    let mut info = Vec::with_capacity(8);
    info.extend_from_slice(&count.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes());
    let key = Key::new(g.start, FREE_SPACE_INFO, g.len);
    match g.info {
        None => ops.push(op(key, Edit::Insert(info))),
        Some(was) if was != count || was_bitmaps => ops.push(op(key, Edit::Update(info))),
        Some(_) => {}
    }
    g.info = Some(count);
    g.synced = target;
}

impl Allocator for Space {
    fn take_new_chunks(&mut self) -> Vec<NewChunk> {
        std::mem::take(&mut self.announce)
    }

    fn tree_block(&mut self, tree: u64) -> Result<u64> {
        let wanted = if tree == CHUNK_TREE_ID {
            TYPE_SYSTEM
        } else {
            TYPE_METADATA
        };
        let node = self.node;
        self.take(wanted, node, node)
    }
}

fn skinny_item(generation: u64, tree: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(SKINNY_LEN);
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&generation.to_le_bytes());
    data.extend_from_slice(&FLAG_TREE_BLOCK.to_le_bytes());
    data.push(TREE_BLOCK_REF);
    data.extend_from_slice(&tree.to_le_bytes());
    data
}

/// Checks that no extent item in the extent tree covers `[at, at + len)`: if
/// one does, the free space tree listed used bytes as free.
fn check_unused<A: Allocator>(txn: &Txn<A>, roots: &Roots, at: u64, len: u64) -> Result<()> {
    let tree = roots.get(EXTENT_TREE_ID)?;
    let last = at.saturating_add(len).saturating_sub(1);
    let Some(found) = txn.seek_le(&tree, Key::new(last, 255, u64::MAX))? else {
        return Ok(());
    };
    let (key, _) = found.item()?;
    let reach = match key.ty {
        EXTENT_ITEM => key.objectid.saturating_add(key.offset),
        METADATA_ITEM => key
            .objectid
            .saturating_add(u64::from(txn.trees().superblock().node_size)),
        _ => 0,
    };
    if reach > at && key.objectid <= last {
        return Err(other(
            "the free space tree lists bytes the extent tree says are in use",
        ));
    }
    Ok(())
}

fn apply_block<A: Allocator>(
    txn: &mut Txn<A>,
    roots: &mut Roots,
    at: u64,
    block: Block,
) -> Result<()> {
    let generation = txn.generation();
    match block {
        Block::Add { level, tree } => {
            if level > MAX_LEVEL {
                return Err(invalid("tree level", u64::from(level)));
            }
            let size = u64::from(txn.trees().superblock().node_size);
            check_unused(txn, roots, at, size)?;
            let key = Key::new(at, METADATA_ITEM, u64::from(level));
            let item = skinny_item(generation, tree);
            txn.insert(roots.tree_mut(EXTENT_TREE_ID)?, key, &item)
        }
        Block::Remove { block, tree } => {
            let key = Key::new(at, METADATA_ITEM, u64::from(block.level));
            let data = txn
                .get(&roots.get(EXTENT_TREE_ID)?, key)?
                .ok_or_else(|| other("a tree block has no extent item"))?;
            let alone = data.len() == SKINNY_LEN
                && le64(&data, 0)? == 1
                && le64(&data, 16)? == FLAG_TREE_BLOCK
                && u8_at(&data, 24)? == TREE_BLOCK_REF
                && le64(&data, 25)? == tree;
            if !alone {
                return Err(unsupported(
                    "a tree block shared with another tree (snapshots: Y4 unit B4)",
                ));
            }
            if !txn.delete(roots.tree_mut(EXTENT_TREE_ID)?, key)? {
                return Err(other("a tree block has no extent item"));
            }
            Ok(())
        }
    }
}

fn apply_op<A: Allocator>(txn: &mut Txn<A>, roots: &mut Roots, op: Op) -> Result<()> {
    let tree = roots.tree_mut(op.tree)?;
    match op.edit {
        Edit::Insert(data) => txn.insert(tree, op.key, &data),
        Edit::Update(data) => {
            if txn.update(tree, op.key, &data)? {
                Ok(())
            } else {
                Err(other("an item to update is missing"))
            }
        }
        Edit::Delete => {
            if txn.delete(tree, op.key)? {
                Ok(())
            } else {
                Err(other("an item to remove is missing"))
            }
        }
    }
}

/// Brings the extent tree, the block group items, the free space tree and the
/// root items in line with what the transaction did, until nothing more
/// changes. The caller then writes the new root pointers into the
/// superblock.
pub(crate) fn settle(txn: &mut Txn<Space>, roots: &mut Roots) -> Result<()> {
    for _ in 0..MAX_ROUNDS {
        let events = txn.take_events();
        let mut busy = !events.is_empty();
        for event in events {
            txn.alloc.note(event)?;
        }
        let plan = txn.alloc.plan();
        busy |= !plan.is_empty();
        for (at, block) in plan.blocks {
            apply_block(txn, roots, at, block)?;
        }
        for op in plan.ops {
            apply_op(txn, roots, op)?;
        }
        let delta = txn.alloc.tree_delta().clone();
        busy |= roots.sync_root_items(txn, &delta)?;
        if !busy {
            return Ok(());
        }
    }
    Err(limit(
        "rounds to settle the space bookkeeping",
        MAX_ROUNDS as u64,
    ))
}

/// A block group as the oracle sees it.
pub(crate) struct GroupView {
    pub start: u64,
    pub len: u64,
    pub used: u64,
    pub free: BTreeMap<u64, u64>,
}

impl Space {
    /// Each group's range, used count and free ranges.
    pub fn groups_view(&self) -> Vec<GroupView> {
        self.groups
            .values()
            .map(|g| GroupView {
                start: g.start,
                len: g.len,
                used: g.used,
                free: g.free.clone(),
            })
            .collect()
    }
}

fn group_item(g: &Group) -> Vec<u8> {
    let mut data = Vec::with_capacity(24);
    data.extend_from_slice(&g.used.to_le_bytes());
    data.extend_from_slice(&g.chunk_objectid.to_le_bytes());
    data.extend_from_slice(&g.flags.to_le_bytes());
    data
}

/// A device extent item: which chunk a stretch of the device belongs to.
fn dev_extent(dev: &Device, logical: u64, len: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(48);
    data.extend_from_slice(&CHUNK_TREE_ID.to_le_bytes());
    data.extend_from_slice(&256u64.to_le_bytes());
    data.extend_from_slice(&logical.to_le_bytes());
    data.extend_from_slice(&len.to_le_bytes());
    data.extend_from_slice(&dev.chunk_tree_uuid);
    data
}

/// Device bytes below this are never given to a chunk.
const DEVICE_START: u64 = 1 << 20;
const MIB: u64 = 1 << 20;
/// The smallest chunk worth making.
const MIN_CHUNK: u64 = 4 * MIB;

impl Space {
    fn load_device(trees: &Trees, src: &dyn NodeSource, roots: &Roots) -> Result<Device> {
        let sb = trees.superblock();
        let chunk_root = roots.get(CHUNK_TREE_ID)?.root;
        let key = Key::new(DEV_ITEMS, DEV_ITEM, sb.devid);
        let item = tree::find(src, chunk_root, key)?
            .ok_or_else(|| other("the chunk tree has no device item"))?
            .item()?
            .1
            .to_vec();
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(slice(&item, 66, 16)?);
        let used = le64(&item, 16)?;
        let total = sb.total_bytes.min(trees.device_len());
        let chunk_tree_uuid = src
            .node(chunk_root.bytenr, chunk_root.level)?
            .chunk_uuid()?;
        let mut free = Ranges::new();
        add_range(&mut free, DEVICE_START, total.saturating_sub(DEVICE_START))?;
        let mut cursor = tree::seek_ge(
            src,
            roots.get(DEV_TREE_ID)?.root,
            Key::new(sb.devid, DEV_EXTENT, 0),
        )?;
        while let Some(c) = cursor.as_mut() {
            let (key, data) = c.item()?;
            if key.objectid > sb.devid {
                break;
            }
            if key.objectid == sb.devid && key.ty == DEV_EXTENT {
                let from = key.offset.max(DEVICE_START);
                let to = key.offset.saturating_add(le64(data, 24)?).min(total);
                if to > from {
                    // A stripe the free map does not hold whole is outside
                    // the volume's device size: nothing there to protect.
                    let _ = take_range(&mut free, from, to.saturating_sub(from));
                }
            }
            if !c.next()? {
                break;
            }
        }
        Ok(Device {
            id: sb.devid,
            total,
            uuid,
            chunk_tree_uuid,
            item,
            synced_used: used,
            used,
            free,
        })
    }

    /// Makes a new chunk (and its block group) of type `wanted`, with the
    /// profile the volume already uses for that type.
    fn grow(&mut self, wanted: u64) -> Result<()> {
        let want = match wanted {
            TYPE_METADATA => 256 * MIB,
            TYPE_DATA => 1024 * MIB,
            _ => return Err(no_space(self.node, "the system block group is full")),
        };
        let profile = self
            .groups
            .values()
            .find(|g| g.flags & wanted != 0)
            .map_or(if wanted == TYPE_METADATA { TYPE_DUP } else { 0 }, |g| {
                g.flags & TYPE_DUP
            });
        let flags = wanted | profile;
        let copies = if flags & TYPE_DUP != 0 { 2usize } else { 1 };
        let cap = (self.dev.total.checked_div(10).unwrap_or(0))
            .max(MIN_CHUNK.saturating_mul(2))
            .checked_div(MIB)
            .unwrap_or(0)
            .saturating_mul(MIB);
        let mut size = want.min(cap);
        let stripes = loop {
            if let Some(found) = self.place(size, copies) {
                break found;
            }
            size = size
                .checked_div(MIB.saturating_mul(2))
                .unwrap_or(0)
                .saturating_mul(MIB);
            if size < MIN_CHUNK {
                return Err(no_space(MIN_CHUNK, "no room on the device for a new chunk"));
            }
        };
        let logical = self
            .groups
            .values()
            .map(Group::end)
            .max()
            .unwrap_or(DEVICE_START)
            .div_ceil(MIB)
            .saturating_mul(MIB);
        let mut item = Vec::with_capacity(copies.saturating_mul(32).saturating_add(48));
        item.extend_from_slice(&size.to_le_bytes());
        item.extend_from_slice(&EXTENT_TREE_ID.to_le_bytes());
        item.extend_from_slice(&(64u64 << 10).to_le_bytes());
        item.extend_from_slice(&flags.to_le_bytes());
        item.extend_from_slice(&(64u32 << 10).to_le_bytes());
        item.extend_from_slice(&(64u32 << 10).to_le_bytes());
        item.extend_from_slice(&u32::try_from(self.sector).unwrap_or(4096).to_le_bytes());
        item.extend_from_slice(&u16::try_from(copies).unwrap_or(1).to_le_bytes());
        item.extend_from_slice(&1u16.to_le_bytes());
        for physical in &stripes {
            item.extend_from_slice(&self.dev.id.to_le_bytes());
            item.extend_from_slice(&physical.to_le_bytes());
            item.extend_from_slice(&self.dev.uuid);
        }
        self.chunks.add(logical, &item, self.dev.id)?;
        let mut free = Ranges::new();
        add_range(&mut free, logical, size)?;
        self.groups.insert(
            logical,
            Group {
                start: logical,
                len: size,
                flags,
                chunk_objectid: 256,
                used: 0,
                synced_used: 0,
                free,
                retired: Ranges::new(),
                synced: Ranges::new(),
                bitmaps: Vec::new(),
                info: None,
                dirty: true,
                created: true,
            },
        );
        let on_device = size.saturating_mul(u64::try_from(copies).unwrap_or(2));
        self.dev.used = self.dev.used.saturating_add(on_device);
        if let Some(field) = self.dev.item.get_mut(16..24) {
            field.copy_from_slice(&self.dev.used.to_le_bytes());
        }
        self.announce.push(NewChunk {
            logical,
            item: item.clone(),
        });
        self.fresh.push(Fresh {
            logical,
            len: size,
            item,
            stripes,
        });
        Ok(())
    }

    /// Finds `copies` places of `size` bytes on the device, takes them, and
    /// returns their offsets.
    fn place(&mut self, size: u64, copies: usize) -> Option<Vec<u64>> {
        let mut free = self.dev.free.clone();
        let mut at = Vec::with_capacity(copies);
        for _ in 0..copies {
            let start = free.iter().find_map(|(&s, &l)| {
                let from = s.div_ceil(MIB).saturating_mul(MIB);
                (from.saturating_add(size) <= s.saturating_add(l)).then_some(from)
            })?;
            take_range(&mut free, start, size).ok()?;
            at.push(start);
        }
        self.dev.free = free;
        Some(at)
    }

    /// The bytes the device item says are used, and the device's size, for
    /// the superblock's copy of the device item.
    pub fn device_used(&self) -> u64 {
        self.dev.used
    }
}

impl Txn<Space> {
    /// Takes `len` bytes of data space (see [`Space::alloc_data`]); a chunk
    /// made for it can be written through [`Txn::copies`] at once.
    pub fn alloc_data(&mut self, len: u64) -> Result<u64> {
        let at = self.alloc.alloc_data(len)?;
        self.adopt_chunks()?;
        Ok(at)
    }
}

impl Space {
    /// Takes `len` bytes (a multiple of the sector size) of data space, in
    /// one piece. The caller records the extent with
    /// [`super::dataref::add_data_ref`] before [`settle`].
    pub fn alloc_data(&mut self, len: u64) -> Result<u64> {
        if len == 0 || len.checked_rem(self.sector) != Some(0) {
            return Err(invalid("data extent length", len));
        }
        let sector = self.sector;
        self.take(TYPE_DATA, len, sector)
    }

    /// Gives back a data extent. A committed extent stays out of reach until
    /// the commit; one made in this transaction (`fresh`) is reusable now.
    pub fn release_data(&mut self, at: u64, len: u64, fresh: bool) -> Result<()> {
        let g = self.group_of(at)?;
        if at.saturating_add(len) > g.end() {
            return Err(invalid("data extent end", at.saturating_add(len)));
        }
        if fresh {
            add_range(&mut g.free, at, len)?;
        } else {
            add_range(&mut g.retired, at, len)?;
        }
        g.used = g.used.saturating_sub(len);
        g.dirty = true;
        Ok(())
    }
}

impl Space {
    /// Makes sure `bytes` of metadata space are free now, making a metadata
    /// chunk when the groups there are do not have that much.
    pub fn reserve_metadata(&mut self, bytes: u64) -> Result<()> {
        let free = |s: &Space| -> u64 {
            s.groups
                .values()
                .filter(|g| g.flags & TYPE_METADATA != 0)
                .flat_map(|g| g.free.values())
                .sum()
        };
        if free(self) >= bytes {
            return Ok(());
        }
        let grown = self.grow(TYPE_METADATA);
        let now = free(self);
        if now >= bytes {
            return Ok(());
        }
        grown?;
        Err(Error::NoSpace {
            needed: bytes,
            free: now,
            what: "metadata space",
        })
    }
}

impl Txn<Space> {
    /// [`Space::reserve_metadata`], with a chunk made for it mapped at once.
    pub fn reserve_metadata(&mut self, bytes: u64) -> Result<()> {
        self.alloc.reserve_metadata(bytes)?;
        self.adopt_chunks()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(r: &Ranges) -> Vec<(u64, u64)> {
        r.iter().map(|(&s, &l)| (s, l)).collect()
    }

    #[test]
    fn ranges_merge_split_and_refuse_overlap() {
        let mut r = Ranges::new();
        add_range(&mut r, 100, 50).unwrap();
        add_range(&mut r, 200, 50).unwrap();
        add_range(&mut r, 150, 50).unwrap();
        assert_eq!(ranges(&r), vec![(100, 150)]);
        take_range(&mut r, 120, 30).unwrap();
        assert_eq!(ranges(&r), vec![(100, 20), (150, 100)]);
        take_range(&mut r, 100, 20).unwrap();
        assert_eq!(ranges(&r), vec![(150, 100)]);
        add_range(&mut r, 100, 50).unwrap();
        assert_eq!(ranges(&r), vec![(100, 150)]);
        assert!(add_range(&mut r, 120, 10).is_err());
        assert!(add_range(&mut r, 90, 20).is_err());
        assert!(add_range(&mut r, u64::MAX, 2).is_err());
        assert!(take_range(&mut r, 90, 20).is_err());
        assert!(take_range(&mut r, 240, 20).is_err());
        assert!(take_range(&mut Ranges::new(), 0, 1).is_err());
        assert_eq!(ranges(&r), vec![(100, 150)]);
    }

    #[test]
    fn a_group_rewritten_from_bitmaps_becomes_extents() {
        let mut g = Group {
            start: 1000,
            len: 1000,
            flags: TYPE_METADATA,
            chunk_objectid: 256,
            used: 0,
            synced_used: 0,
            free: Ranges::new(),
            retired: Ranges::new(),
            synced: Ranges::new(),
            bitmaps: vec![Key::new(1000, FREE_SPACE_BITMAP, 1000)],
            info: Some(1),
            dirty: true,
            created: false,
        };
        add_range(&mut g.free, 1000, 100).unwrap();
        add_range(&mut g.retired, 1100, 100).unwrap();
        add_range(&mut g.free, 1500, 100).unwrap();
        let mut ops = Vec::new();
        free_space_ops(&mut g, &mut ops);
        let keys: Vec<(u8, Edit)> = ops.iter().map(|o| (o.key.ty, o.edit.clone())).collect();
        assert_eq!(keys[0], (FREE_SPACE_BITMAP, Edit::Delete));
        // Free now and retired ranges that touch are listed as one extent.
        assert!(ops.contains(&Op {
            tree: FREE_SPACE_TREE_ID,
            key: Key::new(1000, FREE_SPACE_EXTENT, 200),
            edit: Edit::Insert(Vec::new()),
        }));
        let info = ops.last().unwrap();
        assert_eq!(info.key, Key::new(1000, FREE_SPACE_INFO, 1000));
        assert_eq!(
            info.edit,
            Edit::Update([2u32.to_le_bytes(), 0u32.to_le_bytes()].concat())
        );
        // Nothing left to do the second time.
        g.dirty = true;
        let mut again = Vec::new();
        free_space_ops(&mut g, &mut again);
        assert!(again.is_empty());
    }
}
