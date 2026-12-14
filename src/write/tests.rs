// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The tree writer against a model, against damaged blocks, and against
//! `mkfs.btrfs` volumes.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::super::chunk::{TYPE_DUP, TYPE_METADATA, TYPE_SYSTEM};
use super::super::crc::name_hash;
use super::super::csum::ChecksumKind;
use super::super::sb::{SB_OFFSETS, TreeRoot};
use super::super::synth::{self, array_entry};
use super::super::test_image::load;
use super::super::tree::{CHUNK_ITEM, INODE_ITEM, Key, NodeSource, ROOT_ITEM, Trees};
use super::super::{mount, open_trees};
use super::check;
use super::txn::{Allocator, CHUNK_TREE_ID, Event, Tree, Txn};
use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget, check_range};

const NODE: u64 = 4096;
const SYS: u64 = 0x100_0000;
const SYS_LEN: u64 = 0x1_0000;
const SYS_PHYS: u64 = 0x2_0000;
const META: u64 = 0x200_0000;
const META_LEN: u64 = 0x100_0000;
const META_PHYS: u64 = 0x4_0000;
const ROOT_LEAF: u64 = META;
const FS_LEAF: u64 = META + NODE;
const GENERATION: u64 = 7;
const CHUNK_UUID: [u8; 16] = *b"chunk tree uuid!";
const ITEM_TYPE: u8 = 24;

/// What a test volume is made with.
#[derive(Clone, Copy)]
struct Shape {
    csum: ChecksumKind,
    meta_flags: u64,
    /// The device offsets of the metadata chunk's two copies.
    stripes: [u64; 2],
    /// The device offset of the system chunk.
    sys_phys: u64,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            csum: ChecksumKind::Crc32c,
            meta_flags: TYPE_METADATA | TYPE_DUP,
            stripes: [META_PHYS, META_PHYS + META_LEN],
            sys_phys: SYS_PHYS,
        }
    }
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    buf[at..at + bytes.len()].copy_from_slice(bytes);
}

fn chunk_item(len: u64, flags: u64, stripes: &[u64]) -> Vec<u8> {
    let mut c = vec![0u8; 48 + 32 * stripes.len()];
    put(&mut c, 0, &len.to_le_bytes());
    put(&mut c, 24, &flags.to_le_bytes());
    put(&mut c, 44, &(stripes.len() as u16).to_le_bytes());
    for (i, physical) in stripes.iter().enumerate() {
        put(&mut c, 48 + 32 * i, &1u64.to_le_bytes());
        put(&mut c, 56 + 32 * i, &physical.to_le_bytes());
    }
    c
}

/// A leaf as `mkfs.btrfs` writes its header, in the committed generation.
fn leaf(shape: Shape, logical: u64, owner: u64, items: &[(Key, Vec<u8>)]) -> Vec<u8> {
    let mut b = synth::leaf(logical, items);
    put(&mut b, 0x38, &(1u64 | 1 << 56).to_le_bytes());
    put(&mut b, 0x40, &CHUNK_UUID);
    put(&mut b, 0x50, &GENERATION.to_le_bytes());
    put(&mut b, 0x58, &owner.to_le_bytes());
    shape.csum.stamp(&mut b);
    b
}

fn dir_inode() -> Vec<u8> {
    synth::inode_item(0o040_755, 0, 1)
}

fn root_item(bytenr: u64) -> Vec<u8> {
    let mut r = vec![0u8; 439];
    put(&mut r, 160, &GENERATION.to_le_bytes());
    put(&mut r, 168, &256u64.to_le_bytes());
    put(&mut r, 176, &bytenr.to_le_bytes());
    r
}

/// A volume with a SYSTEM chunk, a METADATA chunk, and a top folder.
fn volume(shape: Shape) -> Vec<u8> {
    let end = (META_PHYS + 2 * META_LEN).max(shape.sys_phys + SYS_LEN);
    let mut img = vec![0u8; end as usize];
    let sys = chunk_item(SYS_LEN, TYPE_SYSTEM, &[shape.sys_phys]);
    let copies = if shape.meta_flags & TYPE_DUP != 0 {
        2
    } else {
        1
    };
    let meta = chunk_item(META_LEN, shape.meta_flags, &shape.stripes[..copies]);
    let chunk_leaf = leaf(
        shape,
        SYS,
        CHUNK_TREE_ID,
        &[
            (Key::new(256, CHUNK_ITEM, SYS), sys.clone()),
            (Key::new(256, CHUNK_ITEM, META), meta),
        ],
    );
    put(&mut img, shape.sys_phys as usize, &chunk_leaf);
    let blocks = [
        (
            ROOT_LEAF,
            leaf(
                shape,
                ROOT_LEAF,
                1,
                &[(Key::new(5, ROOT_ITEM, 0), root_item(FS_LEAF))],
            ),
        ),
        (
            FS_LEAF,
            leaf(
                shape,
                FS_LEAF,
                5,
                &[(Key::new(256, INODE_ITEM, 0), dir_inode())],
            ),
        ),
    ];
    for (logical, block) in blocks {
        for physical in &shape.stripes[..copies] {
            put(&mut img, (physical + logical - META) as usize, &block);
        }
    }
    let array = array_entry(SYS, &sys);
    let mut sb = vec![0u8; 4096];
    let at = SB_OFFSETS[0];
    put(&mut sb, 0x20, &synth::FSID);
    put(&mut sb, 0x30, &at.to_le_bytes());
    put(&mut sb, 0x40, b"_BHRfS_M");
    put(&mut sb, 0x48, &GENERATION.to_le_bytes());
    put(&mut sb, 0x50, &ROOT_LEAF.to_le_bytes());
    put(&mut sb, 0x58, &SYS.to_le_bytes());
    let len = img.len() as u64;
    put(&mut sb, 0x70, &len.to_le_bytes());
    put(&mut sb, 0x80, &6u64.to_le_bytes());
    put(&mut sb, 0x88, &1u64.to_le_bytes());
    for field in [0x90, 0x94, 0x98, 0x9C] {
        put(&mut sb, field, &(NODE as u32).to_le_bytes());
    }
    put(&mut sb, 0xA0, &(array.len() as u32).to_le_bytes());
    let kind: u16 = match shape.csum {
        ChecksumKind::Crc32c => 0,
        ChecksumKind::XxHash64 => 1,
        ChecksumKind::Sha256 => 2,
        ChecksumKind::Blake2b => 3,
    };
    put(&mut sb, 0xC4, &kind.to_le_bytes());
    put(&mut sb, 0xC9, &1u64.to_le_bytes());
    put(&mut sb, 0x32B, &array);
    shape.csum.stamp(&mut sb);
    put(&mut img, at as usize, &sb);
    img
}

fn trees(image: Vec<u8>) -> Arc<Trees> {
    Arc::new(open_trees(Arc::new(MemTarget::new(image))).unwrap())
}

/// Free blocks handed out in order; blocks the transaction gave up again are
/// reused first.
#[derive(Default)]
struct Pool {
    free: Vec<u64>,
    /// Handed to whoever asks next, whatever it is: a wrong allocator.
    force: Option<u64>,
}

impl Pool {
    fn synthetic() -> Self {
        // The first two blocks hold the committed root and fs leaves.
        Self {
            free: (2..META_LEN / NODE)
                .rev()
                .map(|i| META + i * NODE)
                .collect(),
            force: None,
        }
    }
}

impl Allocator for Pool {
    fn tree_block(&mut self, _tree: u64) -> Result<u64> {
        if let Some(at) = self.force {
            return Ok(at);
        }
        Ok(self.free.pop().expect("the test pool is big enough"))
    }
}

const FS: Tree = Tree {
    id: 5,
    root: TreeRoot {
        bytenr: FS_LEAF,
        level: 0,
    },
};

type Model = BTreeMap<Key, Vec<u8>>;

fn walk(src: &dyn NodeSource, root: TreeRoot) -> Model {
    let mut out = Model::new();
    let mut cursor = super::super::tree::seek_ge(src, root, Key::new(0, 0, 0)).unwrap();
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item().unwrap();
        out.insert(key, data.to_vec());
        if !c.next().unwrap() {
            break;
        }
    }
    out
}

/// The addresses of every block of the tree at `root`.
fn blocks(src: &dyn NodeSource, root: TreeRoot, out: &mut BTreeSet<u64>) {
    out.insert(root.bytenr);
    let node = src.node(root.bytenr, root.level).unwrap();
    if root.level > 0 {
        for i in 0..node.len() {
            let child = TreeRoot {
                bytenr: node.child(i).unwrap(),
                level: root.level - 1,
            };
            blocks(src, child, out);
        }
    }
}

/// Applies the transaction's events to `live`, the blocks the tree uses, and
/// gives the pool back what was never committed.
fn settle(txn: &mut Txn<Pool>, live: &mut BTreeSet<u64>) {
    let generation = txn.generation();
    for event in txn.take_events() {
        match event {
            Event::Added { bytenr, .. } => assert!(live.insert(bytenr), "added twice"),
            Event::Replaced { old, new, .. } => {
                assert!(live.remove(&old.bytenr), "replaced a block not in use");
                assert!(live.insert(new), "replaced by a block in use");
            }
            Event::Dropped { block, .. } => {
                assert!(live.remove(&block.bytenr), "dropped a block not in use");
                if block.generation == generation {
                    txn.alloc.free.push(block.bytenr);
                }
            }
        }
    }
}

fn verify(txn: &Txn<Pool>, tree: &Tree, model: &Model, live: &BTreeSet<u64>) -> check::Shape {
    let shape = check::tree(txn, tree.root, 1 << 20).unwrap();
    assert_eq!(&walk(txn, tree.root), model);
    let mut reached = BTreeSet::new();
    blocks(txn, tree.root, &mut reached);
    assert_eq!(&reached, live, "the events do not describe the tree");
    assert_eq!(shape.blocks, reached.len() as u64);
    for &at in &reached {
        let node = txn.node(at, level_of(txn, at, tree.root)).unwrap();
        if node.generation().unwrap() == txn.generation() {
            assert_eq!(node.owner().unwrap(), tree.id);
            assert_eq!(node.bytenr().unwrap(), at);
            assert_eq!(node.flags().unwrap(), 1 | 1 << 56);
            assert_eq!(node.chunk_uuid().unwrap(), CHUNK_UUID);
        }
    }
    shape
}

fn level_of(src: &dyn NodeSource, at: u64, root: TreeRoot) -> u8 {
    (0..=root.level)
        .find(|&level| src.node(at, level).is_ok())
        .expect("a block of the tree")
}

fn generator(seed: u64) -> impl FnMut() -> u64 {
    let mut state = seed;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

/// Random inserts, removals and replacements, leaning towards growth or
/// towards shrinking by `grow` in 100.
fn churn(
    txn: &mut Txn<Pool>,
    tree: &mut Tree,
    model: &mut Model,
    live: &mut BTreeSet<u64>,
    next: &mut impl FnMut() -> u64,
    steps: usize,
    grow: u64,
) -> u8 {
    let mut deepest = 0;
    for step in 0..steps {
        let size = match next() % 20 {
            0 => 3000 + next() % 970,
            1 => 1000 + next() % 1000,
            _ => next() % 120,
        } as usize;
        let data: Vec<u8> = (0..size).map(|i| (i as u8) ^ (step as u8)).collect();
        let key = Key::new(1000 + next() % 5000, ITEM_TYPE, next() % 3);
        let existing: Option<Key> = {
            let from = Key::new(1000 + next() % 5000, 0, 0);
            model
                .range(from..)
                .map(|(k, _)| *k)
                .find(|k| k.ty == ITEM_TYPE)
        };
        if next() % 100 < grow {
            if let Entry::Vacant(slot) = model.entry(key) {
                txn.insert(tree, key, &data).unwrap();
                slot.insert(data);
            } else {
                assert!(txn.insert(tree, key, &data).is_err());
            }
        } else if let Some(key) = existing {
            if next().is_multiple_of(4) {
                assert!(txn.update(tree, key, &data).unwrap());
                model.insert(key, data);
            } else {
                assert!(txn.delete(tree, key).unwrap());
                model.remove(&key);
            }
        } else {
            assert!(!txn.delete(tree, key).unwrap());
            assert!(!txn.update(tree, key, &data).unwrap());
        }
        settle(txn, live);
        deepest = deepest.max(tree.root.level);
        if step % 97 == 0 {
            verify(txn, tree, model, live);
        }
    }
    verify(txn, tree, model, live);
    deepest
}

fn start(shape: Shape) -> (Txn<Pool>, Tree, Model, BTreeSet<u64>) {
    let trees = trees(volume(shape));
    let model = walk(&*trees, FS.root);
    let txn = Txn::new(trees, Pool::synthetic()).unwrap();
    (txn, FS, model, BTreeSet::from([FS_LEAF]))
}

/// Writes the transaction into a copy of the volume and reads the tree back
/// from it, from both copies of the metadata chunk.
fn written_back(txn: &mut Txn<Pool>, shape: Shape, tree: &Tree, model: &Model) {
    let target = MemTarget::new(volume(shape));
    txn.write_out(&target).unwrap();
    let image = target.into_inner();
    let again = trees(image.clone());
    assert_eq!(&walk(&*again, tree.root), model);
    check::tree(&*again, tree.root, 1 << 20).unwrap();
    // The committed volume reads as before.
    assert_eq!(walk(&*again, FS.root).len(), 1);
    let (a, b) = (shape.stripes[0] as usize, shape.stripes[1] as usize);
    let len = META_LEN as usize;
    assert!(image[a..a + len] == image[b..b + len], "the copies differ");
}

#[test]
fn random_edits_match_a_model() {
    let shape = Shape::default();
    let (mut txn, mut tree, mut model, mut live) = start(shape);
    let mut next = generator(0x9E37_79B9_7F4A_7C15);
    let deepest = churn(
        &mut txn, &mut tree, &mut model, &mut live, &mut next, 6000, 85,
    );
    assert!(deepest >= 2, "the tree never had three levels");
    churn(
        &mut txn, &mut tree, &mut model, &mut live, &mut next, 2000, 50,
    );
    written_back(&mut txn, shape, &tree, &model);
    // Shrink it again, down to the one item it started with.
    let keys: Vec<Key> = model
        .keys()
        .copied()
        .filter(|k| k.ty == ITEM_TYPE)
        .collect();
    let mut order = keys;
    for i in (1..order.len()).rev() {
        order.swap(i, (next() % (i as u64 + 1)) as usize);
    }
    for (i, key) in order.into_iter().enumerate() {
        assert!(txn.delete(&mut tree, key).unwrap());
        model.remove(&key);
        settle(&mut txn, &mut live);
        if i % 199 == 0 {
            verify(&txn, &tree, &model, &live);
        }
    }
    let shape = verify(&txn, &tree, &model, &live);
    assert_eq!((shape.items, shape.blocks, tree.root.level), (1, 1, 0));
    assert!(txn.delete(&mut tree, Key::new(256, INODE_ITEM, 0)).unwrap());
    model.clear();
    settle(&mut txn, &mut live);
    let shape = verify(&txn, &tree, &model, &live);
    assert_eq!((shape.items, shape.blocks), (0, 1));
}

#[test]
fn every_checksum_kind_writes_blocks_that_read_back() {
    for csum in [
        ChecksumKind::Crc32c,
        ChecksumKind::XxHash64,
        ChecksumKind::Sha256,
        ChecksumKind::Blake2b,
    ] {
        let shape = Shape {
            csum,
            ..Shape::default()
        };
        let (mut txn, mut tree, mut model, mut live) = start(shape);
        let mut next = generator(11);
        churn(
            &mut txn, &mut tree, &mut model, &mut live, &mut next, 300, 90,
        );
        written_back(&mut txn, shape, &tree, &model);
        // A changed byte of a written block is caught.
        let target = MemTarget::new(volume(shape));
        txn.write_out(&target).unwrap();
        let mut image = target.into_inner();
        image[(META_PHYS + tree.root.bytenr - META) as usize + 200] ^= 1;
        let damaged = trees(image);
        let err = damaged
            .read_node(tree.root.bytenr, tree.root.level)
            .unwrap_err()
            .to_string();
        assert!(err.contains("checksum"), "{}: {err}", csum.name());
    }
}

#[test]
fn keys_added_in_order_leave_full_leaves() {
    let (mut txn, mut tree, mut model, mut live) = start(Shape::default());
    for i in 0..3000u64 {
        let key = Key::new(1000 + i, ITEM_TYPE, 0);
        txn.insert(&mut tree, key, &[7u8; 75]).unwrap();
        model.insert(key, vec![7u8; 75]);
        settle(&mut txn, &mut live);
    }
    let shape = verify(&txn, &tree, &model, &live);
    // 100 bytes an item: 39 to a 4 KiB leaf.
    assert!(shape.blocks < 3000 / 39 + 6, "{shape:?}");
}

#[test]
fn a_large_item_that_fits_neither_half_takes_a_leaf_of_its_own() {
    let (mut txn, mut tree, mut model, mut live) = start(Shape::default());
    let key = |i: u64| Key::new(1000 + i, ITEM_TYPE, 0);
    let most = 4096 - 101 - 25;
    // Two items that fill a leaf, then the largest possible between them, in
    // front of them and behind them.
    for (i, size) in [(10, 1800), (30, 1800), (20, most), (5, most), (40, most)] {
        txn.insert(&mut tree, key(i), &vec![i as u8; size]).unwrap();
        model.insert(key(i), vec![i as u8; size]);
        settle(&mut txn, &mut live);
        verify(&txn, &tree, &model, &live);
    }
    assert!(txn.insert(&mut tree, key(50), &vec![0; most + 1]).is_err());
    // Growing an item past its leaf splits it the same way.
    assert!(txn.update(&mut tree, key(10), &vec![1; most]).unwrap());
    model.insert(key(10), vec![1; most]);
    settle(&mut txn, &mut live);
    verify(&txn, &tree, &model, &live);
}

/// The error of the first edit of the fs tree of `image`.
fn refused(image: Vec<u8>) -> String {
    let trees = trees(image);
    let root = {
        let item = trees
            .find(trees.superblock().root, Key::new(5, ROOT_ITEM, 0))
            .unwrap()
            .unwrap();
        let data = item.item().unwrap().1.to_vec();
        TreeRoot {
            bytenr: u64::from_le_bytes(data[176..184].try_into().unwrap()),
            level: data[238],
        }
    };
    let mut tree = Tree { id: 5, root };
    let mut txn = Txn::new(trees, Pool::synthetic()).unwrap();
    txn.insert(&mut tree, Key::new(1000, ITEM_TYPE, 0), b"x")
        .unwrap_err()
        .to_string()
}

/// A volume whose fs leaf was changed by `damage` and sealed again.
fn with_fs_leaf(damage: impl Fn(&mut [u8])) -> Vec<u8> {
    let shape = Shape::default();
    let mut img = volume(shape);
    for physical in shape.stripes {
        let at = (physical + NODE) as usize;
        let block = &mut img[at..at + NODE as usize];
        damage(block);
        shape.csum.stamp(block);
    }
    img
}

#[test]
fn damaged_blocks_are_refused_before_editing() {
    // The item's data no longer ends at the end of the block: readable, but
    // an edit would move bytes that are not the item's.
    let gapped = with_fs_leaf(|b| b[101 + 17] -= 1);
    assert!(refused(gapped).contains("not packed"));
    // A block written after the superblock that reaches it.
    let future = with_fs_leaf(|b| put(b, 0x50, &(GENERATION + 1).to_le_bytes()));
    assert!(refused(future).contains("future"));

    // A root with one child whose parent records another generation or key.
    let two_levels = |generation: u64, first: Key| {
        let shape = Shape::default();
        let mut img = volume(shape);
        // The last block the pool would hand out.
        let top = META + META_LEN - NODE;
        let mut node = synth::internal(top, 1, &[(first, FS_LEAF)]);
        put(&mut node, 0x50, &GENERATION.to_le_bytes());
        put(&mut node, 101 + 25, &generation.to_le_bytes());
        shape.csum.stamp(&mut node);
        let mut root = root_item(top);
        root[238] = 1;
        let root = leaf(shape, ROOT_LEAF, 1, &[(Key::new(5, ROOT_ITEM, 0), root)]);
        for physical in shape.stripes {
            put(&mut img, (physical + META_LEN - NODE) as usize, &node);
            put(&mut img, physical as usize, &root);
        }
        img
    };
    let first = Key::new(256, INODE_ITEM, 0);
    assert!(refused(two_levels(GENERATION - 1, first)).contains("parent disagrees"));
    let wrong = Key::new(255, INODE_ITEM, 0);
    assert!(refused(two_levels(GENERATION, wrong)).contains("first key"));
}

#[test]
fn wrong_addresses_and_chunks_are_refused() {
    let insert = |shape: Shape, force: Option<u64>| {
        let trees = trees(volume(shape));
        let mut pool = Pool::synthetic();
        pool.force = force;
        let mut tree = FS;
        Txn::new(trees, pool)?.insert(&mut tree, Key::new(1000, ITEM_TYPE, 0), b"x")
    };
    insert(Shape::default(), None).unwrap();
    for (force, why) in [
        (META + 17, "unaligned"),
        (0, "nothing"),
        (SYS + NODE, "wrong chunk type"),
        (META + META_LEN, "outside every chunk"),
        (FS_LEAF, "the block being copied"),
    ] {
        assert!(insert(Shape::default(), Some(force)).is_err(), "{why}");
    }
    // After a failed edit nothing of the transaction can be written.
    let target = MemTarget::new(volume(Shape::default()));
    let mut pool = Pool::synthetic();
    pool.force = Some(FS_LEAF);
    let mut txn = Txn::new(trees(volume(Shape::default())), pool).unwrap();
    let mut tree = FS;
    let key = Key::new(1000, ITEM_TYPE, 0);
    assert!(txn.insert(&mut tree, key, b"x").is_err());
    txn.alloc.force = None;
    assert!(txn.insert(&mut tree, key, b"x").is_err());
    assert!(txn.write_out(&target).is_err());
    assert!(target.snapshot() == volume(Shape::default()));
    // RAID1 on one device, two copies on the same bytes, a copy past the end.
    let shape = Shape::default();
    for bad in [
        Shape {
            meta_flags: TYPE_METADATA | 1 << 4,
            ..shape
        },
        Shape {
            stripes: [META_PHYS, META_PHYS],
            ..shape
        },
    ] {
        assert!(insert(bad, None).is_err());
    }
    // A chunk that covers the first superblock: no block may be placed there.
    let over = Shape {
        meta_flags: TYPE_METADATA,
        stripes: [0, 0],
        sys_phys: META_PHYS + 2 * META_LEN,
        ..shape
    };
    let mut pool = Pool::synthetic();
    pool.force = Some(META + SB_OFFSETS[0]);
    let mut txn = Txn::new(trees(volume(over)), pool).unwrap();
    let mut tree = FS;
    let err = txn
        .insert(&mut tree, Key::new(1000, ITEM_TYPE, 0), b"x")
        .unwrap_err()
        .to_string();
    assert!(err.contains("superblock"), "{err}");
}

/// A target over a volume that keeps writes apart and remembers where they
/// went.
struct Overlay {
    base: Arc<dyn BlockSource>,
    writes: Mutex<Vec<(u64, Vec<u8>)>>,
}

impl BlockSource for Overlay {
    fn len(&self) -> u64 {
        self.base.len()
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.base.read_at(offset, buf)?;
        let end = offset + buf.len() as u64;
        for (at, bytes) in self.writes.lock().unwrap().iter() {
            let from = offset.max(*at);
            let to = end.min(at + bytes.len() as u64);
            if from < to {
                buf[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&bytes[(from - at) as usize..(to - at) as usize]);
            }
        }
        Ok(())
    }
}

impl BlockTarget for Overlay {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        self.writes.lock().unwrap().push((offset, buf.to_vec()));
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Every tree of a real volume: its id and root.
fn all_trees(trees: &Trees) -> Vec<Tree> {
    let sb = trees.superblock();
    let mut out = vec![
        Tree {
            id: 1,
            root: sb.root,
        },
        Tree {
            id: CHUNK_TREE_ID,
            root: sb.chunk_root,
        },
    ];
    for (key, data) in walk(trees, sb.root) {
        if key.ty == ROOT_ITEM {
            out.push(Tree {
                id: key.objectid,
                root: TreeRoot {
                    bytenr: u64::from_le_bytes(data[176..184].try_into().unwrap()),
                    level: data[238],
                },
            });
        }
    }
    out
}

/// A pool of the metadata blocks no tree of a real volume uses, and the
/// blocks they do use.
fn real_pool(trees: &Trees) -> (Pool, BTreeSet<u64>) {
    let mut used = BTreeSet::new();
    for tree in all_trees(trees) {
        blocks(trees, tree.root, &mut used);
    }
    let size = u64::from(trees.superblock().node_size);
    let mut free = Vec::new();
    for (start, len, flags) in trees.chunks().ranges() {
        if flags & TYPE_METADATA == 0 {
            continue;
        }
        let mut at = start;
        while at + size <= start + len && free.len() < 4000 {
            let copies = trees.chunks().copies(at, size).unwrap();
            let over_super = copies.at.into_iter().flatten().any(|p| {
                SB_OFFSETS
                    .iter()
                    .any(|&sb| p < sb + (64 << 10) && p + size > sb)
            });
            if !used.contains(&at) && !over_super {
                free.push(at);
            }
            at += size;
        }
    }
    free.reverse();
    (Pool { free, force: None }, used)
}

#[test]
fn edits_of_a_real_volume_leave_it_untouched_until_a_superblock_says_otherwise() {
    for name in ["main", "tiny"] {
        let base = load(name);
        let before = Arc::new(open_trees(base.clone()).unwrap());
        let (pool, used) = real_pool(&before);
        let fs = all_trees(&before).into_iter().find(|t| t.id == 5).unwrap();
        let mut tree = fs;
        let mut model = walk(&*before, fs.root);
        let original = model.clone();
        let mut live = BTreeSet::new();
        blocks(&*before, fs.root, &mut live);
        let overlay = Arc::new(Overlay {
            base: base.clone(),
            writes: Mutex::new(Vec::new()),
        });
        let trees = Arc::new(open_trees(overlay.clone()).unwrap());
        let mut txn = Txn::new(trees.clone(), pool).unwrap();
        // Add many items, then remove some of the files' own.
        for i in 0..1500u64 {
            let key = Key::new(1_000_000 + i * 7 % 1500, ITEM_TYPE, 0);
            let data = vec![i as u8; (i % 200) as usize];
            txn.insert(&mut tree, key, &data).unwrap();
            model.insert(key, data);
            settle(&mut txn, &mut live);
        }
        let victims: Vec<Key> = original.keys().copied().step_by(3).collect();
        for key in victims {
            assert!(txn.delete(&mut tree, key).unwrap(), "{name}");
            model.remove(&key);
            settle(&mut txn, &mut live);
        }
        check::tree(&txn, tree.root, 1 << 20).unwrap();
        assert_eq!(walk(&txn, tree.root), model, "{name}");
        txn.write_out(&*overlay).unwrap();

        // Nothing a committed tree or superblock occupies was written.
        let size = u64::from(trees.superblock().node_size);
        let mut occupied: Vec<(u64, u64)> = SB_OFFSETS.iter().map(|&at| (at, at + 4096)).collect();
        for &at in &used {
            let copies = trees.chunks().copies(at, size).unwrap();
            occupied.extend(copies.at.into_iter().flatten().map(|p| (p, p + size)));
        }
        let writes = overlay.writes.lock().unwrap().clone();
        assert!(!writes.is_empty());
        for (at, bytes) in &writes {
            let end = at + bytes.len() as u64;
            assert!(
                occupied.iter().all(|&(from, to)| end <= from || *at >= to),
                "{name}: wrote over the committed volume at {at}"
            );
        }
        let after = Arc::new(open_trees(overlay.clone()).unwrap());
        assert_eq!(walk(&*after, fs.root), original, "{name}");
        assert_eq!(walk(&*after, tree.root), model, "{name}");
        mount(overlay).unwrap();
    }
}

/// Extended attribute `i` of the top folder, with a value of `len` bytes.
fn xattr(i: u64, len: usize) -> (Key, Vec<u8>) {
    let name = format!("user.b1-{i:05}");
    let key = Key::new(256, 24, u64::from(name_hash(name.as_bytes())));
    let mut data = vec![0u8; 17];
    data.extend_from_slice(&8u64.to_le_bytes());
    data.extend_from_slice(&(len as u16).to_le_bytes());
    data.extend_from_slice(&(name.len() as u16).to_le_bytes());
    data.push(8);
    data.extend_from_slice(name.as_bytes());
    data.extend(std::iter::repeat_n(b'v', len));
    (key, data)
}

/// For the outside checker: copies of a `mkfs.btrfs` image get a new fs tree
/// and a superblock that points at it, so `btrfs inspect-internal dump-tree
/// -t 5` reads blocks this writer made. Not a commit: the extent tree does
/// not know the new blocks.
///
/// `DISK_ATLAS_BTRFS_EDIT=<image to change>`; prints the fs tree's items.
#[test]
#[ignore = "edits an image file in place, for the outside checker"]
fn edit_an_image_for_dump_tree() {
    let path = std::env::var("DISK_ATLAS_BTRFS_EDIT").expect("DISK_ATLAS_BTRFS_EDIT");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let trees = Arc::new(open_trees(target.clone()).unwrap());
    let sb = trees.superblock().clone();
    let (pool, _) = real_pool(&trees);
    let mut fs = all_trees(&trees).into_iter().find(|t| t.id == 5).unwrap();
    let mut root = Tree {
        id: 1,
        root: sb.root,
    };
    let mut txn = Txn::new(trees, pool).unwrap();
    // Extended attributes of the top folder: real items, which the checker's
    // pass over the file trees accepts.
    let limit = (sb.node_size as usize / 2).min(1500);
    for i in 0..1200u64 {
        let (key, data) = xattr(i, 40 + (i % 300) as usize);
        txn.insert(&mut fs, key, &data).unwrap();
    }
    for i in (0..900u64).filter(|i| i % 3 != 0) {
        assert!(txn.delete(&mut fs, xattr(i, 0).0).unwrap());
    }
    for i in (900..1200u64).step_by(2) {
        let (key, data) = xattr(i, limit);
        assert!(txn.update(&mut fs, key, &data).unwrap());
    }
    let key = Key::new(5, ROOT_ITEM, 0);
    let mut item = txn.get(&root, key).unwrap().unwrap();
    let generation = txn.generation().to_le_bytes();
    put(&mut item, 160, &generation);
    put(&mut item, 176, &fs.root.bytenr.to_le_bytes());
    item[238] = fs.root.level;
    put(&mut item, 239, &generation);
    assert!(txn.update(&mut root, key, &item).unwrap());
    let shape = check::tree(&txn, fs.root, 1 << 20).unwrap();
    check::tree(&txn, root.root, 1 << 20).unwrap();
    txn.write_out(&*target).unwrap();
    target.flush().unwrap();
    for at in SB_OFFSETS {
        if at + 4096 > target.len() {
            continue;
        }
        let mut block = vec![0u8; 4096];
        target.read_at(at, &mut block).unwrap();
        put(&mut block, 0x48, &generation);
        put(&mut block, 0x50, &root.root.bytenr.to_le_bytes());
        block[0xC6] = root.root.level;
        sb.csum.stamp(&mut block);
        target.write_at(at, &block).unwrap();
    }
    target.flush().unwrap();
    #[allow(clippy::print_stdout)]
    {
        println!(
            "fs tree {} level {} blocks {} items {} root tree {} generation {}",
            fs.root.bytenr,
            fs.root.level,
            shape.blocks,
            shape.items,
            root.root.bytenr,
            txn.generation()
        );
    }
}

/// `DISK_ATLAS_BTRFS_IMAGES=<folder>`: every `.img` in it mounts, every block
/// of every tree passes the checksum and the structural check.
#[test]
#[ignore = "reads image files named by DISK_ATLAS_BTRFS_IMAGES"]
fn reference_images_pass_the_check() {
    let dir = std::env::var("DISK_ATLAS_BTRFS_IMAGES").expect("DISK_ATLAS_BTRFS_IMAGES");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "img") {
            continue;
        }
        let source = Arc::new(atlas_fs_core::io::file::FileSource::open(&path).unwrap());
        let volume = mount(source.clone()).unwrap();
        let trees = open_trees(source).unwrap();
        let mut total = 0;
        for tree in all_trees(&trees) {
            let shape = check::tree(&trees, tree.root, 1 << 20)
                .unwrap_or_else(|e| panic!("{}: tree {}: {e}", path.display(), tree.id));
            total += shape.blocks;
        }
        #[allow(clippy::print_stdout)]
        {
            println!(
                "{}: {} {total} blocks sound",
                path.display(),
                volume.checksum_kind().name()
            );
        }
        seen += 1;
    }
    assert!(seen > 0);
}

/// Data extents through the space bookkeeping, judged by the oracle only (the
/// file extent items that make them reachable are B3's).
fn data_round_trip(
    txn: &mut Txn<super::space::Space>,
    roots: &mut super::roots::Roots,
    trees: &Trees,
) {
    use super::dataref::{DataRef, add_data_ref, drop_data_ref};
    use super::space::settle;
    let before = txn.alloc.bytes_used();
    // More than the data group holds: a new data chunk, mapped at once.
    let big_len = 20 << 20;
    let big = txn.alloc_data(big_len).unwrap();
    assert!(txn.copies(big, big_len).is_ok());
    let big_ref = DataRef {
        root: 5,
        ino: 900,
        offset: 0,
    };
    add_data_ref(txn, roots, big, big_len, big_ref, 1).unwrap();
    let mut got = Vec::new();
    for i in 0..40u64 {
        let len = 4096 * (1 + i % 7);
        let at = txn.alloc_data(len).unwrap();
        let r = DataRef {
            root: 5,
            ino: 257 + i,
            offset: 0,
        };
        add_data_ref(txn, roots, at, len, r, 1).unwrap();
        if i % 4 == 0 {
            add_data_ref(
                txn,
                roots,
                at,
                len,
                DataRef {
                    root: 5,
                    ino: 400 + i,
                    offset: 4096,
                },
                1,
            )
            .unwrap();
        }
        got.push((at, len, r, i % 4 == 0));
    }
    settle(txn, roots).unwrap();
    check::space_with(txn, trees, roots, None, false)
        .unwrap_or_else(|e| panic!("after adding data: {e}"));
    assert!(txn.alloc.bytes_used() > before);
    for (at, len, r, two) in got {
        let last = drop_data_ref(txn, roots, at, len, r, 1).unwrap();
        assert_eq!(last, !two);
        if last {
            txn.alloc.release_data(at, len, true).unwrap();
        }
    }
    assert!(drop_data_ref(txn, roots, big, big_len, big_ref, 1).unwrap());
    txn.alloc.release_data(big, big_len, true).unwrap();
    settle(txn, roots).unwrap();
    check::space_with(txn, trees, roots, None, false)
        .unwrap_or_else(|e| panic!("after dropping data: {e}"));
}

/// The fs tree of an image `mkfs.btrfs` made, edited through the space
/// bookkeeping: the extent tree, block group items, free space tree and root
/// items follow, and the superblocks point at the result, so the outside
/// checker can judge a volume this writer changed.
///
/// `DISK_ATLAS_BTRFS_B2=<image to change>`; `DISK_ATLAS_BTRFS_B2_ROUNDS`
/// (default 1) repeats the edit in as many transactions, each committed.
#[test]
#[ignore = "edits an image file in place, for the outside checker"]
fn b2_edit_an_image() {
    use super::roots::{FS_TREE_ID, Roots};
    use super::space::{Space, settle};
    let path = std::env::var("DISK_ATLAS_BTRFS_B2").expect("DISK_ATLAS_BTRFS_B2");
    let rounds: u64 = std::env::var("DISK_ATLAS_BTRFS_B2_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    for round in 0..rounds {
        let trees = Arc::new(open_trees(target.clone()).unwrap());
        let sb = trees.superblock().clone();
        let mut roots = Roots::load(&trees).unwrap();
        check::space(&*trees, &trees, &roots, Some(sb.bytes_used)).unwrap_or_else(|e| {
            panic!("round {round}: the volume as mkfs or the last commit left it: {e}")
        });
        let space = Space::load(&trees, &roots).unwrap();
        let mut txn = Txn::new(trees.clone(), space).unwrap();
        let mut fs = roots.get(FS_TREE_ID).unwrap();
        let limit = (sb.node_size as usize / 2).min(1500);
        let base = round * 2000;
        for i in 0..1200u64 {
            let (key, data) = xattr(base + i, 40 + (i % 300) as usize);
            txn.insert(&mut fs, key, &data).unwrap();
        }
        for i in (0..900u64).filter(|i| i % 3 != 0) {
            assert!(txn.delete(&mut fs, xattr(base + i, 0).0).unwrap());
        }
        for i in (900..1200u64).step_by(2) {
            let (key, data) = xattr(base + i, limit);
            assert!(txn.update(&mut fs, key, &data).unwrap());
        }
        let fill: u64 = std::env::var("DISK_ATLAS_BTRFS_B2_FILL")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        for i in 0..fill {
            let (key, data) = xattr(1_000_000 + round * fill + i, limit);
            txn.insert(&mut fs, key, &data).unwrap();
        }
        *roots.tree_mut(FS_TREE_ID).unwrap() = fs;
        if std::env::var("DISK_ATLAS_BTRFS_B2_DATA").is_ok() {
            data_round_trip(&mut txn, &mut roots, &trees);
            return;
        }
        settle(&mut txn, &mut roots).unwrap();
        check::space(&txn, &trees, &roots, Some(txn.alloc.bytes_used()))
            .unwrap_or_else(|e| panic!("round {round}: after settling: {e}"));
        for tree in roots.all() {
            check::tree(&txn, tree.root, 1 << 20)
                .unwrap_or_else(|e| panic!("round {round}: tree {}: {e}", tree.id));
        }
        txn.write_out(&*target).unwrap();
        target.flush().unwrap();
        let generation = txn.generation().to_le_bytes();
        let root = roots.get(1).unwrap().root;
        let chunk = roots.get(CHUNK_TREE_ID).unwrap().root;
        let used = txn.alloc.bytes_used();
        let chunk_generation = txn
            .node(chunk.bytenr, chunk.level)
            .unwrap()
            .generation()
            .unwrap();
        for at in SB_OFFSETS {
            if at + 4096 > target.len() {
                continue;
            }
            let mut block = vec![0u8; 4096];
            target.read_at(at, &mut block).unwrap();
            put(&mut block, 0x48, &generation);
            put(&mut block, 0x50, &root.bytenr.to_le_bytes());
            put(&mut block, 0x58, &chunk.bytenr.to_le_bytes());
            put(&mut block, 0x78, &used.to_le_bytes());
            put(&mut block, 0xD9, &txn.alloc.device_used().to_le_bytes());
            put(&mut block, 0xA4, &chunk_generation.to_le_bytes());
            block[0xC6] = root.level;
            block[0xC7] = chunk.level;
            sb.csum.stamp(&mut block);
            target.write_at(at, &block).unwrap();
        }
        target.flush().unwrap();
        #[allow(clippy::print_stdout)]
        {
            println!(
                "round {round}: generation {} used {used} fs tree {}",
                txn.generation(),
                roots.get(FS_TREE_ID).unwrap().root.bytenr
            );
        }
    }
}
