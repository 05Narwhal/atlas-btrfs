// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Names that lead to an inode: the `INODE_REF` and `INODE_EXTREF` items,
//! hard links, and symbolic links.
//!
//! Measured on kernel-made volumes (`dump-tree`, kernel 6.18.58): an inode has
//! one `INODE_REF` item per folder that names it, holding the (index, name)
//! of each of its names there. When that item has no room left, the kernel
//! puts further names in `INODE_EXTREF` items, one per name unless two names
//! hash alike: key (inode, 13, hash), body the folder, the index and the
//! name. The hash is the raw CRC32C of the name seeded with the folder's inode
//! number. The kernel allows 65535 names for an inode. A symbolic link is an
//! inode of type 0o120777 with its target as one inline file extent item
//! (size and `nbytes` the target's length, entry type 7), 4095 bytes at most.

use super::super::bytes::{le16, le64, slice};
use super::super::crc::extref_hash;
use super::super::inode::FIRST_INO;
use super::super::tree::{EXTENT_DATA, HEADER, INODE_EXTREF, INODE_REF, ITEM, Key, ROOT_ITEM};
use super::super::{invalid, limit, other, unsupported};
use super::ops::{
    Fresh, Kind, MAX_ITEMS, NAME_MAX, NameRef, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, add_entry,
    delete_inode, extent_head, find_entry, folder, inode_refs, is_empty, load_inode, make,
    must_be_changeable, must_be_free, ref_bytes, remove_entry, reserve_for, store_inode,
    valid_name, writable_subvolume,
};
use super::tx::Tx;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;

/// The directory entry type of a symbolic link.
pub(crate) const FT_SYMLINK: u8 = 7;
/// The incompatible feature that lets names live in `INODE_EXTREF` items.
const INCOMPAT_EXTENDED_IREF: u64 = 1 << 6;
/// The most names an inode has (the kernel's limit).
pub(crate) const MAX_LINKS: u32 = 65_535;
/// The longest symbolic link target (the kernel refuses 4096 bytes).
const MAX_TARGET: usize = 4095;
/// Bytes of an `INODE_EXTREF` entry before its name: folder, index, length.
const EXTREF_HEAD: usize = 18;
/// Bytes kept free in a leaf beyond what an item of the writer's making
/// takes, so that items split and join well.
const ITEM_MARGIN: usize = 512;

/// The largest item this writer makes (and grows an `INODE_REF` item to):
/// well inside what one leaf holds, so that a block of kernel-made items of
/// any size still splits.
pub(crate) fn item_cap(tx: &Tx) -> usize {
    let node = usize::try_from(tx.txn.trees().superblock().node_size).unwrap_or(4096);
    node.saturating_sub(HEADER)
        .saturating_sub(ITEM)
        .saturating_sub(ITEM_MARGIN)
}

/// The entries of an `INODE_EXTREF` item: folder, index, name.
pub(crate) fn extref_entries(data: &[u8]) -> Result<Vec<(u64, u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let parent = le64(data, at)?;
        let index = le64(data, at.saturating_add(8))?;
        let len = usize::from(le16(data, at.saturating_add(16))?);
        if len == 0 || len > NAME_MAX {
            return Err(invalid("extended inode reference name length", len as u64));
        }
        let name = slice(data, at.saturating_add(EXTREF_HEAD), len)?;
        out.push((parent, index, name.to_vec()));
        at = at.saturating_add(EXTREF_HEAD).saturating_add(len);
    }
    Ok(out)
}

fn extref_bytes(entries: &[(u64, u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (parent, index, name) in entries {
        out.extend_from_slice(&parent.to_le_bytes());
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(name);
    }
    out
}

/// Every name of `ino`: the entries of its `INODE_REF` items (one per folder)
/// and of its `INODE_EXTREF` items.
pub(crate) fn names_of(tx: &Tx, root: u64, ino: u64) -> Result<Vec<NameRef>> {
    let mut out = Vec::new();
    let items = tx.items(root, Key::new(ino, INODE_REF, 0), |k| {
        k.objectid == ino && (k.ty == INODE_REF || k.ty == INODE_EXTREF)
    })?;
    for (key, data) in items {
        let found: Vec<(u64, u64, Vec<u8>)> = if key.ty == INODE_REF {
            inode_refs(&data)?
                .into_iter()
                .map(|(index, name)| (key.offset, index, name))
                .collect()
        } else {
            extref_entries(&data)?
        };
        for (parent, index, name) in found {
            if out.len() >= MAX_ITEMS {
                return Err(limit("names of a file", MAX_ITEMS as u64));
            }
            out.push(NameRef {
                parent,
                index,
                name,
            });
        }
    }
    Ok(out)
}

/// Records that `ino` has the name `name` (directory index `index`) in `dir`.
pub(crate) fn add_back_ref(
    tx: &mut Tx,
    root: u64,
    ino: u64,
    dir: u64,
    index: u64,
    name: &[u8],
) -> Result<()> {
    let back = Key::new(ino, INODE_REF, dir);
    let new = ref_bytes(&[(index, name.to_vec())]);
    match tx.get(root, back)? {
        Some(mut data) if data.len().saturating_add(new.len()) <= item_cap(tx) => {
            data.extend_from_slice(&new);
            tx.update(root, back, &data)
        }
        // The folder's item is as large as this writer makes it.
        Some(_) => add_extref(tx, root, ino, dir, index, name),
        None => tx.insert(root, back, &new),
    }
}

fn add_extref(tx: &mut Tx, root: u64, ino: u64, dir: u64, index: u64, name: &[u8]) -> Result<()> {
    if tx.txn.trees().superblock().incompat & INCOMPAT_EXTENDED_IREF == 0 {
        return Err(unsupported(
            "more names for one file in a folder than this volume holds (it has no extended inode references)",
        ));
    }
    let hash = extref_hash(dir, name)
        .ok_or_else(|| unsupported("a folder with an inode number past 32 bits"))?;
    let key = Key::new(ino, INODE_EXTREF, u64::from(hash));
    let entry = extref_bytes(&[(dir, index, name.to_vec())]);
    match tx.get(root, key)? {
        // Another name with the same hash shares the item.
        Some(mut data) => {
            data.extend_from_slice(&entry);
            tx.update(root, key, &data)
        }
        None => tx.insert(root, key, &entry),
    }
}

/// Takes the record of the name `at` of `ino` away, wherever it is.
pub(crate) fn remove_back_ref(tx: &mut Tx, root: u64, ino: u64, at: &NameRef) -> Result<()> {
    let back = Key::new(ino, INODE_REF, at.parent);
    if let Some(data) = tx.get(root, back)? {
        let mut refs = inode_refs(&data)?;
        let before = refs.len();
        refs.retain(|(index, name)| !(*index == at.index && *name == at.name));
        if refs.len() != before {
            if refs.is_empty() {
                return tx.delete(root, back);
            }
            return tx.update(root, back, &ref_bytes(&refs));
        }
    }
    // The hashed item first, then every extended reference of the inode (a
    // folder past 32 bits has no hash this writer knows).
    let mut keys = Vec::new();
    if let Some(hash) = extref_hash(at.parent, &at.name) {
        keys.push(Key::new(ino, INODE_EXTREF, u64::from(hash)));
    }
    for round in 0..2 {
        if round == 1 {
            keys = tx
                .items(root, Key::new(ino, INODE_EXTREF, 0), |k| {
                    k.objectid == ino && k.ty == INODE_EXTREF
                })?
                .into_iter()
                .map(|(k, _)| k)
                .collect();
        }
        for key in keys.iter().copied() {
            let Some(data) = tx.get(root, key)? else {
                continue;
            };
            let mut entries = extref_entries(&data)?;
            let before = entries.len();
            entries.retain(|(p, i, n)| !(*p == at.parent && *i == at.index && *n == at.name));
            if entries.len() != before {
                if entries.is_empty() {
                    return tx.delete(root, key);
                }
                return tx.update(root, key, &extref_bytes(&entries));
            }
        }
    }
    Err(other("a name has no inode reference"))
}

/// The directory entry type of an inode of this mode.
fn ftype_of(mode: u32) -> u8 {
    match mode & S_IFMT {
        S_IFREG => 1,
        S_IFDIR => 2,
        0o020_000 => 3,
        0o060_000 => 4,
        0o010_000 => 5,
        0o140_000 => 6,
        S_IFLNK => FT_SYMLINK,
        _ => 0,
    }
}

/// One more name `name` in `dir` for the inode `ino`.
pub(crate) fn link_in(
    tx: &mut Tx,
    root: u64,
    ino: u64,
    dir: u64,
    name: &str,
    now: Timestamp,
) -> Result<()> {
    valid_name(name)?;
    writable_subvolume(tx, root)?;
    let mut inode = load_inode(tx, root, ino)?;
    if inode.is_dir() || ino == FIRST_INO {
        return Err(unsupported("a folder has one name"));
    }
    must_be_changeable(&inode)?;
    if inode.nlink() == 0 {
        return Err(Error::NotFound { node: ino });
    }
    if inode.nlink() >= MAX_LINKS {
        return Err(unsupported("a file has at most 65535 names"));
    }
    folder(tx, root, dir)?;
    must_be_free(tx, root, dir, name)?;
    tx.txn.reserve_metadata(reserve_for(tx, 0))?;
    add_entry(
        tx,
        root,
        dir,
        name.as_bytes(),
        ino,
        ftype_of(inode.mode()),
        now,
    )?;
    inode.set_nlink(inode.nlink().saturating_add(1));
    inode.touch(tx.txn.generation(), now);
    store_inode(tx, root, ino, &inode)
}

/// Removes the one name `name` of `dir`; the inode and its data go with its
/// last name.
pub(crate) fn unlink_name(
    tx: &mut Tx,
    root: u64,
    dir: u64,
    name: &str,
    now: Timestamp,
) -> Result<()> {
    writable_subvolume(tx, root)?;
    folder(tx, root, dir)?;
    let (location, _) =
        find_entry(tx, root, dir, name.as_bytes())?.ok_or(Error::NotFound { node: dir })?;
    if location.ty == ROOT_ITEM {
        return Err(unsupported("a volume or subvolume is removed on Linux"));
    }
    let ino = location.objectid;
    let mut inode = load_inode(tx, root, ino)?;
    must_be_changeable(&inode)?;
    if inode.is_dir() && !is_empty(tx, root, ino)? {
        return Err(Error::NotEmpty);
    }
    let at = names_of(tx, root, ino)?
        .into_iter()
        .find(|n| n.parent == dir && n.name == name.as_bytes())
        .ok_or_else(|| other("a name has no inode reference"))?;
    remove_entry(tx, root, ino, &at, now)?;
    let left = names_of(tx, root, ino)?.len();
    if inode.is_dir() || left == 0 {
        return delete_inode(tx, root, ino);
    }
    inode.set_nlink(inode.nlink().saturating_sub(1));
    inode.touch(tx.txn.generation(), now);
    store_inode(tx, root, ino, &inode)
}

/// The longest target this volume holds as one inline extent.
fn target_cap(tx: &Tx) -> usize {
    let sector = usize::try_from(tx.txn.trees().superblock().sector_size).unwrap_or(4096);
    MAX_TARGET
        .min(sector.saturating_sub(1))
        .min(item_cap(tx).saturating_sub(extent_head(0, 0, 0).len()))
}

/// Makes the symbolic link `name` in `dir` pointing at `target`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_link(
    tx: &mut Tx,
    root: u64,
    dir: u64,
    name: &str,
    target: &[u8],
    with: &Fresh,
    last_ino: u64,
    now: Timestamp,
) -> Result<u64> {
    if target.is_empty() || target.contains(&0) {
        return Err(unsupported(
            "a link target that is empty or holds a zero byte",
        ));
    }
    if target.len() > target_cap(tx) {
        return Err(unsupported("a link target longer than this volume holds"));
    }
    let ino = make(tx, root, dir, name, Kind::Link, with, last_ino, now)?;
    let len = target.len() as u64;
    let mut item = extent_head(tx.txn.generation(), len, 0);
    item.extend_from_slice(target);
    tx.insert(root, Key::new(ino, EXTENT_DATA, 0), &item)?;
    let mut inode = load_inode(tx, root, ino)?;
    inode.set_size(len);
    inode.set_nbytes(len);
    store_inode(tx, root, ino, &inode)?;
    Ok(ino)
}
