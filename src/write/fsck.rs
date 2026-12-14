// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writer's consistency check: every tree's structure, the space
//! bookkeeping (see [`super::check`]), and in each subvolume the facts that
//! must agree: the two directory items and the inode reference of every name,
//! folder sizes, link counts, `nbytes`, the reference counts of data extents
//! and the checksum coverage of their bytes. It reads the volume and changes
//! nothing. Copy on write leaves nothing half done after a cut, so every
//! finding is damage.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::super::bytes::{le64, u8_at};
use super::super::crc::{extref_hash, name_hash};
use super::super::inode::{FIRST_INO, dir_recs, xattr_recs};
use super::super::tree::{
    DIR_INDEX, DIR_ITEM, EXTENT_DATA, INODE_EXTREF, INODE_ITEM, INODE_REF, Key, Trees, XATTR_ITEM,
};
use super::check;
use super::compress::{INCOMPAT_LZO, INCOMPAT_ZSTD};
use super::links::extref_entries;
use super::ops::{
    CSUM_OBJECT, CSUM_TREE_ID, EXTENT_CSUM, InodeItem, NODATASUM, S_IFLNK, S_IFMT, inode_refs, per,
};
use super::roots::{EXTENT_TREE_ID, FS_TREE_ID};
use super::space::{EXTENT_ITEM, FLAG_DATA};
use super::tx::Tx;
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{CheckReport, ProblemKind};

/// The object id of orphan items.
const ORPHAN_OBJECT: u64 = 0_u64.wrapping_sub(5);
const ORPHAN_ITEM: u8 = 48;
/// The most inodes and extents of one subvolume the check holds.
const MAX_HELD: usize = 1 << 24;

fn problem(report: &mut CheckReport, message: String) {
    report.add(ProblemKind::Damage, message);
}

/// One name as a directory item or a reference records it.
type Name = (u64, u64, Vec<u8>);

#[derive(Default)]
struct Subvolume {
    inodes: BTreeMap<u64, InodeItem>,
    /// (folder, index, name) to the inode it points at, from `DIR_INDEX`.
    index: BTreeMap<Name, u64>,
    /// (folder, inode, name) from `DIR_ITEM`.
    hashed: BTreeSet<Name>,
    /// (folder, index, name) to the inode, from `INODE_REF`.
    back: BTreeMap<Name, u64>,
    extents: Vec<(Key, Vec<u8>)>,
    orphans: BTreeSet<u64>,
    /// (inode, name) of every extended attribute.
    xattrs: BTreeSet<(u64, Vec<u8>)>,
}

fn read_subvolume(tx: &Tx, id: u64, report: &mut CheckReport) -> Result<Subvolume> {
    let mut v = Subvolume::default();
    let root = tx.roots.get(id)?;
    let mut cursor = tx.txn.seek_ge(&root, Key::new(0, 0, 0))?;
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item()?;
        match key.ty {
            INODE_ITEM => {
                v.inodes
                    .insert(key.objectid, InodeItem::parse(data.to_vec())?);
            }
            DIR_INDEX | DIR_ITEM => {
                for rec in dir_recs(data) {
                    let rec = rec?;
                    // Subvolume entries are another tree's.
                    if rec.location.ty != INODE_ITEM {
                        continue;
                    }
                    if key.ty == DIR_INDEX {
                        v.index.insert(
                            (key.objectid, key.offset, rec.name.to_vec()),
                            rec.location.objectid,
                        );
                    } else {
                        v.hashed
                            .insert((key.objectid, rec.location.objectid, rec.name.to_vec()));
                    }
                }
            }
            // The top folder names itself "..".
            INODE_REF if key.objectid != key.offset => {
                for (index, name) in inode_refs(data)? {
                    v.back.insert((key.offset, index, name), key.objectid);
                }
            }
            INODE_EXTREF => {
                for (parent, index, name) in extref_entries(data)? {
                    if let Some(hash) = extref_hash(parent, &name)
                        && u64::from(hash) != key.offset
                    {
                        problem(
                            report,
                            format!(
                                "{id}: inode {} has a name whose extended reference is under the wrong hash",
                                key.objectid
                            ),
                        );
                    }
                    v.back.insert((parent, index, name), key.objectid);
                }
            }
            XATTR_ITEM => {
                for rec in xattr_recs(data) {
                    let rec = rec?;
                    if u64::from(name_hash(rec.name)) != key.offset {
                        problem(
                            report,
                            format!(
                                "{id}: an attribute of inode {} is under the wrong hash",
                                key.objectid
                            ),
                        );
                    }
                    if !v.xattrs.insert((key.objectid, rec.name.to_vec())) {
                        problem(
                            report,
                            format!("{id}: inode {} has an attribute twice", key.objectid),
                        );
                    }
                }
            }
            EXTENT_DATA => v.extents.push((key, data.to_vec())),
            ORPHAN_ITEM if key.objectid == ORPHAN_OBJECT => {
                v.orphans.insert(key.offset);
            }
            _ => {}
        }
        if v.inodes.len().saturating_add(v.extents.len()) > MAX_HELD {
            problem(
                report,
                format!("subvolume {id}: more items than the check holds"),
            );
            break;
        }
        if !c.next()? {
            break;
        }
    }
    Ok(v)
}

/// Data extents as the file extent items use them.
#[derive(Default)]
struct Used {
    /// (address, length) to the number of file extent items.
    refs: BTreeMap<(u64, u64), u64>,
    /// Extents whose bytes need checksums.
    summed: BTreeSet<(u64, u64)>,
    /// The incompat bits the compression of those extents needs.
    needs: u64,
}

fn names(id: u64, v: &Subvolume, report: &mut CheckReport) {
    let mut links: BTreeMap<u64, u32> = BTreeMap::new();
    let mut sizes: BTreeMap<u64, u64> = BTreeMap::new();
    for ((dir, index, name), &ino) in &v.index {
        let shown = String::from_utf8_lossy(name);
        if !v.inodes.contains_key(&ino) {
            problem(
                report,
                format!("{id}: \"{shown}\" points at inode {ino}, which is not there"),
            );
        }
        if v.back.get(&(*dir, *index, name.clone())) != Some(&ino) {
            problem(
                report,
                format!("{id}: \"{shown}\" in {dir} has no inode reference"),
            );
        }
        if !v.hashed.contains(&(*dir, ino, name.clone())) {
            problem(
                report,
                format!("{id}: \"{shown}\" in {dir} has no hashed directory item"),
            );
        }
        let n = links.entry(ino).or_insert(0);
        *n = n.saturating_add(1);
        let s = sizes.entry(*dir).or_insert(0);
        *s = s.saturating_add((name.len() as u64).saturating_mul(2));
    }
    if v.hashed.len() != v.index.len() || v.back.len() != v.index.len() {
        problem(
            report,
            format!(
                "{id}: {} index entries, {} hashed entries, {} references",
                v.index.len(),
                v.hashed.len(),
                v.back.len()
            ),
        );
    }
    for (ino, _) in &v.xattrs {
        if !v.inodes.contains_key(ino) {
            problem(
                report,
                format!("{id}: an attribute of inode {ino}, which is not there"),
            );
        }
    }
    for (&ino, inode) in &v.inodes {
        report.checked = report.checked.saturating_add(1);
        if v.orphans.contains(&ino) {
            continue;
        }
        let named = links.get(&ino).copied().unwrap_or(0);
        if inode.is_dir() {
            let want = sizes.get(&ino).copied().unwrap_or(0);
            // A folder that holds subvolumes counts their names too.
            if inode.size() < want {
                problem(
                    report,
                    format!(
                        "{id}: folder {ino} says size {}, its names make {want}",
                        inode.size()
                    ),
                );
            }
            if ino != FIRST_INO && (named != 1 || inode.nlink() != 1) {
                problem(
                    report,
                    format!(
                        "{id}: folder {ino} has {named} names and link count {}",
                        inode.nlink()
                    ),
                );
            }
        } else if named != inode.nlink() || named == 0 {
            problem(
                report,
                format!(
                    "{id}: inode {ino} has {named} names and link count {}",
                    inode.nlink()
                ),
            );
        }
    }
}

fn data(id: u64, v: &Subvolume, used: &mut Used, report: &mut CheckReport) -> Result<()> {
    let mut bytes: BTreeMap<u64, u64> = BTreeMap::new();
    let mut items: BTreeMap<u64, (u64, u8)> = BTreeMap::new();
    for (key, item) in &v.extents {
        let Some(inode) = v.inodes.get(&key.objectid) else {
            problem(
                report,
                format!("{id}: data of inode {}, which is not there", key.objectid),
            );
            continue;
        };
        let kind = u8_at(item, 20)?;
        match u8_at(item, 16)? {
            0 | 1 => {}
            2 => used.needs |= INCOMPAT_LZO,
            3 => used.needs |= INCOMPAT_ZSTD,
            other => problem(
                report,
                format!(
                    "{id}: inode {} has data compressed with an unknown kind {other}",
                    key.objectid
                ),
            ),
        }
        let seen = items.entry(key.objectid).or_insert((0, kind));
        seen.0 = seen.0.saturating_add(1);
        let n = bytes.entry(key.objectid).or_insert(0);
        if kind == 0 {
            *n = n.saturating_add(le64(item, 8)?);
            continue;
        }
        let (at, len) = (le64(item, 21)?, le64(item, 29)?);
        if at == 0 {
            continue;
        }
        *n = n.saturating_add(le64(item, 45)?);
        let r = used.refs.entry((at, len)).or_insert(0);
        *r = r.saturating_add(1);
        if kind == 1 && inode.flags() & NODATASUM == 0 {
            used.summed.insert((at, len));
        }
    }
    for (&ino, inode) in &v.inodes {
        let have = bytes.get(&ino).copied().unwrap_or(0);
        if !inode.is_dir() && inode.nbytes() != have {
            problem(
                report,
                format!(
                    "{id}: inode {ino} says {} bytes in extents, they make {have}",
                    inode.nbytes()
                ),
            );
        }
        if inode.mode() & S_IFMT == S_IFLNK {
            let (count, kind) = items.get(&ino).copied().unwrap_or((0, 1));
            if count != 1 || kind != 0 || inode.size() != have {
                problem(
                    report,
                    format!("{id}: link {ino} is not one inline target of its size"),
                );
            }
        }
    }
    Ok(())
}

/// Whether `[from, to)` lies inside one of the sorted, separate `ranges`.
fn inside(ranges: &[(u64, u64)], from: u64, to: u64) -> bool {
    let i = ranges.partition_point(|r| r.0 <= from);
    i.checked_sub(1)
        .and_then(|i| ranges.get(i))
        .is_some_and(|r| r.1 >= to)
}

fn extents_and_sums(tx: &Tx, used: &Used, report: &mut CheckReport) -> Result<()> {
    let extent = tx.roots.get(EXTENT_TREE_ID)?;
    let mut recorded: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut cursor = tx.txn.seek_ge(&extent, Key::new(0, 0, 0))?;
    while let Some(c) = cursor.as_mut() {
        let (key, data) = c.item()?;
        if key.ty == EXTENT_ITEM && le64(data, 16)? & FLAG_DATA != 0 {
            recorded.insert((key.objectid, key.offset), le64(data, 0)?);
        }
        if !c.next()? {
            break;
        }
    }
    for &(at, len) in used.refs.keys() {
        match recorded.get(&(at, len)) {
            // How the references add up is the back-reference check of the
            // space bookkeeping: snapshots share leaves.
            Some(_) => {}
            None => problem(report, format!("data extent {at}+{len} has no extent item")),
        }
    }
    for &(at, len) in recorded.keys() {
        if !used.refs.contains_key(&(at, len)) {
            problem(
                report,
                format!("data extent {at}+{len} is recorded and no file names it"),
            );
        }
    }
    // The checksum tree: its ranges, in order and apart.
    let sb = tx.txn.trees().superblock();
    let sector = u64::from(sb.sector_size);
    let one = sb.csum.len().max(1);
    let mut covered: Vec<(u64, u64)> = Vec::new();
    let items = tx.items(CSUM_TREE_ID, Key::new(CSUM_OBJECT, EXTENT_CSUM, 0), |k| {
        k.objectid == CSUM_OBJECT && k.ty == EXTENT_CSUM
    })?;
    for (key, data) in items {
        let len = per(data.len(), one).saturating_mul(sector);
        let end = key.offset.saturating_add(len);
        match covered.last_mut() {
            Some(last) if last.1 > key.offset => problem(
                report,
                format!("checksums at {} overlap the item before", key.offset),
            ),
            Some(last) if last.1 == key.offset => last.1 = end,
            _ => covered.push((key.offset, end)),
        }
    }
    for &(at, len) in &used.summed {
        if !inside(&covered, at, at.saturating_add(len)) {
            problem(report, format!("data extent {at}+{len} lacks checksums"));
        }
    }
    let mut held: Vec<(u64, u64)> = Vec::new();
    for &(at, len) in recorded.keys() {
        let end = at.saturating_add(len);
        match held.last_mut() {
            Some(last) if last.1 >= at => last.1 = last.1.max(end),
            _ => held.push((at, end)),
        }
    }
    for &(from, to) in &covered {
        if !inside(&held, from, to) {
            problem(
                report,
                format!("checksums for {from}..{to}, which holds no data extent"),
            );
        }
    }
    Ok(())
}

pub(crate) fn check(trees: Arc<Trees>) -> Result<CheckReport> {
    let tx = Tx::begin(Arc::clone(&trees))?;
    let mut report = CheckReport::default();
    let sb = trees.superblock();
    let most = trees
        .device_len()
        .checked_div(u64::from(sb.node_size))
        .unwrap_or(0);
    for tree in tx.roots.all() {
        if let Err(e) = check::tree(&tx.txn, tree.root, most) {
            problem(&mut report, format!("tree {}: {e}", tree.id));
        }
    }
    if !report.is_clean() {
        return Ok(report);
    }
    if let Err(e) = check::space(&tx.txn, &trees, &tx.roots, Some(sb.bytes_used)) {
        problem(&mut report, format!("space: {e}"));
    }
    let mut used = Used::default();
    let ids: Vec<u64> = tx
        .roots
        .all()
        .map(|t| t.id)
        .filter(|&id| id == FS_TREE_ID || (FIRST_INO..0_u64.wrapping_sub(256)).contains(&id))
        .collect();
    for id in ids {
        let v = read_subvolume(&tx, id, &mut report)?;
        names(id, &v, &mut report);
        data(id, &v, &mut used, &mut report)?;
    }
    extents_and_sums(&tx, &used, &mut report)?;
    if used.needs & !sb.incompat != 0 {
        problem(
            &mut report,
            format!(
                "data is compressed with LZO or zstd and the superblock lacks the feature bit ({:#x} of {:#x})",
                used.needs & !sb.incompat,
                sb.incompat
            ),
        );
    }
    Ok(report)
}
