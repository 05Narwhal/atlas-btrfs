// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes: `XATTR_ITEM` items.
//!
//! Measured on kernel-made volumes (`dump-tree`, `setfattr`, kernel 6.18.58):
//! the key is (inode, 24, hash of the name), the hash the same raw CRC32C as a
//! directory item's; the body is the directory item layout with a zero
//! location key, type 8, the name and then the value; names that hash alike
//! share an item. Names are at most 255 bytes, `user.*` is refused on links
//! and special files, and the kernel takes a name and value of up to about
//! 15.7 KiB on a 16 KiB leaf (what room the leaf has left decides). This
//! writer takes at most 1 KiB less than a leaf's item room.

use super::super::crc::name_hash;
use super::super::inode::{FT_XATTR, xattr_recs};
use super::super::tree::{HEADER, ITEM, Key, XATTR_ITEM};
use super::super::unsupported;
use super::compress::{COMPRESS, PROPERTY, Property, parse_property};
use super::ops::{
    InodeItem, NAME_MAX, NOCOMPRESS, NODATACOW, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, load_inode,
    must_be_changeable, reserve_for, store_inode, writable_subvolume,
};
use super::tx::Tx;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;

/// Bytes of an attribute entry before its name.
const REC_HEAD: usize = 30;
/// Bytes a leaf keeps free beyond an attribute of the largest size taken.
const MARGIN: usize = 1024;
const ACL_ACCESS: &str = "system.posix_acl_access";
const ACL_DEFAULT: &str = "system.posix_acl_default";

/// The most bytes of name plus value taken.
pub(crate) fn cap(node_size: u32) -> usize {
    usize::try_from(node_size)
        .unwrap_or(4096)
        .saturating_sub(HEADER)
        .saturating_sub(ITEM)
        .saturating_sub(REC_HEAD)
        .saturating_sub(MARGIN)
}

fn key_of(ino: u64, name: &[u8]) -> Key {
    Key::new(ino, XATTR_ITEM, u64::from(name_hash(name)))
}

fn rec(transid: u64, name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        REC_HEAD
            .saturating_add(name.len())
            .saturating_add(value.len()),
    );
    out.extend_from_slice(&[0; 17]);
    out.extend_from_slice(&transid.to_le_bytes());
    out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_le_bytes());
    out.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
    out.push(FT_XATTR);
    out.extend_from_slice(name);
    out.extend_from_slice(value);
    out
}

/// Whether `value` is a POSIX ACL in the form the kernel stores: version 2,
/// then entries of tag, permissions and id.
fn valid_acl(value: &[u8]) -> bool {
    let Some(body) = value.get(4..) else {
        return false;
    };
    if value.get(..4) != Some(&[2, 0, 0, 0]) || body.len() % 8 != 0 {
        return false;
    }
    let (entries, _) = body.as_chunks::<8>();
    entries.iter().all(|e| {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        matches!(tag, 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20) && perm <= 7
    })
}

/// Refuses a name this writer does not put on `inode`.
fn check_name(name: &str, inode: &InodeItem, value: Option<&[u8]>) -> Result<()> {
    let invalid = |reason: &'static str| {
        Err(Error::InvalidName {
            reason: reason.into(),
        })
    };
    if name.is_empty() {
        return invalid("an attribute name is empty");
    }
    if name.len() > NAME_MAX {
        return invalid("an attribute name is longer than 255 bytes");
    }
    if name.bytes().any(|b| b == 0) {
        return invalid("an attribute name holds a zero byte");
    }
    let kind = inode.mode() & S_IFMT;
    if name == PROPERTY {
        if kind != S_IFREG && kind != S_IFDIR {
            return Err(unsupported("compression is set on files and folders only"));
        }
        if let Some(v) = value {
            if parse_property(v).is_none() {
                return Err(unsupported(
                    "a compression value other than zlib, zstd, lzo, no, none or empty",
                ));
            }
            if inode.flags() & NODATACOW != 0 && parse_property(v) != Some(Property::Clear) {
                return Err(unsupported(
                    "compression on a file or folder with no copy on write (chattr +C)",
                ));
            }
        }
        return Ok(());
    }
    if name.starts_with("btrfs.") {
        return Err(unsupported(
            "the btrfs.* attributes other than compression are not written",
        ));
    }
    let has_suffix = |prefix: &str| name.len() > prefix.len() && name.starts_with(prefix);
    if has_suffix("user.") {
        if kind != S_IFREG && kind != S_IFDIR {
            return Err(unsupported(
                "user.* attributes go on files and folders, not on links or special files",
            ));
        }
    } else if has_suffix("trusted.") || has_suffix("security.") {
    } else if name == ACL_ACCESS || name == ACL_DEFAULT {
        if name == ACL_DEFAULT && kind != S_IFDIR {
            return Err(unsupported("a default ACL goes on a folder"));
        }
        if kind == S_IFLNK {
            return Err(unsupported("a link has no ACL"));
        }
        if let Some(v) = value
            && !valid_acl(v)
        {
            return Err(unsupported("an ACL that is not in the POSIX form"));
        }
    } else {
        return invalid(
            "an attribute name starts with user., trusted., security. or is a system ACL name",
        );
    }
    Ok(())
}

/// Sets the attribute `name` of `ino` to `value`, replacing one that is there.
pub(crate) fn set(
    tx: &mut Tx,
    root: u64,
    ino: u64,
    name: &str,
    value: &[u8],
    now: Timestamp,
) -> Result<()> {
    writable_subvolume(tx, root)?;
    let mut inode = load_inode(tx, root, ino)?;
    must_be_changeable(&inode)?;
    check_name(name, &inode, Some(value))?;
    let most = cap(tx.txn.trees().superblock().node_size);
    if name.len().saturating_add(value.len()) > most {
        return Err(unsupported("an attribute larger than this volume takes"));
    }
    tx.txn.reserve_metadata(reserve_for(tx, 0))?;
    let generation = tx.txn.generation();
    let key = key_of(ino, name.as_bytes());
    let mut kept = Vec::new();
    let existing = tx.get(root, key)?;
    if let Some(data) = &existing {
        for r in xattr_recs(data) {
            let r = r?;
            if r.name != name.as_bytes() {
                kept.extend_from_slice(&rec(r.transid, r.name, r.value));
            }
        }
    }
    let property = (name == PROPERTY).then(|| parse_property(value)).flatten();
    if property == Some(Property::Clear) {
        // An empty value takes the property away, as the kernel does: the
        // attribute goes (when there is one) and so do both flags.
        if existing.is_some() {
            if kept.is_empty() {
                tx.delete(root, key)?;
            } else {
                tx.update(root, key, &kept)?;
            }
        }
        inode.set_flags(inode.flags() & !(COMPRESS | NOCOMPRESS));
        inode.touch(generation, now);
        return store_inode(tx, root, ino, &inode);
    }
    kept.extend_from_slice(&rec(generation, name.as_bytes(), value));
    if kept.len() > most.saturating_add(REC_HEAD) {
        return Err(unsupported(
            "attributes with alike names that do not fit one item",
        ));
    }
    if existing.is_some() {
        tx.update(root, key, &kept)?;
    } else {
        tx.insert(root, key, &kept)?;
    }
    match property {
        Some(Property::On(a)) => {
            inode.set_flags((inode.flags() | COMPRESS) & !NOCOMPRESS);
            tx.incompat |= a.incompat();
        }
        Some(Property::Off) => inode.set_flags((inode.flags() | NOCOMPRESS) & !COMPRESS),
        _ => {}
    }
    inode.touch(generation, now);
    store_inode(tx, root, ino, &inode)
}

/// Removes the attribute `name` of `ino`.
pub(crate) fn remove(tx: &mut Tx, root: u64, ino: u64, name: &str, now: Timestamp) -> Result<()> {
    writable_subvolume(tx, root)?;
    let mut inode = load_inode(tx, root, ino)?;
    must_be_changeable(&inode)?;
    check_name(name, &inode, None)?;
    let key = key_of(ino, name.as_bytes());
    let data = tx
        .get(root, key)?
        .ok_or(Error::NoSuchStream { node: ino })?;
    let mut kept = Vec::new();
    let mut found = false;
    for r in xattr_recs(&data) {
        let r = r?;
        if r.name == name.as_bytes() {
            found = true;
        } else {
            kept.extend_from_slice(&rec(r.transid, r.name, r.value));
        }
    }
    if !found {
        return Err(Error::NoSuchStream { node: ino });
    }
    if kept.is_empty() {
        tx.delete(root, key)?;
    } else {
        tx.update(root, key, &kept)?;
    }
    if name == PROPERTY {
        // The kernel clears both flags with the property.
        inode.set_flags(inode.flags() & !(COMPRESS | NOCOMPRESS));
    }
    inode.touch(tx.txn.generation(), now);
    store_inode(tx, root, ino, &inode)
}

/// The value of the attribute `name` of `ino`, if it has one.
pub(crate) fn get(tx: &Tx, root: u64, ino: u64, name: &str) -> Result<Option<Vec<u8>>> {
    let Some(data) = tx.get(root, key_of(ino, name.as_bytes()))? else {
        return Ok(None);
    };
    for r in xattr_recs(&data) {
        let r = r?;
        if r.name == name.as_bytes() {
            return Ok(Some(r.value.to_vec()));
        }
    }
    Ok(None)
}

/// Gives the new inode `ino` the compression attribute of its COMPRESS parent
/// `parent_flags`/`parent_value`, without the level, as the kernel does for
/// files and folders.
pub(crate) fn inherit_compression(
    tx: &mut Tx,
    root: u64,
    ino: u64,
    parent_flags: u64,
    parent_value: Option<&[u8]>,
) -> Result<()> {
    if parent_flags & COMPRESS == 0 || parent_flags & NOCOMPRESS != 0 {
        return Ok(());
    }
    if let Some(Property::On(a)) = parent_value.and_then(parse_property) {
        let generation = tx.txn.generation();
        let key = key_of(ino, PROPERTY.as_bytes());
        tx.insert(
            root,
            key,
            &rec(generation, PROPERTY.as_bytes(), a.name().as_bytes()),
        )?;
        tx.incompat |= a.incompat();
    }
    Ok(())
}
