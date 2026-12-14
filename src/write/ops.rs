// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The file operations, as edits of a transaction: inode items, the two
//! directory items and the inode reference of every name, file extent items
//! and the checksum tree.
//!
//! Measured on kernel-made volumes (`dump-tree`): a folder's size is twice
//! the bytes of its entries' names and its link count 1; the next
//! `DIR_INDEX` is one past the highest the folder has (the first is 2); a file
//! of up to 2048 bytes (and under a sector) lives in its extent item, with
//! `nbytes` its length; a larger one is sectors in regular extents, `nbytes`
//! their length; a file made in a `chattr +C` folder is `NODATACOW` and has no
//! checksums.

use std::io::Read;
use std::ops::ControlFlow;

use super::super::bytes::{le16, le32, le64, slice, u8_at};
use super::super::crc::name_hash;
use super::super::inode::{FIRST_INO, dir_recs};
use super::super::tree::{DIR_INDEX, DIR_ITEM, EXTENT_DATA, INODE_ITEM, Key, ROOT_ITEM};
use super::super::{invalid, limit, other};
use super::compress::{Algo, COMPRESS, PROPERTY, pack_inline};
use super::dataref::{DataRef, add_data_ref, drop_data_ref};
use super::links;
use super::node::key_bytes;
use super::packed::write_packed;
use super::roots::{FS_TREE_ID, ROOT_TREE_ID};
use super::tx::Tx;
use super::xattr;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::Timestamp;
use atlas_fs_core::io::block::BlockTarget;

pub(crate) const CSUM_TREE_ID: u64 = 7;
/// The object id of checksum items.
pub(crate) const CSUM_OBJECT: u64 = 0_u64.wrapping_sub(10);
pub(crate) const EXTENT_CSUM: u8 = 128;
/// The highest object id an inode may have; the ids above are the trees' own.
const LAST_FREE_OBJECTID: u64 = 0_u64.wrapping_sub(256);

pub(crate) const NODATASUM: u64 = 1;
pub(crate) const NODATACOW: u64 = 1 << 1;
pub(crate) const NOCOMPRESS: u64 = 1 << 3;
const IMMUTABLE: u64 = 1 << 6;
const APPEND: u64 = 1 << 7;
/// Root item flag of a read-only subvolume, and where the flags are.
const ROOT_RDONLY: u64 = 1;
const ROOT_FLAGS: usize = 208;

pub(crate) const S_IFMT: u32 = 0o170_000;
pub(crate) const S_IFDIR: u32 = 0o040_000;
pub(crate) const S_IFREG: u32 = 0o100_000;
const S_ISGID: u32 = 0o2000;

pub(crate) const FT_FILE: u8 = 1;
pub(crate) const FT_DIR: u8 = 2;
pub(crate) const S_IFLNK: u32 = 0o120_000;

pub(crate) const NAME_MAX: usize = 255;
/// The largest file kept in its extent item (the mount default).
pub(super) const MAX_INLINE: u64 = 2048;
/// The largest data extent written.
pub(super) const MAX_EXTENT: u64 = 32 << 20;
/// Bytes moved from the source to the volume at a time.
pub(super) const IO_CHUNK: u64 = 4 << 20;
/// The most extents, names or items of one operation.
pub(crate) const MAX_ITEMS: usize = 1 << 22;
/// Bytes of a file extent item that points at an extent.
pub(crate) const REGULAR_LEN: usize = 53;
/// Metadata kept free before anything is made.
const METADATA_RESERVE: u64 = 4 << 20;

// ---- inode items ---------------------------------------------------------

const INODE_LEN: usize = 160;
const I_GENERATION: usize = 0;
const I_TRANSID: usize = 8;
const I_SIZE: usize = 16;
const I_NBYTES: usize = 24;
const I_NLINK: usize = 40;
const I_UID: usize = 44;
const I_GID: usize = 48;
const I_MODE: usize = 52;
const I_FLAGS: usize = 64;
const I_SEQUENCE: usize = 72;
pub(crate) const I_ATIME: usize = 112;
pub(crate) const I_CTIME: usize = 124;
pub(crate) const I_MTIME: usize = 136;
pub(crate) const I_OTIME: usize = 148;

/// An inode item, its bytes kept so that fields this writer does not know
/// survive.
#[derive(Clone)]
pub(crate) struct InodeItem(Vec<u8>);

impl InodeItem {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.len() < INODE_LEN {
            return Err(invalid("inode item size", data.len() as u64));
        }
        Ok(Self(data))
    }

    fn new() -> Self {
        Self(vec![0; INODE_LEN])
    }

    fn u64(&self, at: usize) -> u64 {
        le64(&self.0, at).unwrap_or(0)
    }

    fn u32(&self, at: usize) -> u32 {
        le32(&self.0, at).unwrap_or(0)
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        if let Some(slot) = self.0.get_mut(at..at.saturating_add(bytes.len())) {
            slot.copy_from_slice(bytes);
        }
    }

    pub fn size(&self) -> u64 {
        self.u64(I_SIZE)
    }
    pub fn nbytes(&self) -> u64 {
        self.u64(I_NBYTES)
    }
    pub fn nlink(&self) -> u32 {
        self.u32(I_NLINK)
    }
    pub fn uid(&self) -> u32 {
        self.u32(I_UID)
    }
    pub fn gid(&self) -> u32 {
        self.u32(I_GID)
    }
    pub fn mode(&self) -> u32 {
        self.u32(I_MODE)
    }
    pub fn flags(&self) -> u64 {
        self.u64(I_FLAGS)
    }
    pub fn is_dir(&self) -> bool {
        self.mode() & S_IFMT == S_IFDIR
    }
    pub fn is_file(&self) -> bool {
        self.mode() & S_IFMT == S_IFREG
    }

    pub fn set_size(&mut self, v: u64) {
        self.put(I_SIZE, &v.to_le_bytes());
    }
    pub fn set_nbytes(&mut self, v: u64) {
        self.put(I_NBYTES, &v.to_le_bytes());
    }
    pub fn set_flags(&mut self, v: u64) {
        self.put(I_FLAGS, &v.to_le_bytes());
    }
    pub fn set_nlink(&mut self, v: u32) {
        self.put(I_NLINK, &v.to_le_bytes());
    }
    pub fn set_owner(&mut self, uid: u32, gid: u32) {
        self.put(I_UID, &uid.to_le_bytes());
        self.put(I_GID, &gid.to_le_bytes());
    }
    pub fn set_mode(&mut self, v: u32) {
        self.put(I_MODE, &v.to_le_bytes());
    }
    pub fn set_time(&mut self, at: usize, t: Timestamp) {
        self.put(at, &t.unix_seconds().to_le_bytes());
        self.put(at.saturating_add(8), &t.subsec_nanos().to_le_bytes());
    }

    /// Marks the inode changed in this transaction, now.
    pub fn touch(&mut self, generation: u64, now: Timestamp) {
        self.put(I_TRANSID, &generation.to_le_bytes());
        let seq = self.u64(I_SEQUENCE).wrapping_add(1);
        self.put(I_SEQUENCE, &seq.to_le_bytes());
        self.set_time(I_CTIME, now);
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) fn inode_key(ino: u64) -> Key {
    Key::new(ino, INODE_ITEM, 0)
}

pub(crate) fn load_inode(tx: &Tx, root: u64, ino: u64) -> Result<InodeItem> {
    let data = tx
        .get(root, inode_key(ino))?
        .ok_or(Error::NotFound { node: ino })?;
    InodeItem::parse(data)
}

pub(crate) fn store_inode(tx: &mut Tx, root: u64, ino: u64, inode: &InodeItem) -> Result<()> {
    tx.update(root, inode_key(ino), inode.bytes())
}

/// Refuses a subvolume that must not change.
pub(crate) fn writable_subvolume(tx: &Tx, root: u64) -> Result<()> {
    if root != FS_TREE_ID && root < FIRST_INO {
        return Err(invalid("subvolume id", root));
    }
    let found = tx.items(ROOT_TREE_ID, Key::new(root, ROOT_ITEM, 0), |k| {
        k.objectid == root && k.ty == ROOT_ITEM
    })?;
    let (_, item) = found
        .first()
        .ok_or_else(|| other("a subvolume has no root item"))?;
    if le64(item, ROOT_FLAGS)? & ROOT_RDONLY != 0 {
        return Err(Error::unsupported(
            "writing a read-only subvolume or snapshot",
        ));
    }
    Ok(())
}

// ---- names ---------------------------------------------------------------

/// Refuses a name Btrfs cannot hold.
pub(crate) fn valid_name(name: &str) -> Result<()> {
    let reason = if name.is_empty() {
        "the name is empty"
    } else if name == "." || name == ".." {
        "\".\" and \"..\" are not names"
    } else if name.len() > NAME_MAX {
        "the name is longer than 255 bytes"
    } else if name.bytes().any(|b| b == b'/' || b == 0) {
        "a name cannot hold \"/\" or a zero byte"
    } else {
        return Ok(());
    };
    Err(Error::InvalidName {
        reason: reason.into(),
    })
}

fn dir_item_key(dir: u64, name: &[u8]) -> Key {
    Key::new(dir, DIR_ITEM, u64::from(name_hash(name)))
}

/// One entry of a `DIR_ITEM` or `DIR_INDEX` item, as bytes.
fn dir_rec(location: Key, transid: u64, ftype: u8, name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(30_usize.saturating_add(name.len()));
    out.extend_from_slice(&key_bytes(location));
    out.extend_from_slice(&transid.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
    out.push(ftype);
    out.extend_from_slice(name);
    out
}

/// What the entry `name` of the folder `dir` points at, with its type byte.
pub(crate) fn find_entry(tx: &Tx, root: u64, dir: u64, name: &[u8]) -> Result<Option<(Key, u8)>> {
    let Some(data) = tx.get(root, dir_item_key(dir, name))? else {
        return Ok(None);
    };
    for rec in dir_recs(&data) {
        let rec = rec?;
        if rec.name == name {
            return Ok(Some((rec.location, rec.ftype)));
        }
    }
    Ok(None)
}

/// One name of an inode: the folder, the `DIR_INDEX` there, the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NameRef {
    pub parent: u64,
    pub index: u64,
    pub name: Vec<u8>,
}

/// The entries of an `INODE_REF` item.
pub(crate) fn inode_refs(data: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let index = le64(data, at)?;
        let len = usize::from(le16(data, at.saturating_add(8))?);
        if len == 0 || len > NAME_MAX {
            return Err(invalid("inode reference name length", len as u64));
        }
        let name = slice(data, at.saturating_add(10), len)?;
        out.push((index, name.to_vec()));
        at = at.saturating_add(10).saturating_add(len);
    }
    Ok(out)
}

pub(crate) fn ref_bytes(refs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, name) in refs {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&u16::try_from(name.len()).unwrap_or(u16::MAX).to_le_bytes());
        out.extend_from_slice(name);
    }
    out
}

/// Every name of `ino`: the entries of its `INODE_REF` items (one per folder)
/// and of its `INODE_EXTREF` items (the names that did not fit).
pub(crate) fn names_of(tx: &Tx, root: u64, ino: u64) -> Result<Vec<NameRef>> {
    links::names_of(tx, root, ino)
}

/// The one name of a file or folder that may be moved or removed through its
/// node alone.
pub(crate) fn sole_name(tx: &Tx, root: u64, ino: u64) -> Result<NameRef> {
    if ino == FIRST_INO {
        return Err(Error::unsupported(
            "renaming or removing a volume or subvolume",
        ));
    }
    let mut names = names_of(tx, root, ino)?;
    match (names.pop(), names.is_empty()) {
        (Some(one), true) => Ok(one),
        (Some(_), false) => Err(Error::unsupported(
            "this item has several names: remove or move it by one of its names",
        )),
        (None, _) => Err(Error::NotFound { node: ino }),
    }
}

fn next_index(tx: &Tx, root: u64, dir: u64) -> Result<u64> {
    match tx.at_or_before(root, Key::new(dir, DIR_INDEX, u64::MAX))? {
        Some((key, _)) if key.objectid == dir && key.ty == DIR_INDEX => key
            .offset
            .checked_add(1)
            .ok_or_else(|| other("a folder's index overflows")),
        _ => Ok(2),
    }
}

/// One past the highest inode number in use, and at least `above` + 1.
fn next_ino(tx: &Tx, root: u64, above: u64) -> Result<u64> {
    let highest = tx
        .at_or_before(root, Key::new(LAST_FREE_OBJECTID, u8::MAX, u64::MAX))?
        .map_or(0, |(k, _)| k.objectid);
    let next = highest.max(above).max(FIRST_INO).saturating_add(1);
    if next > LAST_FREE_OBJECTID {
        return Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "inode numbers",
        });
    }
    Ok(next)
}

fn change_folder(tx: &mut Tx, root: u64, dir: u64, by: i64, now: Timestamp) -> Result<()> {
    let generation = tx.txn.generation();
    let mut inode = load_inode(tx, root, dir)?;
    let size = if by >= 0 {
        inode.size().checked_add(by.unsigned_abs())
    } else {
        inode.size().checked_sub(by.unsigned_abs())
    }
    .ok_or_else(|| invalid("folder size", inode.size()))?;
    inode.set_size(size);
    inode.touch(generation, now);
    inode.set_time(I_MTIME, now);
    store_inode(tx, root, dir, &inode)
}

fn name_weight(name: &[u8]) -> i64 {
    i64::try_from(name.len()).unwrap_or(0).saturating_mul(2)
}

/// Adds the name `name` for `ino` in `dir`: both directory items, the inode
/// reference, and the folder's size and times.
pub(crate) fn add_entry(
    tx: &mut Tx,
    root: u64,
    dir: u64,
    name: &[u8],
    ino: u64,
    ftype: u8,
    now: Timestamp,
) -> Result<()> {
    let index = next_index(tx, root, dir)?;
    let rec = dir_rec(inode_key(ino), tx.txn.generation(), ftype, name);
    let hashed = dir_item_key(dir, name);
    match tx.get(root, hashed)? {
        // Another name with the same hash: they share the item.
        Some(mut data) => {
            data.extend_from_slice(&rec);
            tx.update(root, hashed, &data)?;
        }
        None => tx.insert(root, hashed, &rec)?,
    }
    tx.insert(root, Key::new(dir, DIR_INDEX, index), &rec)?;
    links::add_back_ref(tx, root, ino, dir, index, name)?;
    change_folder(tx, root, dir, name_weight(name), now)
}

/// Takes the name `at` of `ino` away: the reverse of [`add_entry`]. The inode
/// itself stays.
pub(crate) fn remove_entry(
    tx: &mut Tx,
    root: u64,
    ino: u64,
    at: &NameRef,
    now: Timestamp,
) -> Result<()> {
    let hashed = dir_item_key(at.parent, &at.name);
    let data = tx
        .get(root, hashed)?
        .ok_or_else(|| other("a name has no directory item"))?;
    let mut kept = Vec::new();
    let mut found = false;
    for rec in dir_recs(&data) {
        let rec = rec?;
        if rec.name == at.name.as_slice() {
            found = true;
        } else {
            // The transaction id of an entry that shares the hash stays.
            let transid = transid_of(&data, rec.name)?;
            kept.extend_from_slice(&dir_rec(rec.location, transid, rec.ftype, rec.name));
        }
    }
    if !found {
        return Err(other("a name has no directory item"));
    }
    if kept.is_empty() {
        tx.delete(root, hashed)?;
    } else {
        tx.update(root, hashed, &kept)?;
    }
    tx.delete(root, Key::new(at.parent, DIR_INDEX, at.index))?;
    links::remove_back_ref(tx, root, ino, at)?;
    change_folder(
        tx,
        root,
        at.parent,
        name_weight(&at.name).saturating_neg(),
        now,
    )
}

/// The transaction id of the entry `name` inside a shared directory item.
fn transid_of(data: &[u8], name: &[u8]) -> Result<u64> {
    let mut at = 0usize;
    while at < data.len() {
        let data_len = usize::from(le16(data, at.saturating_add(25))?);
        let name_len = usize::from(le16(data, at.saturating_add(27))?);
        if slice(data, at.saturating_add(30), name_len)? == name {
            return le64(data, at.saturating_add(17));
        }
        at = at
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(data_len);
    }
    Err(other("a directory entry vanished"))
}

/// The folder `dir`, checked to be one something can be made in.
pub(crate) fn folder(tx: &Tx, root: u64, dir: u64) -> Result<InodeItem> {
    let inode = load_inode(tx, root, dir)?;
    if !inode.is_dir() {
        return Err(Error::NotADirectory { node: dir });
    }
    if inode.flags() & IMMUTABLE != 0 {
        return Err(Error::unsupported("changing an immutable folder"));
    }
    Ok(inode)
}

pub(crate) fn must_be_free(tx: &Tx, root: u64, dir: u64, name: &str) -> Result<()> {
    if find_entry(tx, root, dir, name.as_bytes())?.is_some() {
        return Err(Error::AlreadyExists { name: name.into() });
    }
    Ok(())
}

/// Refuses an inode whose flags forbid removing, renaming or rewriting it.
pub(crate) fn must_be_changeable(inode: &InodeItem) -> Result<()> {
    if inode.flags() & (IMMUTABLE | APPEND) != 0 {
        return Err(Error::unsupported(
            "changing an immutable or append-only item",
        ));
    }
    Ok(())
}

// ---- making --------------------------------------------------------------

/// What kind of item is made.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Folder,
    Link,
}

/// What a new item is made with.
pub(crate) struct Fresh {
    pub mode: Option<u32>,
    pub owner: Option<(u32, u32)>,
    pub created: Option<Timestamp>,
    pub modified: Option<Timestamp>,
}

/// Makes an empty file, folder or symbolic link called `name` in `dir`. Its owner, when not
/// given, is the folder's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make(
    tx: &mut Tx,
    root: u64,
    dir: u64,
    name: &str,
    kind: Kind,
    with: &Fresh,
    last_ino: u64,
    now: Timestamp,
) -> Result<u64> {
    valid_name(name)?;
    writable_subvolume(tx, root)?;
    let parent = folder(tx, root, dir)?;
    must_be_free(tx, root, dir, name)?;
    tx.txn.reserve_metadata(reserve_for(tx, 0))?;
    let ino = next_ino(tx, root, last_ino)?;
    let generation = tx.txn.generation();
    let folder_wanted = kind == Kind::Folder;
    let (type_bits, mode_bits) = match kind {
        Kind::Folder => (S_IFDIR, with.mode.unwrap_or(0o755)),
        Kind::File => (S_IFREG, with.mode.unwrap_or(0o644)),
        // A symbolic link's permissions are always all of them.
        Kind::Link => (S_IFLNK, 0o777),
    };
    let mut mode = type_bits | (mode_bits & 0o7777);
    let (uid, mut gid) = with.owner.unwrap_or((parent.uid(), parent.gid()));
    if parent.mode() & S_ISGID != 0 {
        gid = parent.gid();
        if folder_wanted {
            mode |= S_ISGID;
        }
    }
    let mut flags = parent.flags() & (NODATASUM | NODATACOW | NOCOMPRESS);
    // A new inode of any kind takes COMPRESS from a COMPRESS parent (and
    // NOCOMPRESS wins when the parent has both, which the kernel never makes).
    if flags & NOCOMPRESS == 0 {
        flags |= parent.flags() & COMPRESS;
    }
    if kind == Kind::File && flags & NODATACOW != 0 {
        flags |= NODATASUM;
    }
    let mut inode = InodeItem::new();
    inode.put(I_GENERATION, &generation.to_le_bytes());
    inode.put(I_TRANSID, &generation.to_le_bytes());
    inode.put(I_NLINK, &1u32.to_le_bytes());
    inode.set_owner(uid, gid);
    inode.set_mode(mode);
    inode.put(I_FLAGS, &flags.to_le_bytes());
    let modified = with.modified.unwrap_or(now);
    inode.set_time(I_ATIME, modified);
    inode.set_time(I_CTIME, now);
    inode.set_time(I_MTIME, modified);
    inode.set_time(I_OTIME, with.created.unwrap_or(now));
    tx.insert(root, inode_key(ino), inode.bytes())?;
    let ftype = match kind {
        Kind::Folder => FT_DIR,
        Kind::File => FT_FILE,
        Kind::Link => links::FT_SYMLINK,
    };
    add_entry(tx, root, dir, name.as_bytes(), ino, ftype, now)?;
    if kind != Kind::Link && flags & COMPRESS != 0 {
        let value = xattr::get(tx, root, dir, PROPERTY)?;
        xattr::inherit_compression(tx, root, ino, flags, value.as_deref())?;
    }
    Ok(ino)
}

pub(crate) fn reserve_for(tx: &Tx, data: u64) -> u64 {
    let device = tx.txn.trees().superblock().total_bytes;
    // Two checksum bytes per kilobyte covers the largest checksum kind.
    METADATA_RESERVE.min(device / 64).saturating_add(data / 64)
}

// ---- file data -----------------------------------------------------------

/// File data written to the volume and not yet named by the file's items.
pub(crate) struct Written {
    /// The file extent items, by file offset.
    pub(super) items: Vec<(u64, Vec<u8>)>,
    /// The data extents: logical address, length on the device, file offset.
    pub(super) extents: Vec<(u64, u64, u64)>,
    pub(super) nbytes: u64,
    pub(super) len: u64,
    /// The incompat bits the volume needs for this data (zstd, LZO).
    pub(super) incompat: u64,
}

pub(super) fn round_up(v: u64, unit: u64) -> Result<u64> {
    v.div_ceil(unit.max(1))
        .checked_mul(unit)
        .ok_or_else(|| other("a length overflows"))
}

pub(crate) fn read_exactly(data: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    data.read_exact(buf).map_err(|e| {
        Error::io(
            atlas_fs_core::error::IoContext::Read {
                offset: 0,
                len: buf.len() as u64,
            },
            e,
        )
    })
}

pub(crate) fn extent_head(generation: u64, ram: u64, kind: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(REGULAR_LEN);
    out.extend_from_slice(&generation.to_le_bytes());
    out.extend_from_slice(&ram.to_le_bytes());
    // Compression, encryption, other encoding: none.
    out.extend_from_slice(&[0; 4]);
    out.push(kind);
    out
}

/// Sets the compression byte of a file extent item made by [`extent_head`].
pub(super) fn set_compression(item: &mut [u8], code: u8) {
    if let Some(b) = item.get_mut(16) {
        *b = code;
    }
}

/// Writes `len` bytes from `data` into new space (or keeps them for an inline
/// item), with their checksums unless `flags` say there are none. The old
/// data of the file, if any, is not touched, so a cancel or a cut loses
/// nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_data(
    tx: &mut Tx,
    target: &dyn BlockTarget,
    flags: u64,
    algo: Option<Algo>,
    data: &mut dyn Read,
    len: u64,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
) -> Result<Written> {
    let sb = tx.txn.trees().superblock();
    let sector = u64::from(sb.sector_size);
    let csum = sb.csum;
    let generation = tx.txn.generation();
    let mut out = Written {
        items: Vec::new(),
        extents: Vec::new(),
        nbytes: 0,
        len,
        incompat: 0,
    };
    if len == 0 {
        return Ok(out);
    }
    let sector_bytes = usize::try_from(sector).map_err(|_| other("sector size"))?;
    // A file of up to one sector may be an inline extent, compressed or not.
    let mut small;
    let mut data = data;
    if len <= sector {
        let size = usize::try_from(len).map_err(|_| other("inline length"))?;
        let mut bytes = vec![0u8; size];
        read_exactly(data, &mut bytes)?;
        let packed = match algo {
            Some(a) => pack_inline(a, &bytes, sector_bytes)?.map(|p| (a, p)),
            None => None,
        };
        let inline = if let Some((a, p)) = packed {
            let mut item = extent_head(generation, len, 0);
            set_compression(&mut item, a.code());
            item.extend_from_slice(&p);
            out.incompat = a.incompat();
            Some(item)
        } else if len <= MAX_INLINE && len < sector {
            let mut item = extent_head(generation, len, 0);
            item.extend_from_slice(&bytes);
            Some(item)
        } else {
            None
        };
        if let Some(item) = inline {
            out.items.push((0, item));
            out.nbytes = len;
            if progress(len).is_break() {
                return Err(Error::Cancelled);
            }
            return Ok(out);
        }
        small = std::io::Cursor::new(bytes);
        data = &mut small;
    }
    let total = round_up(len, sector)?;
    if let Some(a) = algo {
        write_packed(tx, target, flags, a, data, len, &mut out, progress)?;
        out.nbytes = total;
        return Ok(out);
    }
    let csum_len = csum.len();
    let mut buf = Vec::new();
    let mut at_file = 0u64;
    while at_file < total {
        if out.extents.len() >= MAX_ITEMS {
            return Err(limit("extents of a file", MAX_ITEMS as u64));
        }
        let mut want = total.saturating_sub(at_file).min(MAX_EXTENT);
        tx.txn.reserve_metadata(reserve_for(tx, want))?;
        // The largest piece up to `want` that is free in one run.
        let at = loop {
            match tx.txn.alloc_data(want) {
                Ok(at) => break at,
                Err(Error::NoSpace { .. }) if want > sector => {
                    want = round_up(want / 2, sector)?;
                }
                Err(e) => return Err(e),
            }
        };
        let mut sums = Vec::new();
        let mut done = 0u64;
        while done < want {
            let step = want.saturating_sub(done).min(IO_CHUNK);
            let step_len = usize::try_from(step).map_err(|_| other("write length"))?;
            buf.clear();
            buf.resize(step_len, 0);
            let have = len.saturating_sub(at_file.saturating_add(done)).min(step);
            let have = usize::try_from(have).map_err(|_| other("read length"))?;
            read_exactly(data, buf.get_mut(..have).unwrap_or_default())?;
            let logical = at
                .checked_add(done)
                .ok_or_else(|| other("an address overflows"))?;
            for physical in tx.txn.copies(logical, step)?.at.into_iter().flatten() {
                target.write_at(physical, &buf)?;
            }
            if flags & NODATASUM == 0 {
                for piece in buf.chunks(sector_bytes) {
                    let field = csum.field(piece);
                    sums.extend_from_slice(field.get(..csum_len).unwrap_or_default());
                }
            }
            done = done.saturating_add(step);
            if progress(at_file.saturating_add(done).min(len)).is_break() {
                return Err(Error::Cancelled);
            }
        }
        let mut item = extent_head(generation, want, 1);
        item.extend_from_slice(&at.to_le_bytes());
        item.extend_from_slice(&want.to_le_bytes());
        item.extend_from_slice(&0u64.to_le_bytes());
        item.extend_from_slice(&want.to_le_bytes());
        out.items.push((at_file, item));
        out.extents.push((at, want, at_file));
        if !sums.is_empty() {
            csum_add(tx, at, &sums)?;
        }
        at_file = at_file.saturating_add(want);
    }
    out.nbytes = total;
    Ok(out)
}

/// Names the data in `written` as the data of `ino`, which must have none.
pub(crate) fn attach(tx: &mut Tx, root: u64, ino: u64, written: Written) -> Result<()> {
    tx.incompat |= written.incompat;
    for &(at, len, offset) in &written.extents {
        let r = DataRef { root, ino, offset };
        add_data_ref(&mut tx.txn, &mut tx.roots, at, len, r, 1)?;
    }
    for (offset, item) in &written.items {
        tx.insert(root, Key::new(ino, EXTENT_DATA, *offset), item)?;
    }
    let mut inode = load_inode(tx, root, ino)?;
    inode.set_size(written.len);
    inode.set_nbytes(written.nbytes);
    store_inode(tx, root, ino, &inode)
}

/// Drops the reference one file extent item holds, and with the last one the
/// extent and its checksums.
fn release_extent(tx: &mut Tx, root: u64, key: Key, item: &[u8]) -> Result<()> {
    if u8_at(item, 20)? == 0 {
        return Ok(());
    }
    let (at, len, inside) = (le64(item, 21)?, le64(item, 29)?, le64(item, 37)?);
    if at == 0 {
        return Ok(()); // a hole
    }
    let r = DataRef {
        root,
        ino: key.objectid,
        offset: key.offset.wrapping_sub(inside),
    };
    if drop_data_ref(&mut tx.txn, &mut tx.roots, at, len, r, 1)? {
        // Never reused before the commit, not even by this transaction: a
        // savepoint may still go back to the file that holds it.
        tx.txn.alloc.release_data(at, len, false)?;
        csum_remove(tx, at, len)?;
    }
    Ok(())
}

/// Removes every file extent item of `ino` and frees what nothing else holds.
pub(crate) fn drop_data(tx: &mut Tx, root: u64, ino: u64) -> Result<()> {
    let items = tx.items(root, Key::new(ino, EXTENT_DATA, 0), |k| {
        k.objectid == ino && k.ty == EXTENT_DATA
    })?;
    for (key, item) in items {
        // The item goes first: a copy of a shared leaf gives its extents the
        // references that keep them alive for the other trees.
        tx.delete(root, key)?;
        release_extent(tx, root, key, &item)?;
    }
    Ok(())
}

/// Removes the inode `ino`, whose last name is gone, with everything it has.
pub(crate) fn delete_inode(tx: &mut Tx, root: u64, ino: u64) -> Result<()> {
    drop_data(tx, root, ino)?;
    let items = tx.items(root, Key::new(ino, 0, 0), |k| k.objectid == ino)?;
    for (key, _) in items {
        tx.delete(root, key)?;
    }
    Ok(())
}

/// Whether the folder `dir` holds nothing.
pub(crate) fn is_empty(tx: &Tx, root: u64, dir: u64) -> Result<bool> {
    let mut seen = 0usize;
    let first = tx.items(root, Key::new(dir, DIR_INDEX, 0), |k| {
        seen = seen.saturating_add(1);
        seen == 1 && k.objectid == dir && k.ty == DIR_INDEX
    })?;
    Ok(first.is_empty())
}

/// Whether `dir` is `ino` or lies inside it.
pub(crate) fn is_inside(tx: &Tx, root: u64, mut dir: u64, ino: u64) -> Result<bool> {
    for _ in 0..4096 {
        if dir == ino {
            return Ok(true);
        }
        if dir == FIRST_INO {
            return Ok(false);
        }
        dir = names_of(tx, root, dir)?
            .first()
            .ok_or_else(|| other("a folder has no parent"))?
            .parent;
    }
    Err(limit("folder depth", 4096))
}

// ---- the checksum tree ---------------------------------------------------

/// The most checksum bytes one item holds: half a leaf, so that items split
/// and join well.
fn csum_item_max(tx: &Tx) -> usize {
    let sb = tx.txn.trees().superblock();
    let node = usize::try_from(sb.node_size).unwrap_or(4096);
    let one = sb.csum.len().max(1);
    node.checked_div(one.saturating_mul(2))
        .unwrap_or(1)
        .max(1)
        .saturating_mul(one)
}

fn csum_key(at: u64) -> Key {
    Key::new(CSUM_OBJECT, EXTENT_CSUM, at)
}

/// How many checksums of `one` bytes `bytes` of an item hold.
pub(crate) fn per(bytes: usize, one: usize) -> u64 {
    bytes.checked_div(one).unwrap_or(0) as u64
}

/// Adds the checksums `sums` of the sectors from the logical address `at`.
pub(crate) fn csum_add(tx: &mut Tx, at: u64, sums: &[u8]) -> Result<()> {
    let sb = tx.txn.trees().superblock();
    let sector = u64::from(sb.sector_size);
    let one = sb.csum.len().max(1);
    let most = csum_item_max(tx);
    for (i, piece) in sums.chunks(most).enumerate() {
        let sectors = (i as u64).saturating_mul(per(most, one));
        let start = at
            .checked_add(sectors.saturating_mul(sector))
            .ok_or_else(|| other("a checksum address overflows"))?;
        tx.insert(CSUM_TREE_ID, csum_key(start), piece)?;
    }
    Ok(())
}

/// Removes the checksums of `[at, at + len)`, cutting the items that reach
/// past either end.
pub(crate) fn csum_remove(tx: &mut Tx, at: u64, len: u64) -> Result<()> {
    let sb = tx.txn.trees().superblock();
    let sector = u64::from(sb.sector_size).max(1);
    let one = sb.csum.len().max(1);
    let end = at
        .checked_add(len)
        .ok_or_else(|| other("a checksum range overflows"))?;
    let from = match tx.at_or_before(CSUM_TREE_ID, csum_key(at))? {
        Some((k, _)) if k.objectid == CSUM_OBJECT && k.ty == EXTENT_CSUM => k.offset,
        _ => at,
    };
    let items = tx.items(CSUM_TREE_ID, csum_key(from), |k| {
        k.objectid == CSUM_OBJECT && k.ty == EXTENT_CSUM && k.offset < end
    })?;
    for (key, data) in items {
        let covered = per(data.len(), one).saturating_mul(sector);
        let item_end = key.offset.saturating_add(covered);
        if item_end <= at {
            continue;
        }
        tx.delete(CSUM_TREE_ID, key)?;
        let bytes_to = |upto: u64| -> usize {
            usize::try_from(
                upto.saturating_sub(key.offset)
                    .checked_div(sector)
                    .unwrap_or(0),
            )
            .unwrap_or(usize::MAX)
            .saturating_mul(one)
        };
        if key.offset < at {
            let head = data
                .get(..bytes_to(at))
                .ok_or_else(|| other("a checksum item is short"))?;
            tx.insert(CSUM_TREE_ID, key, head)?;
        }
        if item_end > end {
            let tail = data
                .get(bytes_to(end)..)
                .ok_or_else(|| other("a checksum item is short"))?;
            tx.insert(CSUM_TREE_ID, csum_key(end), tail)?;
        }
    }
    Ok(())
}
