// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Edits of one tree block's bytes, in place.
//!
//! A leaf keeps its item headers after the block header, in key order, and
//! their data packed from the end of the block backwards in the same order:
//! item 0's data ends the block and each item's data ends where the one
//! before it begins. Every edit here keeps that shape, which is also what
//! [`Node::check_layout`] asks of a block read from disk before it may be
//! edited. An internal block keeps child pointers (key, address, generation).

use super::super::bytes::{le32, le64, uuid_at};
use super::super::tree::{HEADER, ITEM, Key, Node, PTR};
use super::super::{invalid, limit, other, out_of_range};
use atlas_fs_core::error::Result;

const AT_BYTENR: usize = 0x30;
const AT_FLAGS: usize = 0x38;
const AT_CHUNK_UUID: usize = 0x40;
const AT_GENERATION: usize = 0x50;
const AT_OWNER: usize = 0x58;
const AT_NRITEMS: usize = 0x60;
const AT_LEVEL: usize = 0x64;

/// Header flag: the block has been written.
const FLAG_WRITTEN: u64 = 1;
/// The top byte of the flags: the back reference revision, 1 since 2009.
const MIXED_BACKREF_REV: u64 = 1 << 56;

const SHORT: &str = "a tree block is shorter than its fields";

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    at.checked_add(bytes.len())
        .and_then(|end| buf.get_mut(at..end))
        .ok_or_else(|| other(SHORT))?
        .copy_from_slice(bytes);
    Ok(())
}

/// `memmove` of `len` bytes from `from` to `to`.
fn shift(buf: &mut [u8], from: usize, len: usize, to: usize) -> Result<()> {
    let end = from.checked_add(len);
    let fits = to.checked_add(len).is_some_and(|e| e <= buf.len());
    match end {
        Some(end) if end <= buf.len() && fits => {
            buf.copy_within(from..end, to);
            Ok(())
        }
        _ => Err(other(SHORT)),
    }
}

fn zero(buf: &mut [u8], at: usize, len: usize) -> Result<()> {
    at.checked_add(len)
        .and_then(|end| buf.get_mut(at..end))
        .ok_or_else(|| other(SHORT))?
        .fill(0);
    Ok(())
}

fn sub(a: usize, b: usize) -> Result<usize> {
    a.checked_sub(b)
        .ok_or_else(|| other("a tree block's items overlap"))
}

fn add(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b)
        .ok_or_else(|| other("a tree block size overflows"))
}

fn mul(a: usize, b: usize) -> Result<usize> {
    a.checked_mul(b)
        .ok_or_else(|| other("a tree block size overflows"))
}

fn as_u32(v: usize) -> Result<u32> {
    u32::try_from(v).map_err(|_| other("a tree block size overflows"))
}

pub(super) fn key_bytes(key: Key) -> [u8; 17] {
    let mut k = [0u8; 17];
    let (objectid, rest) = k.split_at_mut(8);
    objectid.copy_from_slice(&key.objectid.to_le_bytes());
    if let Some((ty, offset)) = rest.split_first_mut() {
        *ty = key.ty;
        offset.copy_from_slice(&key.offset.to_le_bytes());
    }
    k
}

impl Node {
    /// Bytes after the header.
    pub(super) fn body(&self) -> usize {
        self.buf.len().saturating_sub(HEADER)
    }

    /// The most child pointers an internal block of this size holds.
    pub(super) fn ptr_capacity(&self) -> usize {
        self.body().checked_div(PTR).unwrap_or(0)
    }

    /// The largest item data a leaf of this size holds.
    pub(super) fn max_item(&self) -> usize {
        self.body().saturating_sub(ITEM)
    }

    fn item_offset(&self, i: usize) -> Result<usize> {
        let at = add(self.entry_at(i)?, 17)?;
        usize::try_from(le32(&self.buf, at)?).map_err(|_| other("item offset"))
    }

    /// The length of item `i`'s data.
    pub(super) fn item_size(&self, i: usize) -> Result<usize> {
        let at = add(self.entry_at(i)?, 21)?;
        usize::try_from(le32(&self.buf, at)?).map_err(|_| other("item size"))
    }

    fn set_item_span(&mut self, i: usize, offset: usize, size: usize) -> Result<()> {
        let at = add(self.entry_at(i)?, 17)?;
        put(&mut self.buf, at, &as_u32(offset)?.to_le_bytes())?;
        put(&mut self.buf, add(at, 4)?, &as_u32(size)?.to_le_bytes())
    }

    /// Where the data of the items begins, counted from the end of the header.
    fn data_start(&self) -> Result<usize> {
        match self.nritems.checked_sub(1) {
            Some(last) => self.item_offset(last),
            None => Ok(self.body()),
        }
    }

    /// Bytes of a leaf still free for item headers and data.
    pub(super) fn free_space(&self) -> Result<usize> {
        sub(self.data_start()?, mul(self.nritems, ITEM)?)
    }

    fn set_nritems(&mut self, n: usize) -> Result<()> {
        put(&mut self.buf, AT_NRITEMS, &as_u32(n)?.to_le_bytes())?;
        self.nritems = n;
        Ok(())
    }

    pub(super) fn set_level(&mut self, level: u8) -> Result<()> {
        put(&mut self.buf, AT_LEVEL, &[level])?;
        self.level = level;
        Ok(())
    }

    pub(super) fn bytenr(&self) -> Result<u64> {
        le64(&self.buf, AT_BYTENR)
    }

    pub(super) fn flags(&self) -> Result<u64> {
        le64(&self.buf, AT_FLAGS)
    }

    pub(super) fn generation(&self) -> Result<u64> {
        le64(&self.buf, AT_GENERATION)
    }

    pub(super) fn owner(&self) -> Result<u64> {
        le64(&self.buf, AT_OWNER)
    }

    pub(super) fn chunk_uuid(&self) -> Result<[u8; 16]> {
        uuid_at(&self.buf, AT_CHUNK_UUID)
    }

    /// Makes this block the one at `bytenr` of tree `owner`, written in
    /// transaction `generation`. The volume and chunk tree ids stay.
    pub(super) fn move_to(&mut self, bytenr: u64, generation: u64, owner: u64) -> Result<()> {
        let flags = self.flags()? | FLAG_WRITTEN | MIXED_BACKREF_REV;
        put(&mut self.buf, AT_BYTENR, &bytenr.to_le_bytes())?;
        put(&mut self.buf, AT_FLAGS, &flags.to_le_bytes())?;
        put(&mut self.buf, AT_GENERATION, &generation.to_le_bytes())?;
        put(&mut self.buf, AT_OWNER, &owner.to_le_bytes())
    }

    /// An empty block of `level` with the ids of `like`. Its address, owner
    /// and generation are set by [`Node::move_to`].
    pub(super) fn empty_like(like: &Node, level: u8) -> Result<Node> {
        let mut node = Node {
            buf: vec![0u8; like.buf.len()],
            level: 0,
            nritems: 0,
        };
        // The volume id, the flags and the chunk tree id.
        let ids = like
            .buf
            .get(0x20..AT_GENERATION)
            .ok_or_else(|| other(SHORT))?;
        put(&mut node.buf, 0x20, ids)?;
        node.set_level(level)?;
        Ok(node)
    }

    /// Turns a block with no entries into an empty leaf.
    pub(super) fn clear_to_leaf(&mut self) -> Result<()> {
        let len = self.body();
        zero(&mut self.buf, HEADER, len)?;
        self.set_nritems(0)?;
        self.set_level(0)
    }

    /// Checks the parts of a block's shape that reading does not rely on but
    /// editing does.
    pub(super) fn check_layout(&self) -> Result<()> {
        if self.level != 0 {
            if self.nritems == 0 {
                return Err(other("an internal tree block has no children"));
            }
            for i in 0..self.nritems {
                if self.child(i)? == 0 {
                    return Err(invalid("child address", 0));
                }
            }
            return Ok(());
        }
        let mut end = self.body();
        for i in 0..self.nritems {
            let (off, size) = (self.item_offset(i)?, self.item_size(i)?);
            if off.checked_add(size) != Some(end) {
                return Err(other("a leaf's item data is not packed"));
            }
            end = off;
        }
        if end < mul(self.nritems, ITEM)? {
            return Err(other("a leaf's item data runs into its item headers"));
        }
        Ok(())
    }

    /// Puts a new item at `slot` of a leaf with room for it.
    pub(super) fn insert_item(&mut self, slot: usize, key: Key, data: &[u8]) -> Result<()> {
        let n = self.nritems;
        if self.level != 0 || slot > n {
            return Err(other("item slot is past the end of the leaf"));
        }
        let need = add(ITEM, data.len())?;
        let free = self.free_space()?;
        if need > free {
            return Err(out_of_range(
                "item length",
                u64::try_from(need).unwrap_or(u64::MAX),
                "free leaf space",
                u64::try_from(free).unwrap_or(u64::MAX),
            ));
        }
        let end = match slot.checked_sub(1) {
            Some(before) => self.item_offset(before)?,
            None => self.body(),
        };
        let start = self.data_start()?;
        let len = data.len();
        // The data of the items after the new one moves down to make room.
        shift(
            &mut self.buf,
            add(HEADER, start)?,
            sub(end, start)?,
            sub(add(HEADER, start)?, len)?,
        )?;
        for i in slot..n {
            let (off, size) = (self.item_offset(i)?, self.item_size(i)?);
            self.set_item_span(i, sub(off, len)?, size)?;
        }
        let at = add(HEADER, mul(slot, ITEM)?)?;
        shift(&mut self.buf, at, mul(sub(n, slot)?, ITEM)?, add(at, ITEM)?)?;
        let offset = sub(end, len)?;
        self.set_nritems(add(n, 1)?)?;
        put(&mut self.buf, at, &key_bytes(key))?;
        self.set_item_span(slot, offset, len)?;
        put(&mut self.buf, add(HEADER, offset)?, data)
    }

    /// Removes `count` items of a leaf from `slot` on.
    pub(super) fn remove_items(&mut self, slot: usize, count: usize) -> Result<()> {
        let n = self.nritems;
        let past = add(slot, count)?;
        if self.level != 0 || past > n {
            return Err(other("item slot is past the end of the leaf"));
        }
        if count == 0 {
            return Ok(());
        }
        let top = match slot.checked_sub(1) {
            Some(before) => self.item_offset(before)?,
            None => self.body(),
        };
        let bottom = self.item_offset(sub(past, 1)?)?;
        let total = sub(top, bottom)?;
        let start = self.data_start()?;
        let from = add(HEADER, start)?;
        shift(&mut self.buf, from, sub(bottom, start)?, add(from, total)?)?;
        zero(&mut self.buf, from, total)?;
        for i in past..n {
            let (off, size) = (self.item_offset(i)?, self.item_size(i)?);
            self.set_item_span(i, add(off, total)?, size)?;
        }
        let tail = mul(sub(n, past)?, ITEM)?;
        let to = add(HEADER, mul(slot, ITEM)?)?;
        shift(&mut self.buf, add(HEADER, mul(past, ITEM)?)?, tail, to)?;
        zero(&mut self.buf, add(to, tail)?, mul(count, ITEM)?)?;
        self.set_nritems(sub(n, count)?)
    }

    /// Makes item `slot` of a leaf `len` bytes long, keeping its first bytes;
    /// new bytes are zero. A longer item needs the free space.
    pub(super) fn resize_item(&mut self, slot: usize, len: usize) -> Result<()> {
        if self.level != 0 || slot >= self.nritems {
            return Err(other("item slot is past the end of the leaf"));
        }
        let (off, old) = (self.item_offset(slot)?, self.item_size(slot)?);
        if len == old {
            return Ok(());
        }
        let start = self.data_start()?;
        let from = add(HEADER, start)?;
        if len > old {
            let by = sub(len, old)?;
            if by > self.free_space()? {
                return Err(limit("free leaf space", u64::try_from(by).unwrap_or(0)));
            }
            let end = add(off, old)?;
            shift(&mut self.buf, from, sub(end, start)?, sub(from, by)?)?;
            zero(&mut self.buf, sub(add(HEADER, end)?, by)?, by)?;
            for i in slot..self.nritems {
                let (off, size) = (self.item_offset(i)?, self.item_size(i)?);
                let size = if i == slot { len } else { size };
                self.set_item_span(i, sub(off, by)?, size)?;
            }
        } else {
            let by = sub(old, len)?;
            shift(
                &mut self.buf,
                from,
                sub(add(off, len)?, start)?,
                add(from, by)?,
            )?;
            zero(&mut self.buf, from, by)?;
            for i in slot..self.nritems {
                let (off, size) = (self.item_offset(i)?, self.item_size(i)?);
                let size = if i == slot { len } else { size };
                self.set_item_span(i, add(off, by)?, size)?;
            }
        }
        Ok(())
    }

    /// The data of item `slot` of a leaf, to change in place.
    pub(super) fn item_mut(&mut self, slot: usize) -> Result<&mut [u8]> {
        if self.level != 0 || slot >= self.nritems {
            return Err(other("item slot is past the end of the leaf"));
        }
        let (off, size) = (self.item_offset(slot)?, self.item_size(slot)?);
        let at = add(HEADER, off)?;
        let end = add(at, size)?;
        self.buf.get_mut(at..end).ok_or_else(|| other(SHORT))
    }

    /// Changes the key of entry `i`; the caller keeps the order.
    pub(super) fn set_key(&mut self, i: usize, key: Key) -> Result<()> {
        if i >= self.nritems {
            return Err(other("item index is past the end of the block"));
        }
        let at = self.entry_at(i)?;
        put(&mut self.buf, at, &key_bytes(key))
    }

    /// The generation the parent records for child `i`.
    pub(super) fn child_generation(&self, i: usize) -> Result<u64> {
        if i >= self.nritems || self.level == 0 {
            return Err(other("child index is past the end of the block"));
        }
        le64(&self.buf, add(self.entry_at(i)?, 25)?)
    }

    /// Points child `i` at `bytenr`, written in `generation`.
    pub(super) fn set_child(&mut self, i: usize, bytenr: u64, generation: u64) -> Result<()> {
        if i >= self.nritems || self.level == 0 {
            return Err(other("child index is past the end of the block"));
        }
        let at = add(self.entry_at(i)?, 17)?;
        put(&mut self.buf, at, &bytenr.to_le_bytes())?;
        put(&mut self.buf, add(at, 8)?, &generation.to_le_bytes())
    }

    /// Puts a new child pointer at `slot` of an internal block with room.
    pub(super) fn insert_child(
        &mut self,
        slot: usize,
        key: Key,
        bytenr: u64,
        generation: u64,
    ) -> Result<()> {
        let n = self.nritems;
        if self.level == 0 || slot > n || n >= self.ptr_capacity() {
            return Err(other("no room for a child pointer at this slot"));
        }
        let at = add(HEADER, mul(slot, PTR)?)?;
        shift(&mut self.buf, at, mul(sub(n, slot)?, PTR)?, add(at, PTR)?)?;
        self.set_nritems(add(n, 1)?)?;
        put(&mut self.buf, at, &key_bytes(key))?;
        self.set_child(slot, bytenr, generation)
    }

    /// Removes `count` child pointers from `slot` on.
    pub(super) fn remove_children(&mut self, slot: usize, count: usize) -> Result<()> {
        let n = self.nritems;
        let past = add(slot, count)?;
        if self.level == 0 || past > n {
            return Err(other("child index is past the end of the block"));
        }
        let to = add(HEADER, mul(slot, PTR)?)?;
        let tail = mul(sub(n, past)?, PTR)?;
        shift(&mut self.buf, add(HEADER, mul(past, PTR)?)?, tail, to)?;
        zero(&mut self.buf, add(to, tail)?, mul(count, PTR)?)?;
        self.set_nritems(sub(n, count)?)
    }
}
