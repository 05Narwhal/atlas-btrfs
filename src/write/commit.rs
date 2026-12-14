// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The commit: the new roots go into every copy of the superblock.
//!
//! The order is: file data and new tree blocks, flush, the superblock copies,
//! flush. Nothing the committed superblock reaches is overwritten before the
//! new superblock is on the medium (the allocator keeps copied-away blocks
//! out of reach until then), so a cut leaves either the old volume or the new
//! one.
//!
//! Only fields in the superblock's first 512 bytes change (the checksum, the
//! generation, the root and chunk root pointers, the byte counts, the device
//! item and, when the first compressed extent or attribute of an algorithm is
//! written, its incompat bit), so a superblock write torn between sectors still reads as
//! wholly old or wholly new. The kernel also moves `uuid_tree_generation` and
//! one backup-roots slot, both in later sectors; both are hints, and a stale
//! `uuid_tree_generation` only makes the next mount look the UUID tree over.

use super::super::bytes::{le64, u8_at};
use super::super::sb::{SB_OFFSETS, SB_SIZE, Superblock, TreeRoot};
use super::super::{other, unsupported};
use atlas_fs_core::error::Result;
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

const AT_BYTENR: usize = 0x30;
const AT_FLAGS: usize = 0x38;
const AT_GENERATION: usize = 0x48;
const AT_ROOT: usize = 0x50;
const AT_CHUNK_ROOT: usize = 0x58;
const AT_LOG_ROOT: usize = 0x60;
const AT_BYTES_USED: usize = 0x78;
const AT_INCOMPAT: usize = 0xBC;
const AT_NUM_DEVICES: usize = 0x88;
const AT_CHUNK_ROOT_GENERATION: usize = 0xA4;
const AT_ROOT_LEVEL: usize = 0xC6;
const AT_CHUNK_ROOT_LEVEL: usize = 0xC7;
const AT_DEVICE_USED: usize = 0xD9;

/// The one superblock flag a volume may have to be written: `WRITTEN`.
const FLAG_WRITTEN: u64 = 1;

/// What a commit changes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Commit {
    pub generation: u64,
    pub root: TreeRoot,
    pub chunk_root: TreeRoot,
    /// The chunk root block is new in this transaction.
    pub chunk_root_moved: bool,
    pub bytes_used: u64,
    pub device_used: u64,
    /// The incompat bits the volume has after the commit (never fewer).
    pub incompat: u64,
}

/// The first superblock copy as it is on the medium.
pub(crate) struct RawSuper {
    buf: Vec<u8>,
}

impl RawSuper {
    /// Reads the first copy and checks that it is the superblock the volume
    /// was read from and one that may be changed.
    pub fn read(source: &dyn BlockSource, mounted: &Superblock) -> Result<Self> {
        let mut buf = vec![0u8; SB_SIZE];
        source.read_at(SB_OFFSETS[0], &mut buf)?;
        let now = Superblock::parse(&buf, SB_OFFSETS[0]).map_err(|_| {
            unsupported(
                "writing a Btrfs volume whose first superblock is damaged \
                 (repair it with btrfs rescue super-recover)",
            )
        })?;
        if now.generation != mounted.generation || now.fsid != mounted.fsid {
            return Err(other("the volume changed under the writer"));
        }
        if le64(&buf, AT_FLAGS)? & !FLAG_WRITTEN != 0 {
            return Err(unsupported(
                "writing a Btrfs volume that is seeding, marked in error or half converted",
            ));
        }
        if le64(&buf, AT_LOG_ROOT)? != 0 {
            return Err(unsupported(
                "writing a Btrfs volume with an unreplayed log (mount it on Linux first)",
            ));
        }
        if le64(&buf, AT_NUM_DEVICES)? != 1 {
            return Err(unsupported("writing a Btrfs volume on several devices"));
        }
        Ok(Self { buf })
    }

    /// Writes the new superblock to every copy the device holds, and flushes.
    /// Everything the new roots reach must be on the medium already.
    pub fn commit(mut self, target: &dyn BlockTarget, commit: &Commit) -> Result<Superblock> {
        let read_back = self.buf.clone();
        let old_chunk_level = u8_at(&self.buf, AT_CHUNK_ROOT_LEVEL)?;
        put(
            &mut self.buf,
            AT_GENERATION,
            &commit.generation.to_le_bytes(),
        )?;
        put(&mut self.buf, AT_ROOT, &commit.root.bytenr.to_le_bytes())?;
        put(&mut self.buf, AT_ROOT_LEVEL, &[commit.root.level])?;
        if commit.chunk_root_moved {
            put(
                &mut self.buf,
                AT_CHUNK_ROOT,
                &commit.chunk_root.bytenr.to_le_bytes(),
            )?;
            put(
                &mut self.buf,
                AT_CHUNK_ROOT_GENERATION,
                &commit.generation.to_le_bytes(),
            )?;
            put(
                &mut self.buf,
                AT_CHUNK_ROOT_LEVEL,
                &[commit.chunk_root.level],
            )?;
        } else if old_chunk_level != commit.chunk_root.level {
            return Err(other("the chunk root changed level without moving"));
        }
        put(
            &mut self.buf,
            AT_BYTES_USED,
            &commit.bytes_used.to_le_bytes(),
        )?;
        put(
            &mut self.buf,
            AT_DEVICE_USED,
            &commit.device_used.to_le_bytes(),
        )?;
        let incompat = le64(&self.buf, AT_INCOMPAT)? | commit.incompat;
        put(&mut self.buf, AT_INCOMPAT, &incompat.to_le_bytes())?;
        let csum = Superblock::parse(&read_back, SB_OFFSETS[0])?.csum;
        let len = u64::try_from(SB_SIZE).unwrap_or(4096);
        let mut first = None;
        for &at in &SB_OFFSETS {
            if at.checked_add(len).is_none_or(|end| end > target.len()) {
                continue;
            }
            put(&mut self.buf, AT_BYTENR, &at.to_le_bytes())?;
            csum.stamp(&mut self.buf);
            let parsed = Superblock::parse(&self.buf, at)?;
            first.get_or_insert(parsed);
            target.write_at(at, &self.buf)?;
        }
        target.flush()?;
        first.ok_or_else(|| other("the device holds no superblock"))
    }
}

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) -> Result<()> {
    let end = at
        .checked_add(bytes.len())
        .ok_or_else(|| other("superblock offset overflows"))?;
    buf.get_mut(at..end)
        .ok_or_else(|| other("the superblock is shorter than its fields"))?
        .copy_from_slice(bytes);
    Ok(())
}
