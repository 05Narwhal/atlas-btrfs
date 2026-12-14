// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The chunk map: where a logical address (what every pointer in a Btrfs
//! tree holds) lives on the one device. Built from the superblock's bootstrap
//! array and then the chunk tree.

use super::bytes::{le16, le64};
use super::{invalid, limit, other, out_of_range, unsupported};
use atlas_fs_core::error::Result;

/// Bytes of a `btrfs_chunk` before its stripes, and of one stripe.
pub(super) const CHUNK_HEADER: usize = 48;
pub(super) const STRIPE_LEN: usize = 32;

pub(super) const TYPE_SYSTEM: u64 = 1 << 1;
pub(super) const TYPE_METADATA: u64 = 1 << 2;
const TYPE_RAID0: u64 = 1 << 3;
const TYPE_RAID1: u64 = 1 << 4;
pub(super) const TYPE_DUP: u64 = 1 << 5;
const TYPE_RAID10: u64 = 1 << 6;
const TYPE_RAID5: u64 = 1 << 7;
const TYPE_RAID6: u64 = 1 << 8;
const TYPE_RAID1C3: u64 = 1 << 9;
const TYPE_RAID1C4: u64 = 1 << 10;
/// Profiles that keep copies of a chunk on several devices.
const MIRRORED_ACROSS: u64 = TYPE_RAID1 | TYPE_RAID1C3 | TYPE_RAID1C4;
/// Profiles that spread one chunk's bytes over several devices.
const STRIPED: u64 = TYPE_RAID0 | TYPE_RAID10 | TYPE_RAID5 | TYPE_RAID6;

/// The most chunks a volume may have (a 1 GiB chunk each: 1 PiB).
const MAX_CHUNKS: usize = 1 << 20;
/// The most stripes a chunk item may list.
const MAX_STRIPES: u16 = 256;
const NOT_WRITABLE: &str = "writing Btrfs chunks other than SINGLE and DUP on one device";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Chunk {
    start: u64,
    len: u64,
    /// Byte offset of this chunk's data on the device.
    physical: u64,
    /// The second copy of a DUP chunk.
    mirror: Option<u64>,
    /// The block group type and profile bits.
    flags: u64,
    /// False when a write would not keep every copy: a profile or a stripe
    /// list this writer does not handle.
    writable: bool,
}

/// Where the writes of one range go.
#[derive(Debug, Clone, Copy)]
pub(super) struct Copies {
    /// The device offset of each copy: one, or two for DUP.
    pub at: [Option<u64>; 2],
    /// The chunk's block group type and profile bits.
    pub flags: u64,
}

/// Logical-to-physical address translation, sorted by logical start.
#[derive(Debug, Default, Clone)]
pub(super) struct ChunkMap {
    chunks: Vec<Chunk>,
}

impl ChunkMap {
    /// Adds the chunk item `data` (the value of the key `(256, CHUNK_ITEM,
    /// logical)`) for a volume whose one device has id `devid`.
    pub fn add(&mut self, logical: u64, data: &[u8], devid: u64) -> Result<()> {
        let len = le64(data, 0)?;
        let flags = le64(data, 24)?;
        let num_stripes = le16(data, 44)?;
        if len == 0 {
            return Err(invalid("chunk length", 0));
        }
        if num_stripes == 0 || num_stripes > MAX_STRIPES {
            return Err(invalid("chunk num_stripes", u64::from(num_stripes)));
        }
        if flags & STRIPED != 0 {
            return Err(unsupported(
                "Btrfs RAID0, RAID5, RAID6 and RAID10 profiles (the data is spread over several devices)",
            ));
        }
        let need = usize::from(num_stripes)
            .checked_mul(STRIPE_LEN)
            .and_then(|n| n.checked_add(CHUNK_HEADER))
            .ok_or_else(|| other("chunk size overflows"))?;
        if data.len() < need {
            return Err(out_of_range(
                "chunk item size",
                u64::try_from(data.len()).unwrap_or(u64::MAX),
                "stripes",
                u64::try_from(need).unwrap_or(u64::MAX),
            ));
        }
        logical
            .checked_add(len)
            .ok_or_else(|| other("chunk end overflows"))?;
        // The first stripe on this device holds the data; DUP keeps an
        // identical second copy on the same device.
        let mut here = [None, None];
        let mut ours = 0usize;
        for i in 0..usize::from(num_stripes) {
            let at = i
                .checked_mul(STRIPE_LEN)
                .and_then(|n| n.checked_add(CHUNK_HEADER))
                .ok_or_else(|| other("chunk size overflows"))?;
            if le64(data, at)? == devid {
                let physical = le64(data, at.saturating_add(8))?;
                physical
                    .checked_add(len)
                    .ok_or_else(|| other("chunk end overflows"))?;
                if let Some(slot) = here.get_mut(ours) {
                    *slot = Some(physical);
                }
                ours = ours.saturating_add(1);
            }
        }
        let [first, second] = here;
        let physical = first.ok_or_else(|| other("chunk has no stripe on the volume's device"))?;
        let dup = flags & TYPE_DUP != 0;
        let expected: u16 = if dup { 2 } else { 1 };
        let writable = flags & MIRRORED_ACROSS == 0
            && num_stripes == expected
            && ours == usize::from(expected);
        self.insert(Chunk {
            start: logical,
            len,
            physical,
            mirror: second.filter(|_| dup),
            flags,
            writable,
        })
    }

    fn insert(&mut self, chunk: Chunk) -> Result<()> {
        let at = self.chunks.partition_point(|c| c.start < chunk.start);
        if let Some(same) = self.chunks.get(at).filter(|c| c.start == chunk.start) {
            // The system chunk is in both the bootstrap array and the chunk
            // tree; the two must agree.
            return if *same == chunk {
                Ok(())
            } else {
                Err(other("two chunk items disagree about one chunk"))
            };
        }
        let end = chunk.start.saturating_add(chunk.len);
        if self.chunks.get(at).is_some_and(|next| next.start < end) {
            return Err(other("chunks overlap"));
        }
        if let Some(prev) = at.checked_sub(1).and_then(|p| self.chunks.get(p))
            && prev.start.saturating_add(prev.len) > chunk.start
        {
            return Err(other("chunks overlap"));
        }
        if self.chunks.len() >= MAX_CHUNKS {
            return Err(limit("chunks", MAX_CHUNKS as u64));
        }
        self.chunks.insert(at, chunk);
        Ok(())
    }

    /// Checks that every chunk can be written: SINGLE or DUP, inside the
    /// device, and no two copies anywhere on the same bytes (a write to one
    /// would damage the other).
    pub fn check_writable(&self, device_len: u64) -> Result<()> {
        let mut ranges = Vec::with_capacity(self.chunks.len().saturating_mul(2));
        for chunk in &self.chunks {
            if !chunk.writable {
                return Err(unsupported(NOT_WRITABLE));
            }
            for physical in [Some(chunk.physical), chunk.mirror].into_iter().flatten() {
                let end = physical.saturating_add(chunk.len);
                if end > device_len {
                    return Err(out_of_range("chunk stripe end", end, "device", device_len));
                }
                ranges.push((physical, end));
            }
        }
        ranges.sort_unstable();
        let mut highest = 0u64;
        for (start, end) in ranges {
            if start < highest {
                return Err(other("two chunk stripes overlap on the device"));
            }
            highest = end;
        }
        Ok(())
    }

    /// Where a write of `len` bytes at `logical` goes; the range must lie in
    /// one writable chunk.
    pub fn copies(&self, logical: u64, len: u64) -> Result<Copies> {
        let chunk = self.chunk_at(logical)?;
        if !chunk.writable {
            return Err(unsupported(NOT_WRITABLE));
        }
        let within = logical.saturating_sub(chunk.start);
        let room = chunk.len.saturating_sub(within);
        if len > room {
            return Err(out_of_range("write length", len, "chunk end", room));
        }
        Ok(Copies {
            at: [
                Some(chunk.physical.saturating_add(within)),
                chunk.mirror.map(|m| m.saturating_add(within)),
            ],
            flags: chunk.flags,
        })
    }

    /// Each chunk's logical start, length and type bits.
    #[cfg(test)]
    pub fn ranges(&self) -> Vec<(u64, u64, u64)> {
        self.chunks
            .iter()
            .map(|c| (c.start, c.len, c.flags))
            .collect()
    }

    /// The chunk that holds `logical`.
    fn chunk_at(&self, logical: u64) -> Result<&Chunk> {
        let after = self.chunks.partition_point(|c| c.start <= logical);
        let chunk = after
            .checked_sub(1)
            .and_then(|i| self.chunks.get(i))
            .ok_or_else(|| out_of_range("logical address", logical, "first chunk", 0))?;
        if logical.saturating_sub(chunk.start) >= chunk.len {
            return Err(out_of_range(
                "logical address",
                logical,
                "chunk end",
                chunk.start.saturating_add(chunk.len),
            ));
        }
        Ok(chunk)
    }

    /// The device offset of `logical`, and how many bytes from there to the
    /// end of the chunk.
    pub fn map(&self, logical: u64) -> Result<(u64, u64)> {
        let chunk = self.chunk_at(logical)?;
        let within = logical.saturating_sub(chunk.start);
        Ok((
            chunk.physical.saturating_add(within),
            chunk.len.saturating_sub(within),
        ))
    }

    /// Parses the bootstrap array of the superblock: pairs of a disk key and
    /// a chunk item.
    pub fn from_bootstrap(array: &[u8], devid: u64) -> Result<Self> {
        let mut map = Self::default();
        let mut at = 0usize;
        while at < array.len() {
            // The disk key: objectid, type, offset.
            let objectid = le64(array, at)?;
            let ty = *array
                .get(at.saturating_add(8))
                .ok_or_else(|| other("bootstrap array is cut short"))?;
            let logical = le64(array, at.saturating_add(9))?;
            if objectid != 256 || ty != super::tree::CHUNK_ITEM {
                return Err(invalid("sys_chunk_array key", objectid));
            }
            let item = at.saturating_add(17);
            let rest = array
                .get(item..)
                .ok_or_else(|| other("bootstrap array is cut short"))?;
            let stripes = usize::from(le16(rest, 44)?);
            let size = stripes
                .checked_mul(STRIPE_LEN)
                .and_then(|n| n.checked_add(CHUNK_HEADER))
                .ok_or_else(|| other("chunk size overflows"))?;
            let data = rest
                .get(..size)
                .ok_or_else(|| other("bootstrap array is cut short"))?;
            map.add(logical, data, devid)?;
            at = item
                .checked_add(size)
                .ok_or_else(|| other("bootstrap array overflows"))?;
        }
        Ok(map)
    }
}
