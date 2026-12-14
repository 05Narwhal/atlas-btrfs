// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compressed file data: which algorithm a file asks for, and the bytes of one
//! compressed extent.
//!
//! All measured on kernel-made volumes (B7 lines of the design). A file is
//! cut in pieces of 128 KiB (the last one rounded up to the sector with
//! zeros); a piece is stored compressed when its compressed size, rounded up
//! to the sector, is smaller than its own size rounded up the same way, else
//! plain. The kernel decides the algorithm from the inode's COMPRESS flag and
//! its `btrfs.compression` attribute (zlib when there is none).
//!
//! The three formats: zlib is an RFC 1950 stream, zstd is one frame with a
//! window of at most 128 KiB, and LZO is a 4-byte total length followed by
//! one segment (a 4-byte length and an LZO1X stream) per input sector, where a
//! segment header never starts in the last 3 bytes of a disk sector.

use super::super::other;
use super::ops::{NOCOMPRESS, NODATACOW, NODATASUM};
use atlas_fs_core::error::{Error, Result};

/// The inode flag that asks for compressed data.
pub(crate) const COMPRESS: u64 = 1 << 11;
/// The attribute that holds the algorithm, and its level.
pub(crate) const PROPERTY: &str = "btrfs.compression";
/// The uncompressed size of a piece.
pub(crate) const PIECE: usize = 128 * 1024;
/// The most compressed bytes an inline extent holds.
pub(crate) const INLINE_MAX: usize = 2048;

pub(super) const INCOMPAT_LZO: u64 = 1 << 3;
pub(super) const INCOMPAT_ZSTD: u64 = 1 << 4;
const DEFAULT_LEVEL: i32 = 3;
const ZLIB_MAX: i32 = 9;
const ZSTD_MAX: i32 = 15;
/// The largest window an extent's zstd frame may ask for (2^17 = 128 KiB).
const ZSTD_WINDOW_LOG: u32 = 17;

/// A compression algorithm and its level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algo {
    Zlib(u8),
    Zstd(i32),
    Lzo,
}

impl Algo {
    /// The file extent item's compression byte.
    pub fn code(self) -> u8 {
        match self {
            Self::Zlib(_) => 1,
            Self::Lzo => 2,
            Self::Zstd(_) => 3,
        }
    }

    /// The superblock incompat bit a volume needs to hold this algorithm.
    pub fn incompat(self) -> u64 {
        match self {
            Self::Zlib(_) => 0,
            Self::Lzo => INCOMPAT_LZO,
            Self::Zstd(_) => INCOMPAT_ZSTD,
        }
    }

    /// The name with no level, as a new inode inherits it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Zlib(_) => "zlib",
            Self::Lzo => "lzo",
            Self::Zstd(_) => "zstd",
        }
    }
}

/// What a value of the `btrfs.compression` attribute asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Property {
    /// An empty value: no property.
    Clear,
    /// `no` or `none`: never compress.
    Off,
    /// An algorithm.
    On(Algo),
}

fn level(rest: &[u8], max: i32) -> i32 {
    let parsed = rest
        .strip_prefix(b":")
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&l| l > 0);
    parsed.unwrap_or(DEFAULT_LEVEL).min(max)
}

/// Reads a property value as the kernel does: a value that starts with an
/// algorithm's name is that algorithm (what follows a colon is its level; a
/// level that is not a positive number is the default), `no` and `none` turn
/// compression off, an empty value removes the property, and anything else is
/// refused.
pub(crate) fn parse_property(value: &[u8]) -> Option<Property> {
    if value.is_empty() {
        return Some(Property::Clear);
    }
    if value == b"no" || value == b"none" {
        return Some(Property::Off);
    }
    if let Some(rest) = value.strip_prefix(b"zlib") {
        let l = u8::try_from(level(rest, ZLIB_MAX)).unwrap_or(3);
        return Some(Property::On(Algo::Zlib(l)));
    }
    if let Some(rest) = value.strip_prefix(b"zstd") {
        return Some(Property::On(Algo::Zstd(level(rest, ZSTD_MAX))));
    }
    if value.starts_with(b"lzo") {
        return Some(Property::On(Algo::Lzo));
    }
    None
}

/// The algorithm data written to an inode with `flags` and the attribute
/// `value` is compressed with; none for a file the kernel would not compress
/// (no COMPRESS flag, NOCOMPRESS, or no checksums to keep).
pub(crate) fn algo_for(flags: u64, value: Option<&[u8]>) -> Option<Algo> {
    if flags & COMPRESS == 0 || flags & (NOCOMPRESS | NODATACOW | NODATASUM) != 0 {
        return None;
    }
    match value.and_then(parse_property) {
        Some(Property::On(a)) => Some(a),
        // The flag without an algorithm is the kernel's default.
        _ => Some(Algo::Zlib(u8::try_from(DEFAULT_LEVEL).unwrap_or(3))),
    }
}

fn round_up(v: usize, unit: usize) -> usize {
    v.div_ceil(unit.max(1)).saturating_mul(unit.max(1))
}

fn failed(what: &'static str) -> Error {
    other(what)
}

/// The compressed form of `input`, not padded. For LZO `input` is cut in
/// segments of one sector.
pub(crate) fn compress(algo: Algo, input: &[u8], sector: usize) -> Result<Vec<u8>> {
    match algo {
        Algo::Zlib(l) => Ok(miniz_oxide::deflate::compress_to_vec_zlib(input, l)),
        Algo::Zstd(l) => {
            let mut c = zstd::bulk::Compressor::new(l).map_err(|_| failed("zstd"))?;
            c.set_parameter(zstd::zstd_safe::CParameter::WindowLog(ZSTD_WINDOW_LOG))
                .map_err(|_| failed("zstd window"))?;
            c.compress(input).map_err(|_| failed("zstd"))
        }
        Algo::Lzo => {
            let sector = sector.max(512);
            let mut dict = lzokay_native::Dict::new();
            let mut out = vec![0u8; 4];
            for chunk in input.chunks(sector) {
                // A segment header never starts in the last 3 bytes of a sector.
                let room = sector.saturating_sub(out.len().checked_rem(sector).unwrap_or(0));
                if room < 4 {
                    out.resize(out.len().saturating_add(room), 0);
                }
                let seg = lzokay_native::compress_with_dict(chunk, &mut dict)
                    .map_err(|_| failed("lzo"))?;
                let n = u32::try_from(seg.len()).map_err(|_| failed("lzo segment"))?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&seg);
            }
            let total = u32::try_from(out.len()).map_err(|_| failed("lzo length"))?;
            out.get_mut(..4)
                .ok_or_else(|| failed("lzo header"))?
                .copy_from_slice(&total.to_le_bytes());
            Ok(out)
        }
    }
}

/// The bytes of a regular extent for one piece, `piece` being the piece's
/// data padded with zeros to a whole number of sectors; none when
/// compressing saves no whole sector.
pub(crate) fn pack_piece(algo: Algo, piece: &[u8], sector: usize) -> Result<Option<Vec<u8>>> {
    let packed = compress(algo, piece, sector)?;
    let saves = round_up(packed.len(), sector) < round_up(piece.len(), sector);
    Ok(saves.then_some(packed))
}

/// The bytes of an inline extent for a file of up to one sector, or none when
/// they would not be shorter than the file or would not fit an inline item.
pub(crate) fn pack_inline(algo: Algo, data: &[u8], sector: usize) -> Result<Option<Vec<u8>>> {
    let packed = compress(algo, data, sector)?;
    Ok((packed.len() < data.len() && packed.len() <= INLINE_MAX).then_some(packed))
}
