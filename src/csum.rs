// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The four checksums a Btrfs volume may use for its metadata: crc32c,
//! xxhash64, sha256 and blake2b (256-bit). A superblock or tree block keeps
//! its checksum in its first 32 bytes, zero padded, over everything after
//! them. Each of the four is checked against `mkfs.btrfs` volumes.

use blake2::Blake2b256;
use sha2::{Digest, Sha256};

use super::crc::crc32c;

/// Bytes at the start of a superblock or tree block that hold its checksum.
pub(super) const CSUM_FIELD: usize = 32;

/// The checksum a volume uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumKind {
    Crc32c,
    XxHash64,
    Sha256,
    Blake2b,
}

impl ChecksumKind {
    /// How many bytes of the checksum field this kind fills.
    pub(super) fn len(self) -> usize {
        match self {
            Self::Crc32c => 4,
            Self::XxHash64 => 8,
            Self::Sha256 | Self::Blake2b => 32,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Crc32c => "crc32c",
            Self::XxHash64 => "xxhash64",
            Self::Sha256 => "sha256",
            Self::Blake2b => "blake2b",
        }
    }

    /// The value of `csum_type` in the superblock.
    pub(super) fn from_type(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::Crc32c),
            1 => Some(Self::XxHash64),
            2 => Some(Self::Sha256),
            3 => Some(Self::Blake2b),
            _ => None,
        }
    }

    /// The checksum field of a block whose other bytes are `body`.
    pub(super) fn field(self, body: &[u8]) -> [u8; CSUM_FIELD] {
        let mut out = [0u8; CSUM_FIELD];
        match self {
            Self::Crc32c => copy_into(&mut out, &crc32c(body).to_le_bytes()),
            Self::XxHash64 => copy_into(&mut out, &xxhash64(body).to_le_bytes()),
            Self::Sha256 => copy_into(&mut out, &Sha256::digest(body)),
            Self::Blake2b => copy_into(&mut out, &Blake2b256::digest(body)),
        }
        out
    }

    /// True when the checksum field at the start of `block` matches the rest
    /// of it.
    pub(super) fn matches(self, block: &[u8]) -> bool {
        match block.split_at_checked(CSUM_FIELD) {
            Some((stored, body)) => stored == self.field(body),
            None => false,
        }
    }

    /// Writes the checksum of `block` into its first 32 bytes. A block shorter
    /// than that is left alone.
    pub(super) fn stamp(self, block: &mut [u8]) {
        if let Some((stored, body)) = block.split_at_mut_checked(CSUM_FIELD) {
            stored.copy_from_slice(&self.field(body));
        }
    }
}

/// Copies `from` to the start of `to`; every caller's value fits.
fn copy_into(to: &mut [u8; CSUM_FIELD], from: &[u8]) {
    for (t, f) in to.iter_mut().zip(from) {
        *t = *f;
    }
}

const P1: u64 = 0x9E37_79B1_85EB_CA87;
const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const P3: u64 = 0x1656_67B1_9E37_79F9;
const P4: u64 = 0x85EB_CA77_C2B2_AE63;
const P5: u64 = 0x27D4_EB2F_1656_67C5;

fn round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(31)
        .wrapping_mul(P1)
}

fn merge(acc: u64, v: u64) -> u64 {
    (acc ^ round(0, v)).wrapping_mul(P1).wrapping_add(P4)
}

/// The first `N` bytes of `data` and what follows them.
fn head<const N: usize>(data: &[u8]) -> Option<([u8; N], &[u8])> {
    let (h, t) = data.split_first_chunk::<N>()?;
    Some((*h, t))
}

/// XXH64 with seed 0, as Btrfs uses it.
fn xxhash64(data: &[u8]) -> u64 {
    let mut rest = data;
    let mut h = if data.len() >= 32 {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u64.wrapping_sub(P1)];
        while let Some((stripe, tail)) = head::<32>(rest) {
            let (lanes, _) = stripe.as_chunks::<8>();
            for (acc, lane) in v.iter_mut().zip(lanes) {
                *acc = round(*acc, u64::from_le_bytes(*lane));
            }
            rest = tail;
        }
        let [v1, v2, v3, v4] = v;
        let mut h = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        for acc in v {
            h = merge(h, acc);
        }
        h
    } else {
        P5
    };
    h = h.wrapping_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
    while let Some((word, tail)) = head::<8>(rest) {
        h ^= round(0, u64::from_le_bytes(word));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        rest = tail;
    }
    if let Some((word, tail)) = head::<4>(rest) {
        h ^= u64::from(u32::from_le_bytes(word)).wrapping_mul(P1);
        h = h.rotate_left(23).wrapping_mul(P2).wrapping_add(P3);
        rest = tail;
    }
    for &byte in rest {
        h ^= u64::from(byte).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_vectors() {
        // XXH64 of the empty input and of "abc", seed 0.
        assert_eq!(xxhash64(b""), 0xEF46_DB37_51D8_E999);
        assert_eq!(xxhash64(b"abc"), 0x44BC_2CF5_AD77_0999);
        // SHA-256 of "abc" (FIPS 180-4) and BLAKE2b-256 of "abc".
        assert_eq!(
            ChecksumKind::Sha256.field(b"abc")[..4],
            [0xba, 0x78, 0x16, 0xbf]
        );
        assert_eq!(
            ChecksumKind::Blake2b.field(b"abc")[..4],
            [0xbd, 0xdd, 0x81, 0x3c]
        );
    }

    #[test]
    fn stamped_blocks_match_and_damage_does_not() {
        for kind in [
            ChecksumKind::Crc32c,
            ChecksumKind::XxHash64,
            ChecksumKind::Sha256,
            ChecksumKind::Blake2b,
        ] {
            let mut block: Vec<u8> = (0..200u32).map(|i| (i * 7) as u8).collect();
            kind.stamp(&mut block);
            assert!(kind.matches(&block), "{}", kind.name());
            block[150] ^= 1;
            assert!(!kind.matches(&block), "{}", kind.name());
            assert!(!kind.matches(&block[..8]));
        }
    }
}
