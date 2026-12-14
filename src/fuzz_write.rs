// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The harness of the `btrfs_write` fuzz target: a small written volume (one
//! per checksum kind, metadata DUP), a
//! few bytes of its metadata changed (checksums put right, so the damage
//! reaches the code), then a script of write operations.
//!
//! Nothing may panic or loop. With nothing damaged, every script must leave a
//! volume the writer's own check calls clean.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::csum::ChecksumKind;
use crate::{mount, mount_writable};
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes, NodeId};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

const SUPER_AT: usize = 0x1_0000;
const PAGE: u64 = 4096;
const MAX_STEPS: usize = 12;

/// The base volume and where its tree blocks are, by logical address (both
/// copies of a DUP block together).
struct Base {
    image: Vec<u8>,
    node: usize,
    csum: ChecksumKind,
    blocks: Vec<Vec<usize>>,
}

/// A target over the shared base: writes go to pages of its own.
struct Overlay {
    base: &'static [u8],
    pages: Mutex<HashMap<u64, Vec<u8>>>,
}

impl BlockSource for Overlay {
    fn len(&self) -> u64 {
        self.base.len() as u64
    }

    fn sector_size(&self) -> u32 {
        512
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        let pages = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let (page, within) = (at / PAGE, (at % PAGE) as usize);
            let take = (PAGE as usize - within).min(buf.len() - done);
            let from: &[u8] = match pages.get(&page) {
                Some(held) => &held[within..within + take],
                None => &self.base[at as usize..at as usize + take],
            };
            buf[done..done + take].copy_from_slice(from);
            done += take;
        }
        Ok(())
    }
}

impl BlockTarget for Overlay {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        let mut pages = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let (page, within) = (at / PAGE, (at % PAGE) as usize);
            let take = (PAGE as usize - within).min(buf.len() - done);
            let start = (page * PAGE) as usize;
            let held = pages.entry(page).or_insert_with(|| {
                let end = (start + PAGE as usize).min(self.base.len());
                let mut held = self.base[start..end].to_vec();
                held.resize(PAGE as usize, 0);
                held
            });
            held[within..within + take].copy_from_slice(&buf[done..done + take]);
            done += take;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

fn nothing(_: u64) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn data(len: u64, fill: u8) -> impl Read {
    std::io::repeat(fill).take(len)
}

/// Bytes that compress partly: stretches of one byte between noise.
fn mixed(len: u64, seed: u64) -> impl Read {
    let mut x = seed | 1;
    let bytes: Vec<u8> = (0..len)
        .map(|at| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if (at / 300) % 3 == 0 {
                x.to_le_bytes()[3]
            } else {
                7
            }
        })
        .collect();
    std::io::Cursor::new(bytes)
}

const KINDS: [(&[u8], ChecksumKind); 5] = [
    (
        include_bytes!("fixtures/empty-writable.img.zst"),
        ChecksumKind::Crc32c,
    ),
    (
        include_bytes!("fixtures/empty-writable-xxhash.img.zst"),
        ChecksumKind::XxHash64,
    ),
    (
        include_bytes!("fixtures/empty-writable-sha256.img.zst"),
        ChecksumKind::Sha256,
    ),
    (
        include_bytes!("fixtures/empty-writable-blake2.img.zst"),
        ChecksumKind::Blake2b,
    ),
    // A volume with a snapshot, reflinks and zstd files: shared tree blocks
    // and data extents (`fixtures/make_share_fixture.sh`).
    (
        include_bytes!("fixtures/shared-writable.img.zst"),
        ChecksumKind::Crc32c,
    ),
];

fn build(packed: &[u8], csum: ChecksumKind) -> Base {
    let mut image = Vec::new();
    zstd::stream::read::Decoder::new(packed)
        .and_then(|mut d| d.read_to_end(&mut image))
        .expect("fixture");
    let target = Arc::new(atlas_fs_core::io::block::MemTarget::new(image));
    let volume = mount_writable(target.clone()).expect("mount");
    let w = volume.writer().expect("writer");
    let times = NewTimes::default();
    let d = w.create_dir(volume.root(), "d", &times).expect("folder");
    w.create_dir(d, "e", &times).expect("folder");
    for (dir, name, len) in [(volume.root(), "f", 100), (d, "g", 20_000), (d, "h", 9000)] {
        w.create_file(dir, name, &mut data(len, 5), len, &times, &mut nothing)
            .expect("file");
    }
    w.close().expect("close");
    let image = target.snapshot();
    let node = u32::from_le_bytes(
        image[SUPER_AT + 0x94..SUPER_AT + 0x98]
            .try_into()
            .expect("4"),
    ) as usize;
    let fsid = image[SUPER_AT + 0x20..SUPER_AT + 0x30].to_vec();
    let mut by_address: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    // Tree blocks are sector aligned, not node aligned, on the device.
    let mut at = 1 << 20;
    while at + node <= image.len() {
        if image[at + 0x20..at + 0x30] == fsid[..] {
            let bytenr = u64::from_le_bytes(image[at + 0x30..at + 0x38].try_into().expect("8"));
            by_address.entry(bytenr).or_default().push(at);
            at += node;
        } else {
            at += 4096;
        }
    }
    Base {
        image,
        node,
        csum,
        blocks: by_address.into_values().collect(),
    }
}

fn base(kind: usize) -> &'static Base {
    static BASES: [OnceLock<Base>; 5] = [const { OnceLock::new() }; 5];
    let (packed, csum) = KINDS[kind % 5];
    BASES[kind % 5].get_or_init(|| build(packed, csum))
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    fn word(&mut self) -> usize {
        usize::from(u16::from_le_bytes([self.byte(), self.byte()]))
    }
}

/// Changes a few metadata bytes. Returns how many changes there were.
fn damage(base: &Base, target: &Overlay, input: &mut Input<'_>) -> usize {
    let changes = usize::from(input.byte() % 6);
    for _ in 0..changes {
        let pick = input.word();
        let spot = input.word();
        let flip = input.byte() | 1;
        let (places, len): (Vec<usize>, usize) = if pick.is_multiple_of(8) {
            (vec![SUPER_AT], 4096)
        } else {
            (base.blocks[pick % base.blocks.len()].clone(), base.node)
        };
        // Half the changes land where headers and item tables are.
        let within = if spot.is_multiple_of(2) {
            0x30 + (spot / 2) % 0x300
        } else {
            0x20 + (spot / 2) % (len - 0x20)
        };
        for at in places {
            let mut block = vec![0u8; len];
            if target.read_at(at as u64, &mut block).is_err() {
                continue;
            }
            block[within] ^= flip;
            base.csum.stamp(&mut block);
            let _ = target.write_at(at as u64, &block);
        }
    }
    changes
}

const NAMES: [&str; 17] = [
    "d",
    "e",
    "f",
    "g",
    "h",
    "n",
    "m",
    "a-longer-name-for-an-item",
    "vol",
    "snap",
    "z",
    "big",
    "big-twin",
    "f3",
    "f4",
    "c2",
    "f10",
];

fn pick_node(volume: &dyn FileSystem, input: &mut Input<'_>) -> NodeId {
    let mut at = volume.root();
    for _ in 0..input.byte() % 4 {
        let name = NAMES[usize::from(input.byte()) % NAMES.len()];
        match volume.lookup(at, name) {
            Ok(Some(next)) => at = next,
            _ => break,
        }
    }
    at
}

fn step(volume: &dyn FileSystem, w: &dyn FileSystemWrite, input: &mut Input<'_>) {
    let times = NewTimes::default();
    let op = input.byte() % 13;
    let node = pick_node(volume, input);
    let name = NAMES[usize::from(input.byte()) % NAMES.len()];
    let len = (input.word() as u64) * 3;
    match op {
        0 => drop(w.create_dir(node, name, &times)),
        1 if (len / 3).is_multiple_of(3) => drop(w.create_file(
            node,
            name,
            &mut mixed(len, len | 1),
            len,
            &times,
            &mut nothing,
        )),
        1 => drop(w.create_file(node, name, &mut data(len, 7), len, &times, &mut nothing)),
        2 if (len / 3).is_multiple_of(2) => {
            drop(w.overwrite(node, &mut mixed(len, len | 1), len, &times, &mut nothing));
        }
        2 => drop(w.overwrite(node, &mut data(len, 9), len, &times, &mut nothing)),
        3 => {
            let to = pick_node(volume, input);
            drop(w.rename(node, to, name));
        }
        4 => drop(w.remove(node)),
        5 => drop(w.set_mode(node, len as u32)),
        6 => drop(w.batch(&mut |w| {
            for i in 0..(len % 40) {
                let made = format!("{name}{i}");
                w.create_file(
                    node,
                    &made,
                    &mut data(i * 700, 3),
                    i * 700,
                    &times,
                    &mut nothing,
                )?;
            }
            Ok(())
        })),
        7 => drop(w.check_name(node, name)),
        8 => {
            // Attribute names: some collide in the hash, some are refused.
            let attr = match len % 5 {
                0 => format!("user.{name}"),
                1 => "user.c1371838".to_owned(),
                2 => "user.c2000402".to_owned(),
                3 => format!("security.{name}"),
                _ => "btrfs.compression".to_owned(),
            };
            if len % 5 == 4 {
                // The compression property: valid values and refused ones.
                const VALUES: [&[u8]; 8] = [
                    b"zstd", b"zlib:3", b"lzo", b"none", b"", b"zstd:15", b"no", b"bogus",
                ];
                let value = VALUES[(len / 5) as usize % VALUES.len()];
                drop(w.write_xattr(
                    node,
                    &attr,
                    &mut &value[..],
                    value.len() as u64,
                    &mut nothing,
                ));
            } else {
                let size = len % 4000;
                drop(w.write_xattr(node, &attr, &mut data(size, 5), size, &mut nothing));
            }
        }
        9 => {
            let attr = if len.is_multiple_of(2) {
                format!("user.{name}")
            } else {
                "user.c1371838".to_owned()
            };
            drop(w.remove_xattr(node, &attr));
        }
        10 => {
            let to = pick_node(volume, input);
            drop(w.link(node, to, name));
        }
        11 => drop(w.remove_name(node, name)),
        _ => {
            let target = "t".repeat(usize::from(input.byte()) * 17 % 4200);
            drop(w.create_link(
                node,
                name,
                &target,
                atlas_fs_core::fs::LinkKind::Symlink { directory: false },
                &times,
            ));
        }
    }
}

/// One run of the fuzz target.
pub fn run(bytes: &[u8]) {
    let mut input = Input(bytes);
    // Half crc32c; the other kinds one time in ten each, the volume with a
    // snapshot two in ten.
    let base = base(match input.byte() % 10 {
        0..=3 => 0,
        4 => 1,
        5 => 2,
        6 => 3,
        _ => 4,
    });
    let target = Arc::new(Overlay {
        base: &base.image,
        pages: Mutex::new(HashMap::new()),
    });
    let damaged = damage(base, &target, &mut input) > 0;
    let volume = match mount_writable(target.clone()) {
        Ok(volume) => volume,
        Err(e) => {
            assert!(damaged, "the whole volume must mount: {e}");
            return;
        }
    };
    let w = volume.writer().expect("mounted writable");
    for _ in 0..MAX_STEPS {
        if input.0.is_empty() {
            break;
        }
        step(&volume, w, &mut input);
    }
    let report = w.check();
    if !damaged {
        let report = report.expect("check runs");
        assert!(report.is_clean(), "{:?}", report.problems);
        let again = mount(target).expect("mounts again");
        assert!(again.read_dir(again.root()).is_ok());
    }
}
