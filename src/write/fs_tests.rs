// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The writer through [`FileSystemWrite`] on an empty `mkfs.btrfs` volume:
//! the standard operations, power cuts in each, and what it refuses.

use std::collections::BTreeMap;
use std::io::Read;
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use crate::{Btrfs, mount, mount_writable};
use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};
use atlas_fs_core::testkit::{CutMode, ops, run_crash_cuts};

/// `mkfs.btrfs` on 109 MiB, the smallest volume it makes.
fn empty() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let packed: &[u8] = include_bytes!("../fixtures/empty-writable.img.zst");
        let mut out = Vec::new();
        zstd::stream::read::Decoder::new(packed)
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        out
    })
}

fn open(image: &[u8]) -> (Arc<MemTarget>, Btrfs) {
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let volume = mount_writable(target.clone()).unwrap();
    (target, volume)
}

fn writer(volume: &Btrfs) -> &dyn FileSystemWrite {
    volume.writer().unwrap()
}

fn clean(volume: &Btrfs) -> Result<(), String> {
    let report = writer(volume).check().map_err(|e| e.to_string())?;
    if report.is_clean() && report.checked > 0 {
        Ok(())
    } else {
        Err(format!("check: {:?}", report.problems))
    }
}

/// The volume after the operation's setup.
fn prepared(op: &ops::Op) -> Vec<u8> {
    let (target, volume) = open(empty());
    op.prepare(&volume).unwrap();
    writer(&volume).close().unwrap();
    target.snapshot()
}

#[test]
fn an_empty_volume_checks_clean() {
    let (_, volume) = open(empty());
    clean(&volume).unwrap();
}

#[test]
fn the_standard_operations_read_back_and_check_clean() {
    for op in ops::standard(4096) {
        if op.heavy {
            continue;
        }
        let (target, volume) = open(&prepared(&op));
        op.run(&volume)
            .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        // The writing handle reads its own commit.
        let seen = ops::verify(&volume, &op.after(), true, &[]);
        assert!(seen.is_empty(), "{}: {seen:?}", op.name);
        clean(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        writer(&volume).close().unwrap();
        let again = mount(target).unwrap();
        let seen = ops::verify(&again, &op.after(), true, &[]);
        assert!(seen.is_empty(), "{} reopened: {seen:?}", op.name);
    }
}

/// One cut image must be a clean volume holding the tree from before the
/// operation or the one from after it.
fn judge(op: &ops::Op, image: &[u8]) -> Result<(), String> {
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let volume = mount_writable(target).map_err(|e| e.to_string())?;
    clean(&volume)?;
    let before = ops::verify(&volume, &op.before(), true, &[]);
    let after = ops::verify(&volume, &op.after(), true, &[]);
    if before.is_empty() || after.is_empty() {
        Ok(())
    } else {
        Err(format!("neither before ({before:?}) nor after ({after:?})"))
    }
}

/// With `DISK_ATLAS_BTRFS_CUTS=<folder>`, one image per state of the
/// superblocks is left there for `btrfs check` and the kernel.
fn keep(op: &ops::Op, mode: &str, kept: &BTreeMap<Vec<u8>, Vec<u8>>) {
    let Some(folder) = std::env::var_os("DISK_ATLAS_BTRFS_CUTS") else {
        return;
    };
    for (i, image) in kept.values().enumerate() {
        std::fs::write(
            std::path::Path::new(&folder).join(format!("cut-{}-{mode}-{i}.img", op.name)),
            image,
        )
        .unwrap();
    }
}

fn cuts(mode: CutMode, label: &str, heavy: bool) {
    for op in ops::standard(4096) {
        if op.heavy != heavy {
            continue;
        }
        let start = prepared(&op);
        let mut kept = BTreeMap::new();
        let found = run_crash_cuts(
            mode,
            &mut || start.clone(),
            &mut |device: Arc<dyn BlockTarget>| {
                let volume = mount_writable(device)?;
                op.run(&volume)?;
                writer(&volume).close()
            },
            &mut |_, image| {
                let supers = [0x1_0000usize, 0x400_0000]
                    .iter()
                    .flat_map(|&at| image[at..at + 4096].to_vec())
                    .collect::<Vec<u8>>();
                kept.insert(supers, image.to_vec());
                judge(&op, image)
            },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        assert!(found.is_clean(), "{} ({label}): {found}", op.name);
        keep(&op, label, &kept);
    }
}

#[test]
fn a_cut_in_any_operation_leaves_the_old_volume_or_the_new_one() {
    cuts(CutMode::Fail, "fail", false);
}

#[test]
fn a_torn_write_leaves_the_old_volume_or_the_new_one() {
    cuts(CutMode::TearSector, "torn", false);
}

/// The 64 MiB file and the 10 000-file folder.
#[test]
#[ignore = "large: minutes and gigabytes of memory copies"]
fn the_heavy_operations() {
    for op in ops::standard(4096) {
        if !op.heavy {
            continue;
        }
        let (target, volume) = open(&prepared(&op));
        op.run(&volume)
            .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        clean(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        let seen = ops::verify(&volume, &op.after(), true, &[]);
        assert!(seen.is_empty(), "{}: {seen:?}", op.name);
        if let Some(folder) = std::env::var_os("DISK_ATLAS_BTRFS_CUTS") {
            let path = std::path::Path::new(&folder).join(format!("heavy-{}.img", op.name));
            std::fs::write(path, target.snapshot()).unwrap();
        }
    }
}

fn file(w: &dyn FileSystemWrite, dir: atlas_fs_core::fs::NodeId, name: &str, data: &[u8]) {
    w.create_file(
        dir,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
}

#[test]
fn a_cancelled_or_refused_creation_in_a_batch_keeps_the_others() {
    let (target, volume) = open(empty());
    let root = volume.root();
    let w = writer(&volume);
    let big = vec![7u8; 9 << 20];
    w.batch(&mut |w| {
        file(w, root, "first", &big[..5000]);
        let cancelled = w.create_file(
            root,
            "never",
            &mut &big[..],
            big.len() as u64,
            &NewTimes::default(),
            &mut |_| ControlFlow::Break(()),
        );
        assert!(matches!(cancelled, Err(Error::Cancelled)));
        // A source shorter than it said.
        let short = w.create_file(
            root,
            "short",
            &mut &big[..10],
            8000,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        );
        assert!(short.is_err());
        assert!(matches!(
            w.create_dir(root, "first", &NewTimes::default()),
            Err(Error::AlreadyExists { .. })
        ));
        file(w, root, "second", b"small");
        Ok(())
    })
    .unwrap();
    clean(&volume).unwrap();
    let again = mount(target).unwrap();
    let mut names = ops::top_names(&again).unwrap();
    names.sort();
    assert_eq!(names, ["first", "second"]);
}

#[test]
fn what_cannot_be_done_is_refused_and_changes_nothing() {
    let (target, volume) = open(empty());
    let root = volume.root();
    let w = writer(&volume);
    let times = NewTimes::default();
    let outer = w.create_dir(root, "outer", &times).unwrap();
    let inner = w.create_dir(outer, "inner", &times).unwrap();
    file(w, root, "f", b"abc");
    let before = target.snapshot();
    assert!(matches!(w.remove(outer), Err(Error::NotEmpty)));
    assert!(w.remove(root).is_err());
    assert!(w.rename(outer, inner, "loop").is_err());
    assert!(matches!(
        w.rename(outer, root, "f"),
        Err(Error::AlreadyExists { .. })
    ));
    for bad in ["", ".", "..", "a/b", &"x".repeat(256)] {
        assert!(
            matches!(
                w.create_dir(root, bad, &times),
                Err(Error::InvalidName { .. })
            ),
            "{bad:?}"
        );
    }
    let huge = w.create_file(
        root,
        "huge",
        &mut std::io::repeat(1),
        1 << 30,
        &times,
        &mut |_| ControlFlow::Continue(()),
    );
    assert!(matches!(huge, Err(Error::NoSpace { .. })), "{huge:?}");
    // Nothing was committed: the superblock is the one from before.
    assert_eq!(
        target.snapshot()[0x1_0000..0x1_1000],
        before[0x1_0000..0x1_1000]
    );
    clean(&volume).unwrap();
}

#[test]
fn only_the_first_sector_of_the_superblock_changes() {
    let (target, volume) = open(empty());
    writer(&volume)
        .create_dir(volume.root(), "d", &NewTimes::default())
        .unwrap();
    let now = target.snapshot();
    assert_ne!(now[0x1_0000..0x1_0200], empty()[0x1_0000..0x1_0200]);
    assert_eq!(now[0x1_0200..0x1_1000], empty()[0x1_0200..0x1_1000]);
}

#[test]
fn hostile_trees_are_refused_not_followed() {
    // Damage bytes across the metadata of a volume with files and put the
    // block checksums right: every operation answers or fails, none panics.
    let (target, volume) = open(empty());
    let w = writer(&volume);
    let dir = w
        .create_dir(volume.root(), "d", &NewTimes::default())
        .unwrap();
    file(w, dir, "f", &[3; 20000]);
    let base = target.snapshot();
    let sb = crate::open_trees(Arc::new(MemTarget::new(base.clone()))).unwrap();
    let node = sb.superblock().node_size as usize;
    let csum = sb.superblock().csum;
    let blocks: Vec<usize> = (0..base.len() / node)
        .map(|i| i * node)
        .filter(|&at| base[at + 0x20..at + 0x30] == sb.superblock().header_fsid)
        .collect();
    assert!(blocks.len() > 8);
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for _ in 0..400 {
        let mut image = base.clone();
        let at = blocks[next() % blocks.len()];
        for _ in 0..1 + next() % 4 {
            // Mostly item headers and what they point at.
            let spot = if next() % 2 == 0 {
                0x65 + next() % 600
            } else {
                node - 1 - next() % 1500
            };
            image[at + spot] ^= (next() % 255 + 1) as u8;
        }
        csum.stamp(&mut image[at..at + node]);
        let Ok(volume) = mount_writable(Arc::new(MemTarget::new(image))) else {
            continue;
        };
        let w = writer(&volume);
        let root = volume.root();
        let _ = w.create_dir(root, "x", &NewTimes::default());
        if let Ok(Some(d)) = volume.lookup(root, "d") {
            if let Ok(Some(f)) = volume.lookup(d, "f") {
                let _ = w.rename(f, root, "moved");
                let _ = w.remove(f);
            }
            let _ = w.remove(d);
        }
        let _ = w.check();
    }
}
