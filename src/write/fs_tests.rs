// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

fn unpack(packed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    zstd::stream::read::Decoder::new(packed)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// `mkfs.btrfs` on 109 MiB, the smallest volume it makes.
fn empty() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| unpack(include_bytes!("../fixtures/empty-writable.img.zst")))
}

/// `mkfs.btrfs` on 256 MiB, for the large operations.
fn roomy() -> Vec<u8> {
    unpack(include_bytes!("../fixtures/empty-writable-256m.img.zst"))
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
        let again = mount(target.clone()).unwrap();
        let seen = ops::verify(&again, &op.after(), true, &[]);
        assert!(seen.is_empty(), "{} reopened: {seen:?}", op.name);
        dump(&op, "done", &target.snapshot());
    }
}

/// With `DISK_ATLAS_BTRFS_CUTS=<folder>`, the finished image and what it must
/// hold are left there for `btrfs check` and the kernel.
fn dump(op: &ops::Op, label: &str, image: &[u8]) {
    let Some(folder) = std::env::var_os("DISK_ATLAS_BTRFS_CUTS") else {
        return;
    };
    let (before, after) = (op.before(), op.after());
    ops::dump(
        std::path::Path::new(&folder),
        &format!("{label}-{}", op.name),
        "btrfs",
        image,
        &after,
        &after.gone_since(&before),
    )
    .unwrap();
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
        let (target, volume) = open(&roomy());
        op.prepare(&volume).unwrap();
        op.run(&volume)
            .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        clean(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        let seen = ops::verify(&volume, &op.after(), true, &[]);
        assert!(seen.is_empty(), "{}: {seen:?}", op.name);
        dump(&op, "heavy", &target.snapshot());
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

/// Every folder and file below `dir`, files with the SHA-256 of their bytes.
fn walk(
    fs: &Btrfs,
    dir: atlas_fs_core::fs::NodeId,
    prefix: &str,
    out: &mut Vec<(String, String, u64)>,
) {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = atlas_fs_core::fs::DirBatch::default();
    loop {
        let progress = stream.next_batch(&mut batch, 4096).unwrap();
        if progress == atlas_fs_core::fs::DirProgress::Done {
            break;
        }
    }
    for entry in batch.iter() {
        let path = format!("{prefix}{}", entry.name);
        if entry.kind == atlas_fs_core::fs::NodeKind::Directory {
            walk(fs, entry.node, &format!("{path}/"), out);
        } else if entry.kind == atlas_fs_core::fs::NodeKind::File {
            let data = fs
                .open(entry.node, atlas_fs_core::fs::Stream::Data)
                .unwrap();
            let mut hash = <sha2::Sha256 as sha2::Digest>::new();
            let (mut at, len) = (0, data.len());
            let mut buf = vec![0u8; 1 << 20];
            while at < len {
                let n = (len - at).min(1 << 20) as usize;
                data.read_at(at, &mut buf[..n]).unwrap();
                sha2::Digest::update(&mut hash, &buf[..n]);
                at += n as u64;
            }
            let hex: String = sha2::Digest::finalize(hash)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            out.push((path, hex, len));
        }
    }
}

/// `DISK_ATLAS_BTRFS_EDIT=<image>`: every operation on a copy of a volume the
/// kernel made and filled (it is changed). What it must then hold goes to
/// `<image>.sha256` for the kernel to compare.
#[test]
#[ignore = "edits the image named by DISK_ATLAS_BTRFS_EDIT"]
fn edit_a_kernel_image() {
    let path = std::env::var("DISK_ATLAS_BTRFS_EDIT").expect("DISK_ATLAS_BTRFS_EDIT");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let volume = mount_writable(target.clone()).unwrap();
    let w = writer(&volume);
    let root = volume.root();
    let mut found = Vec::new();
    walk(&volume, root, "", &mut found);
    assert!(found.len() > 20, "{} files", found.len());
    let times = NewTimes::default();
    let moved = w.create_dir(root, "moved", &times).unwrap();
    for (i, (file_path, _, _)) in found.iter().enumerate() {
        let node = ops::find(&volume, file_path).unwrap();
        match i % 4 {
            0 => w.remove(node).unwrap(),
            1 => {
                let data = ops::Data {
                    len: (i as u64 * 3571) % 200_000,
                    seed: i as u64,
                };
                w.overwrite(node, &mut data.reader(), data.len, &times, &mut |_| {
                    ControlFlow::Continue(())
                })
                .unwrap();
            }
            2 => w.rename(node, moved, &format!("m{i}")).unwrap(),
            _ => {}
        }
    }
    w.batch(&mut |w| {
        let many = w.create_dir(root, "many", &times)?;
        for i in 0..3000u64 {
            let data = ops::Data {
                len: (i * 977) % 9000,
                seed: i,
            };
            w.create_file(
                many,
                &format!("file-{i}"),
                &mut data.reader(),
                data.len,
                &times,
                &mut |_| ControlFlow::Continue(()),
            )?;
        }
        Ok(())
    })
    .unwrap();
    let many = volume.lookup(root, "many").unwrap().unwrap();
    for i in (0..3000).step_by(2) {
        let node = volume.lookup(many, &format!("file-{i}")).unwrap().unwrap();
        w.remove(node).unwrap();
    }
    let large = ops::Data {
        len: 40 << 20,
        seed: 99,
    };
    w.create_file(
        root,
        "large",
        &mut large.reader(),
        large.len,
        &times,
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
    w.set_mode(many, 0o700).unwrap();
    w.set_owner(many, 1000, 1000).unwrap();
    clean(&volume).unwrap();
    w.close().unwrap();
    let again = mount(target).unwrap();
    let mut now = Vec::new();
    walk(&again, again.root(), "", &mut now);
    let list: String = now
        .iter()
        .map(|(p, hash, _)| format!("{hash}  {p}\n"))
        .collect();
    std::fs::write(format!("{path}.sha256"), list).unwrap();
}

/// The fuzz harness on a fixed run of scripts, so that it keeps working on
/// Windows too.
#[test]
fn the_fuzz_harness_takes_scripts() {
    let mut seed = 7u64;
    for _ in 0..60 {
        let input: Vec<u8> = (0..120)
            .map(|_| {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (seed >> 33) as u8
            })
            .collect();
        crate::fuzz_write::run(&input);
        // And the same script on the undamaged volume.
        let mut clean = input.clone();
        // Byte 0 picks the checksum kind, byte 1 the number of changes.
        clean[1] = 0;
        crate::fuzz_write::run(&clean);
    }
}

/// What `set_mode`, `set_owner` and `set_times` changed, read back.
fn unix_state(volume: &Btrfs, node: atlas_fs_core::fs::NodeId) -> (u16, u32, u32, Option<i64>) {
    let meta = volume.metadata(node).unwrap();
    let owner = meta.owner.unwrap();
    (
        owner.mode & 0o7777,
        owner.user,
        owner.group,
        meta.modified.map(|t| t.unix_nanos() / 1_000_000_000),
    )
}

/// Each of the three one-transaction changes (mode, owner, dates) is on the volume
/// or not, whatever the cut: never a half-changed item, and the volume checks clean.
fn unix_cuts(mode: CutMode, label: &str) {
    let mut kept = BTreeMap::new();
    let (target, volume) = open(empty());
    file(writer(&volume), volume.root(), "f", b"some data");
    writer(&volume).close().unwrap();
    let start = target.snapshot();
    let node = volume.lookup(volume.root(), "f").unwrap().unwrap();
    let old = unix_state(&volume, node);
    let new = (0o640u16, 1234u32, 4321u32, Some(1_700_000_000i64));
    drop(volume);
    let found = run_crash_cuts(
        mode,
        &mut || start.clone(),
        &mut |device: Arc<dyn BlockTarget>| {
            let volume = mount_writable(device)?;
            let node = volume.lookup(volume.root(), "f")?.unwrap();
            let w = writer(&volume);
            w.set_mode(node, u32::from(new.0))?;
            w.set_owner(node, new.1, new.2)?;
            w.set_times(
                node,
                &atlas_fs_core::fs::SetTimes {
                    modified: Some(atlas_fs_core::fs::Timestamp::from_unix_nanos(
                        new.3.unwrap() * 1_000_000_000,
                    )),
                    ..Default::default()
                },
            )?;
            w.close()
        },
        &mut |_, image| {
            let supers = [0x1_0000usize, 0x400_0000]
                .iter()
                .flat_map(|&at| image[at..at + 4096].to_vec())
                .collect::<Vec<u8>>();
            kept.insert(supers, image.to_vec());
            let volume = mount_writable(Arc::new(MemTarget::new(image.to_vec())))
                .map_err(|e| e.to_string())?;
            clean(&volume)?;
            let node = volume
                .lookup(volume.root(), "f")
                .map_err(|e| e.to_string())?
                .ok_or("the file is gone")?;
            let seen = unix_state(&volume, node);
            let ok = (seen.0 == old.0 || seen.0 == new.0)
                && ((seen.1, seen.2) == (old.1, old.2) || (seen.1, seen.2) == (new.1, new.2))
                && (seen.3 == old.3 || seen.3 == new.3);
            if ok {
                Ok(())
            } else {
                Err(format!("neither old {old:?} nor new {new:?} in {seen:?}"))
            }
        },
    )
    .unwrap();
    assert!(found.is_clean(), "unix changes: {found}");
    if let Some(folder) = std::env::var_os("DISK_ATLAS_BTRFS_CUTS") {
        for (i, image) in kept.values().enumerate() {
            std::fs::write(
                std::path::Path::new(&folder).join(format!("cut-mode-owner-dates-{label}-{i}.img")),
                image,
            )
            .unwrap();
        }
    }
}

#[test]
fn a_cut_in_a_mode_owner_or_date_change_leaves_each_old_or_new() {
    unix_cuts(CutMode::Fail, "fail");
}

#[test]
fn a_torn_write_in_a_mode_owner_or_date_change_leaves_each_old_or_new() {
    unix_cuts(CutMode::TearSector, "torn");
}

/// `DISK_ATLAS_BTRFS_REFUSE=<folder>`: `noskinny.img` (`mkfs.btrfs -O
/// ^skinny-metadata`) and `nofst.img` (`-O ^free-space-tree`, the free space
/// cache v1) are read but not written, with the words the app shows.
#[test]
#[ignore = "reads the images in DISK_ATLAS_BTRFS_REFUSE"]
fn older_volumes_are_refused_for_writing() {
    let folder = std::env::var("DISK_ATLAS_BTRFS_REFUSE").expect("DISK_ATLAS_BTRFS_REFUSE");
    for (name, words) in [
        (
            "noskinny.img",
            "writing an older Btrfs volume (without skinny metadata): write it on Linux",
        ),
        (
            "nofst.img",
            "writing a Btrfs volume without the free space tree (enable it on Linux first)",
        ),
    ] {
        let path = std::path::Path::new(&folder).join(name);
        let target = Arc::new(
            atlas_fs_core::io::file::FileTarget::open(&path)
                .unwrap_or_else(|e| panic!("{name}: {e}")),
        );
        // Reading still works.
        let read = mount(target.clone()).unwrap_or_else(|e| panic!("{name} reads: {e}"));
        assert!(read.root().0 != 0, "{name}");
        let refused = match mount_writable(target) {
            Ok(_) => panic!("{name} was opened for writing"),
            Err(e) => e,
        };
        assert!(
            matches!(refused, Error::Unsupported(_)) && refused.to_string().contains(words),
            "{name}: {refused}"
        );
    }
}

/// `DISK_ATLAS_BTRFS_SHARE=<image>`: a kernel-made volume with a snapshot
/// (`vol` and `vol-snap`, files `d/f1`..`d/f1500`) is changed through both
/// of them. Every file the changes did not name must read as before, in
/// both trees, and the volume must check clean. What it must then hold goes
/// to `<image>.sha256` for the kernel to compare.
#[test]
#[ignore = "edits the image named by DISK_ATLAS_BTRFS_SHARE"]
fn edit_a_snapshot_image() {
    let path = std::env::var("DISK_ATLAS_BTRFS_SHARE").expect("DISK_ATLAS_BTRFS_SHARE");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let volume = mount_writable(target.clone()).unwrap();
    let w = writer(&volume);
    let root = volume.root();
    let mut before = Vec::new();
    walk(&volume, root, "", &mut before);
    let before: BTreeMap<String, String> = before.into_iter().map(|(p, h, _)| (p, h)).collect();
    assert!(before.len() > 2500, "{} files", before.len());
    let times = NewTimes::default();
    let mut touched = std::collections::BTreeSet::new();
    let data = |len: u64, seed: u64| ops::Data { len, seed };
    // The owner's side: one overwritten, many removed.
    let node = ops::find(&volume, "vol/d/f10").unwrap();
    let d = data(70_000, 5);
    w.overwrite(node, &mut d.reader(), d.len, &times, &mut |_| {
        ControlFlow::Continue(())
    })
    .unwrap();
    touched.insert("vol/d/f10".to_string());
    for i in 20..=60 {
        let p = format!("vol/d/f{i}");
        w.remove(ops::find(&volume, &p).unwrap()).unwrap();
        touched.insert(p);
    }
    clean(&volume).unwrap_or_else(|e| panic!("after the owner's changes: {e}"));
    // The other side: overwritten, removed, created.
    let node = ops::find(&volume, "vol-snap/d/f700").unwrap();
    let d = data(3000, 6);
    w.overwrite(node, &mut d.reader(), d.len, &times, &mut |_| {
        ControlFlow::Continue(())
    })
    .unwrap();
    touched.insert("vol-snap/d/f700".to_string());
    for i in 800..=900 {
        let p = format!("vol-snap/d/f{i}");
        w.remove(ops::find(&volume, &p).unwrap()).unwrap();
        touched.insert(p);
    }
    let folder = ops::find(&volume, "vol-snap/d").unwrap();
    for i in 0..30u64 {
        let d = data(i * 1700, 100 + i);
        w.create_file(
            folder,
            &format!("new{i}"),
            &mut d.reader(),
            d.len,
            &times,
            &mut |_| ControlFlow::Continue(()),
        )
        .unwrap();
        touched.insert(format!("vol-snap/d/new{i}"));
    }
    // And the whole of one file's twin: removed in one tree, still in the other.
    w.remove(ops::find(&volume, "vol/d/f1500").unwrap())
        .unwrap();
    touched.insert("vol/d/f1500".to_string());
    clean(&volume).unwrap_or_else(|e| panic!("after both sides' changes: {e}"));
    w.close().unwrap();
    let again = mount_writable(target).unwrap();
    clean(&again).unwrap_or_else(|e| panic!("after reopening: {e}"));
    let mut now = Vec::new();
    walk(&again, again.root(), "", &mut now);
    let now: BTreeMap<String, String> = now.into_iter().map(|(p, h, _)| (p, h)).collect();
    for (p, h) in &before {
        if touched.contains(p) {
            continue;
        }
        assert_eq!(now.get(p), Some(h), "{p} changed or vanished");
    }
    assert!(
        now.get("vol/d/f10")
            .is_some_and(|h| h != &before["vol/d/f10"])
    );
    assert!(!now.contains_key("vol/d/f20") && now.contains_key("vol-snap/d/f20"));
    assert!(now.contains_key("vol-snap/d/new3") && !now.contains_key("vol/d/new3"));
    let list: String = now
        .iter()
        .map(|(p, hash)| format!("{hash}  {p}\n"))
        .collect();
    std::fs::write(format!("{path}.sha256"), list).unwrap();
}

/// `DISK_ATLAS_BTRFS_KEYED=<image>`: `orig` reflinked 150 times in the
/// top volume and 40 times in its snapshot `snap`, so that its extent keeps
/// most references as items of their own. The clones go one by one, the
/// original is overwritten, and what is left must still read as before.
#[test]
#[ignore = "edits the image named by DISK_ATLAS_BTRFS_KEYED"]
fn edit_a_reflink_image() {
    let path = std::env::var("DISK_ATLAS_BTRFS_KEYED").expect("DISK_ATLAS_BTRFS_KEYED");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let volume = mount_writable(target.clone()).unwrap();
    let w = writer(&volume);
    let mut before = Vec::new();
    walk(&volume, volume.root(), "", &mut before);
    let before: BTreeMap<String, String> = before.into_iter().map(|(p, h, _)| (p, h)).collect();
    let times = NewTimes::default();
    let mut gone = std::collections::BTreeSet::new();
    for i in (1..=150).rev().step_by(2) {
        let p = format!("clone{i}");
        w.remove(ops::find(&volume, &p).unwrap()).unwrap();
        gone.insert(p);
    }
    for i in 1..=40 {
        let p = format!("snap/late{i}");
        w.remove(ops::find(&volume, &p).unwrap()).unwrap();
        gone.insert(p);
    }
    clean(&volume).unwrap_or_else(|e| panic!("after the clones went: {e}"));
    let d = ops::Data {
        len: 50_000,
        seed: 3,
    };
    w.overwrite(
        ops::find(&volume, "orig").unwrap(),
        &mut d.reader(),
        d.len,
        &times,
        &mut |_| ControlFlow::Continue(()),
    )
    .unwrap();
    clean(&volume).unwrap_or_else(|e| panic!("after the original was overwritten: {e}"));
    w.close().unwrap();
    let again = mount(target).unwrap();
    let mut now = Vec::new();
    walk(&again, again.root(), "", &mut now);
    let now: BTreeMap<String, String> = now.into_iter().map(|(p, h, _)| (p, h)).collect();
    for (p, h) in &before {
        if gone.contains(p) || p == "orig" {
            continue;
        }
        assert_eq!(now.get(p), Some(h), "{p} changed or vanished");
    }
    assert!(gone.iter().all(|p| !now.contains_key(p)));
    let list: String = now
        .iter()
        .map(|(p, hash)| format!("{hash}  {p}\n"))
        .collect();
    std::fs::write(format!("{path}.sha256"), list).unwrap();
}

// ---- cuts in a volume with a snapshot ------------------------------------

/// `mkfs.btrfs` on 109 MiB with `vol` (random files, a reflinked pair, zstd
/// files) and its snapshot `snap`: `src/fixtures/make_share_fixture.sh`.
fn shared() -> Vec<u8> {
    unpack(include_bytes!("../fixtures/shared-writable.img.zst"))
}

/// Every file of the volume, with its hash.
fn listing(volume: &Btrfs) -> BTreeMap<String, String> {
    let mut found = Vec::new();
    walk(volume, volume.root(), "", &mut found);
    found.into_iter().map(|(p, h, _)| (p, h)).collect()
}

type Res = atlas_fs_core::error::Result<()>;
type Step = Box<dyn Fn(&Btrfs, &dyn FileSystemWrite) -> Res>;

fn plain(len: u64, seed: u64) -> ops::Data {
    ops::Data { len, seed }
}

fn remove_step(path: &'static str) -> Step {
    Box::new(move |volume, w| w.remove(ops::find(volume, path)?))
}

fn overwrite_step(path: &'static str, data: ops::Data) -> Step {
    Box::new(move |volume, w| {
        w.overwrite(
            ops::find(volume, path)?,
            &mut data.reader(),
            data.len,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
    })
}

fn create_step(dir: &'static str, name: &'static str, data: ops::Data) -> Step {
    Box::new(move |volume, w| {
        w.create_file(
            ops::find(volume, dir)?,
            name,
            &mut data.reader(),
            data.len,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .map(|_| ())
    })
}

/// The changes the cuts run through. Each step is one transaction, so a cut
/// may leave the volume after any of them.
fn shared_ops() -> Vec<(&'static str, Vec<Step>)> {
    vec![
        (
            // Files in shared leaves, a compressed one, the twin of a
            // reflinked file, in both trees.
            "remove",
            [
                "vol/d/f3",
                "vol/d/f4",
                "vol/z/c2",
                "vol/big-twin",
                "snap/d/f7",
                "snap/z/c5",
                "snap/d/f40",
            ]
            .into_iter()
            .map(remove_step)
            .collect(),
        ),
        (
            "overwrite",
            vec![
                overwrite_step("vol/big", plain(70_000, 1)),
                overwrite_step("snap/d/f10", plain(9_000, 2)),
                overwrite_step("vol/z/c3", plain(30_000, 3)),
                overwrite_step("snap/big-twin", plain(1_000, 4)),
            ],
        ),
        (
            "create",
            vec![
                Box::new(|volume, w| {
                    for tree in ["vol", "snap"] {
                        let dir = ops::find(volume, &format!("{tree}/d"))?;
                        w.create_dir(dir, "new", &NewTimes::default())?;
                    }
                    Ok(())
                }),
                create_step("vol/d/new", "n0", plain(2_000, 0)),
                create_step("vol/d/new", "n1", plain(5_000, 1)),
                create_step("snap/d/new", "n0", plain(40_000, 2)),
                create_step("snap/d/new", "n1", plain(11_000, 3)),
            ],
        ),
        (
            "rename-and-mix",
            vec![
                Box::new(|volume, w| {
                    let dir = ops::find(volume, "vol/z")?;
                    w.rename(ops::find(volume, "vol/d/f20")?, dir, "moved")
                }),
                remove_step("snap/d/f20"),
                create_step("snap/z", "late", plain(5_000, 9)),
            ],
        ),
    ]
}

fn run_steps(volume: &Btrfs, steps: &[Step]) -> Res {
    let w = writer(volume);
    for step in steps {
        step(volume, w)?;
    }
    w.close()
}

fn shared_cuts(mode: CutMode, label: &str) {
    let start = shared();
    let first = listing(&mount(Arc::new(MemTarget::new(start.clone()))).unwrap());
    for (name, steps) in shared_ops() {
        // The volume after each step: the states a cut may leave.
        let (target, volume) = open(&start);
        let mut states = vec![first.clone()];
        for step in &steps {
            step(&volume, writer(&volume)).unwrap_or_else(|e| panic!("{name}: {e}"));
            clean(&volume).unwrap_or_else(|e| panic!("{name}: {e}"));
            states.push(listing(&volume));
        }
        assert_ne!(states.first(), states.last(), "{name} changed nothing");
        let finished = {
            writer(&volume).close().unwrap();
            target.snapshot()
        };
        let mut kept = BTreeMap::new();
        let found = run_crash_cuts(
            mode,
            &mut || start.clone(),
            &mut |device: Arc<dyn BlockTarget>| run_steps(&mount_writable(device)?, &steps),
            &mut |_, image| {
                let supers = [0x1_0000usize, 0x400_0000]
                    .iter()
                    .flat_map(|&at| image[at..at + 4096].to_vec())
                    .collect::<Vec<u8>>();
                kept.insert(supers, image.to_vec());
                let volume = mount_writable(Arc::new(MemTarget::new(image.to_vec())))
                    .map_err(|e| e.to_string())?;
                clean(&volume)?;
                let seen = listing(&volume);
                if states.contains(&seen) {
                    Ok(())
                } else {
                    Err("none of the states between the steps".to_string())
                }
            },
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(found.is_clean(), "{name} ({label}): {found}");
        if let Some(folder) = std::env::var_os("DISK_ATLAS_BTRFS_CUTS") {
            let folder = std::path::Path::new(&folder);
            for (i, image) in kept.values().enumerate() {
                std::fs::write(
                    folder.join(format!("cut-shared-{name}-{label}-{i}.img")),
                    image,
                )
                .unwrap();
            }
            std::fs::write(folder.join(format!("done-shared-{name}.img")), finished).unwrap();
        }
    }
}

#[test]
fn a_cut_in_a_volume_with_a_snapshot_leaves_a_state_between_the_steps() {
    shared_cuts(CutMode::Fail, "fail");
}

#[test]
fn a_torn_write_in_a_volume_with_a_snapshot_leaves_a_state_between_the_steps() {
    shared_cuts(CutMode::TearSector, "torn");
}
