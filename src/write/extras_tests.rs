// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Extended attributes, hard links (in `INODE_REF` and `INODE_EXTREF` items)
//! and symbolic links through [`FileSystemWrite`] on an empty `mkfs.btrfs`
//! volume: what they read back as, what is refused, and power cuts in each.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::{Arc, OnceLock};

use crate::tree::{EXTENT_DATA, Key};
use crate::{Btrfs, mount, mount_writable};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileSystem, FileSystemWrite, LinkKind, NewTimes, NodeId, NodeKind,
    Stream,
};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};
use atlas_fs_core::testkit::{CutMode, run_crash_cuts};

fn empty() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        use std::io::Read;
        let mut out = Vec::new();
        zstd::stream::read::Decoder::new(&include_bytes!("../fixtures/empty-writable.img.zst")[..])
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

fn w(volume: &Btrfs) -> &dyn FileSystemWrite {
    volume.writer().unwrap()
}

fn clean(volume: &Btrfs) -> std::result::Result<(), String> {
    let report = w(volume).check().map_err(|e| e.to_string())?;
    if report.is_clean() && report.checked > 0 {
        Ok(())
    } else {
        Err(format!("check: {:?}", report.problems))
    }
}

// ---- helpers: paths, and every kind of change by path -----------------------

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn find(v: &Btrfs, path: &str) -> Result<NodeId> {
    let mut at = v.root();
    for name in path.split('/').filter(|n| !n.is_empty()) {
        at = v
            .lookup(at, name)?
            .ok_or_else(|| Error::unsupported(format!("{path}: not found")))?;
    }
    Ok(at)
}

fn folder(v: &Btrfs, path: &str) -> Result<()> {
    let (parent, name) = split(path);
    w(v).create_dir(find(v, parent)?, name, &NewTimes::default())?;
    Ok(())
}

fn file(v: &Btrfs, path: &str, data: &[u8]) -> Result<()> {
    let (parent, name) = split(path);
    w(v).create_file(
        find(v, parent)?,
        name,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )?;
    Ok(())
}

fn set(v: &Btrfs, path: &str, name: &str, value: &[u8]) -> Result<()> {
    w(v).write_xattr(
        find(v, path)?,
        name,
        &mut &value[..],
        value.len() as u64,
        &mut |_| ControlFlow::Continue(()),
    )
}

fn unset(v: &Btrfs, path: &str, name: &str) -> Result<()> {
    w(v).remove_xattr(find(v, path)?, name)
}

fn link(v: &Btrfs, from: &str, to: &str) -> Result<()> {
    let (parent, name) = split(to);
    w(v).link(find(v, from)?, find(v, parent)?, name)
}

fn drop_name(v: &Btrfs, path: &str) -> Result<()> {
    let (parent, name) = split(path);
    w(v).remove_name(find(v, parent)?, name)
}

fn symlink(v: &Btrfs, path: &str, target: &str) -> Result<()> {
    let (parent, name) = split(path);
    w(v).create_link(
        find(v, parent)?,
        name,
        target,
        LinkKind::Symlink { directory: false },
        &NewTimes::default(),
    )?;
    Ok(())
}

fn remove(v: &Btrfs, path: &str) -> Result<()> {
    w(v).remove(find(v, path)?)
}

fn rename(v: &Btrfs, from: &str, to: &str) -> Result<()> {
    let (parent, name) = split(to);
    w(v).rename(find(v, from)?, find(v, parent)?, name)
}

// ---- what a volume holds: one line per entry ---------------------------------

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xCBF2_9CE4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn list(v: &Btrfs, dir: NodeId) -> Vec<(NodeId, String, NodeKind)> {
    let mut stream = v.read_dir(dir).unwrap();
    let mut batch = DirBatch::new();
    let mut out = Vec::new();
    loop {
        batch.clear();
        let progress = stream.next_batch(&mut batch, 1024).unwrap();
        out.extend(batch.iter().map(|e| (e.node, e.name.to_owned(), e.kind)));
        if progress != DirProgress::More || batch.iter().next().is_none() {
            return out;
        }
    }
}

/// `path|type|links|first path of the same inode|target|attributes`, sorted:
/// the form `extras-verify.py` reads from a kernel mount.
fn state(v: &Btrfs) -> Vec<String> {
    let mut entries: Vec<(String, NodeId, NodeKind)> = Vec::new();
    let mut todo = vec![(v.root(), String::new())];
    while let Some((dir, prefix)) = todo.pop() {
        for (node, name, kind) in list(v, dir) {
            let path = format!("{prefix}{name}");
            if kind == NodeKind::Directory {
                todo.push((node, format!("{path}/")));
            }
            entries.push((path, node, kind));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut first: BTreeMap<u64, String> = BTreeMap::new();
    for (path, node, _) in &entries {
        first.entry(node.0).or_insert_with(|| path.clone());
    }
    let mut out = Vec::new();
    for (path, node, kind) in &entries {
        let meta = v.metadata(*node).unwrap();
        let (ty, target) = match kind {
            NodeKind::Directory => ("dir", String::new()),
            NodeKind::Symlink => ("link", meta.link_target.clone().unwrap_or_default()),
            _ => {
                let src = v.open(*node, Stream::Data).unwrap();
                let mut data = vec![0u8; usize::try_from(src.len()).unwrap()];
                if !data.is_empty() {
                    src.read_at(0, &mut data).unwrap();
                }
                ("file", format!("{:016x}:{}", fnv(&data), data.len()))
            }
        };
        let mut attrs: Vec<String> = v
            .xattrs(*node)
            .unwrap()
            .into_iter()
            .map(|x| {
                let value = v.read_xattr(*node, &x.name, 1 << 20).unwrap().unwrap();
                format!("{}={}", x.name, hex(&value))
            })
            .collect();
        attrs.sort();
        // A folder's names are its parent's business: only its link count shows.
        let links = v.link_count(*node).unwrap();
        out.push(format!(
            "{path}|{ty}|{links}|{}|{target}|{}",
            first[&node.0],
            attrs.join(",")
        ));
    }
    out
}

// ---- operations to cut -------------------------------------------------------

type Step = Box<dyn Fn(&Btrfs) -> Result<()>>;

struct Extra {
    name: &'static str,
    setup: Vec<Step>,
    steps: Vec<Step>,
}

fn step(f: impl Fn(&Btrfs) -> Result<()> + 'static) -> Step {
    Box::new(f)
}

fn long_name(i: usize) -> String {
    format!("L{i:03}{}", "x".repeat(245))
}

fn overwrite(v: &Btrfs, path: &str, data: &[u8]) -> Result<()> {
    w(v).overwrite(
        find(v, path)?,
        &mut &data[..],
        data.len() as u64,
        &NewTimes::default(),
        &mut |_| ControlFlow::Continue(()),
    )
}

/// Words that compress well, from a small generator.
fn text(n: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&[u8]; 7] = [
        b"alpha ",
        b"beta ",
        b"gamma ",
        b"delta ",
        b"disk atlas ",
        b"btrfs ",
        b"compress ",
    ];
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(n + 16);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(WORDS[(x % 7) as usize]);
    }
    out.truncate(n);
    out
}

/// Bytes that do not compress.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// Compressed writes with the property `prop` on a folder: files of the sizes
/// that matter (inline, one sector, a piece, a piece and a byte, several
/// pieces, noise), an overwrite, inheritance by a folder and a link, and the
/// property turned off and on.
fn compressed(name: &'static str, prop: &'static [u8]) -> Extra {
    Extra {
        name,
        setup: vec![
            step(|v| folder(v, "d")),
            step(move |v| set(v, "d", "btrfs.compression", prop)),
            step(|v| file(v, "bystander", b"stays")),
        ],
        steps: vec![
            step(|v| file(v, "d/tiny", b"ab")),
            step(|v| file(v, "d/inline", &text(1500, 1))),
            step(|v| file(v, "d/sector", &text(4096, 2))),
            step(|v| file(v, "d/five", &text(5000, 3))),
            step(|v| file(v, "d/piece", &text(131_072, 4))),
            step(|v| file(v, "d/plus", &text(131_073, 5))),
            step(|v| file(v, "d/many", &text(300_000, 6))),
            step(|v| file(v, "d/noise", &noise(100_000, 7))),
            step(|v| folder(v, "d/sub")),
            step(|v| file(v, "d/sub/x", &text(20_000, 8))),
            step(|v| symlink(v, "d/ln", "tiny")),
            step(|v| overwrite(v, "d/five", &text(70_000, 9))),
            step(|v| overwrite(v, "d/many", &noise(5000, 10))),
            step(|v| remove(v, "d/piece")),
            step(|v| remove(v, "d/inline")),
            step(|v| rename(v, "d/plus", "d/sub/plus2")),
            step(|v| set(v, "d", "btrfs.compression", b"none")),
            step(|v| file(v, "d/off", &text(50_000, 11))),
            step(|v| set(v, "d", "btrfs.compression", b"")),
            step(|v| unset(v, "d/sub", "btrfs.compression")),
            step(|v| overwrite(v, "d/sub/x", &text(33_000, 12))),
        ],
    }
}

/// The compression byte and the kind byte of every file extent item of the
/// file at `path`, in key order.
fn extent_kinds(v: &Btrfs, path: &str) -> Vec<(u8, u8)> {
    let view = v.view();
    let loc = view.unpack(find(v, path).unwrap()).unwrap();
    let tx = crate::write::tx::Tx::begin(Arc::clone(&view.trees)).unwrap();
    tx.items(loc.root, Key::new(loc.ino, EXTENT_DATA, 0), |k| {
        k.objectid == loc.ino && k.ty == EXTENT_DATA
    })
    .unwrap()
    .into_iter()
    .map(|(_, item)| (item[16], item[20]))
    .collect()
}

fn incompat_of(image: &[u8]) -> u64 {
    u64::from_le_bytes(image[0x1_0000 + 0xBC..0x1_0000 + 0xC4].try_into().unwrap())
}

#[test]
fn compressed_data_is_stored_compressed_and_the_bits_are_set() {
    let before = incompat_of(empty());
    for (prop, code, bit) in [
        (&b"zstd:5"[..], 3u8, 1u64 << 4),
        (&b"zlib"[..], 1, 0),
        (&b"lzo"[..], 2, 1 << 3),
        // The flag with no algorithm is zlib.
        (&b"zlib:9"[..], 1, 0),
    ] {
        let (target, v) = open(empty());
        folder(&v, "d").unwrap();
        set(&v, "d", "btrfs.compression", prop).unwrap();
        file(&v, "d/tiny", b"ab").unwrap();
        file(&v, "d/inline", &text(1500, 1)).unwrap();
        file(&v, "d/sector", &text(4096, 2)).unwrap();
        file(&v, "d/many", &text(300_000, 6)).unwrap();
        file(&v, "d/noise", &noise(100_000, 7)).unwrap();
        folder(&v, "d/sub").unwrap();
        symlink(&v, "d/ln", "tiny").unwrap();
        file(&v, "plain", &text(50_000, 3)).unwrap();
        let name = String::from_utf8_lossy(prop).into_owned();
        // 2 bytes: the compressed form is longer, so a plain inline item.
        assert_eq!(extent_kinds(&v, "d/tiny"), [(0, 0)], "{name}");
        // Compressed inline extents (one sector or less, 2048 compressed bytes at most).
        assert_eq!(extent_kinds(&v, "d/inline"), [(code, 0)], "{name}");
        assert_eq!(extent_kinds(&v, "d/sector"), [(code, 0)], "{name}");
        // 300 000 bytes: pieces of 128 KiB, every one compressed.
        assert_eq!(extent_kinds(&v, "d/many"), [(code, 1); 3], "{name}");
        // Noise stays plain, in whole.
        assert!(
            extent_kinds(&v, "d/noise").iter().all(|&k| k == (0, 1)),
            "{name}"
        );
        // A file outside the folder is plain.
        assert_eq!(extent_kinds(&v, "plain"), [(0, 1)], "{name}");
        // The files inherit the property, a link does not carry the attribute.
        assert_eq!(
            value(&v, "d/many", "btrfs.compression").unwrap(),
            prop.split(|&b| b == b':').next().unwrap(),
            "{name}"
        );
        assert_eq!(value(&v, "d/ln", "btrfs.compression"), None);
        clean(&v).unwrap();
        w(&v).close().unwrap();
        assert_eq!(incompat_of(&target.snapshot()), before | bit, "{name}");
        // The data reads back.
        let again = mount(target).unwrap();
        assert_eq!(state(&again), state(&v), "{name}");
    }
}

#[test]
fn a_cleared_property_and_the_off_property_keep_data_plain() {
    let (_, v) = open(empty());
    folder(&v, "d").unwrap();
    set(&v, "d", "btrfs.compression", b"zstd").unwrap();
    set(&v, "d", "btrfs.compression", b"no").unwrap();
    file(&v, "d/a", &text(20_000, 1)).unwrap();
    assert_eq!(extent_kinds(&v, "d/a"), [(0, 1)]);
    assert_eq!(value(&v, "d/a", "btrfs.compression"), None);
    set(&v, "d", "btrfs.compression", b"zstd").unwrap();
    file(&v, "d/b", &text(20_000, 1)).unwrap();
    assert_eq!(extent_kinds(&v, "d/b"), [(3, 1)]);
    set(&v, "d", "btrfs.compression", b"").unwrap();
    file(&v, "d/c", &text(20_000, 1)).unwrap();
    assert_eq!(extent_kinds(&v, "d/c"), [(0, 1)]);
    // A value the kernel refuses, and the property on a link.
    assert!(matches!(
        set(&v, "d", "btrfs.compression", b"ZSTD"),
        Err(Error::Unsupported(_))
    ));
    symlink(&v, "d/ln", "a").unwrap();
    assert!(matches!(
        set(&v, "d/ln", "btrfs.compression", b"zstd"),
        Err(Error::Unsupported(_))
    ));
    clean(&v).unwrap();
}

fn extras() -> Vec<Extra> {
    let big = vec![0x5Au8; 3000];
    let near_cap = vec![0xA5u8; 12_000];
    vec![
        compressed("compress-zstd", b"zstd:5"),
        compressed("compress-zlib", b"zlib"),
        compressed("compress-lzo", b"lzo"),
        Extra {
            name: "xattr",
            setup: vec![
                step(|v| file(v, "a", b"hello")),
                step(|v| folder(v, "d")),
                step(|v| file(v, "bystander", b"stays")),
            ],
            steps: vec![
                step(|v| set(v, "a", "user.k", b"one")),
                step(|v| set(v, "a", "user.k", b"replaced and longer")),
                step(|v| set(v, "a", "user.empty", b"")),
                step({
                    let big = big.clone();
                    move |v| set(v, "a", "security.big", &big)
                }),
                step(|v| set(v, "d", "trusted.dir", b"x")),
                step(|v| unset(v, "a", "user.k")),
                step(|v| unset(v, "a", "user.empty")),
            ],
        },
        Extra {
            name: "xattr-same-hash",
            setup: vec![
                step(|v| file(v, "a", b"hello")),
                step(|v| file(v, "bystander", b"stays")),
            ],
            steps: vec![
                step(|v| set(v, "a", "user.c1371838", b"one")),
                step(|v| set(v, "a", "user.c2000402", b"two")),
                step(|v| set(v, "a", "user.c1371838", b"three")),
                step(|v| unset(v, "a", "user.c1371838")),
                step(|v| unset(v, "a", "user.c2000402")),
            ],
        },
        Extra {
            name: "xattr-large",
            setup: vec![
                step(|v| file(v, "a", b"hello")),
                step(|v| file(v, "b", b"hi")),
                step(|v| file(v, "bystander", b"stays")),
            ],
            steps: vec![
                step({
                    let v = near_cap.clone();
                    move |c| set(c, "a", "user.large", &v)
                }),
                step({
                    let v = near_cap;
                    move |c| set(c, "b", "user.large", &v)
                }),
                step(|c| unset(c, "a", "user.large")),
            ],
        },
        Extra {
            name: "link",
            setup: vec![
                step(|v| folder(v, "d")),
                step(|v| file(v, "a", &vec![9u8; 20_000])),
                step(|v| file(v, "bystander", b"stays")),
            ],
            steps: vec![
                step(|v| link(v, "a", "d/b")),
                step(|v| link(v, "a", "c")),
                step(|v| drop_name(v, "a")),
                step(|v| drop_name(v, "c")),
                step(|v| drop_name(v, "d/b")),
            ],
        },
        Extra {
            name: "link-extref",
            setup: {
                let mut s = vec![step(|v| folder(v, "d")), step(|v| file(v, "f", b"shared"))];
                s.push(step(|v| file(v, "bystander", b"stays")));
                // 60 names of 249 bytes: the folder's reference item is nearly full.
                for i in 0..60 {
                    s.push(step(move |v| link(v, "f", &format!("d/{}", long_name(i)))));
                }
                s
            },
            steps: vec![
                step(|v| link(v, "f", &format!("d/{}", long_name(60)))),
                step(|v| link(v, "f", &format!("d/{}", long_name(61)))),
                step(|v| drop_name(v, &format!("d/{}", long_name(61)))),
                step(|v| drop_name(v, &format!("d/{}", long_name(3)))),
                step(|v| drop_name(v, &format!("d/{}", long_name(60)))),
            ],
        },
        Extra {
            name: "symlink",
            setup: vec![
                step(|v| file(v, "a", b"hello")),
                step(|v| folder(v, "d")),
                step(|v| file(v, "bystander", b"stays")),
            ],
            steps: vec![
                step(|v| symlink(v, "s", "a")),
                step(|v| symlink(v, "d/long", &"p".repeat(4000))),
                step(|v| rename(v, "s", "d/s2")),
                step(|v| remove(v, "d/long")),
                step(|v| remove(v, "d/s2")),
            ],
        },
    ]
}

fn prepared(op: &Extra) -> Vec<u8> {
    let (target, volume) = open(empty());
    for s in &op.setup {
        s(&volume).unwrap_or_else(|e| panic!("{}: setup: {e}", op.name));
    }
    w(&volume).close().unwrap();
    target.snapshot()
}

/// The states between the steps, from a run with no cut.
fn boundaries(op: &Extra, start: &[u8]) -> BTreeSet<Vec<String>> {
    let (_, volume) = open(start);
    let mut out = BTreeSet::from([state(&volume)]);
    for s in &op.steps {
        s(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        clean(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        out.insert(state(&volume));
    }
    out
}

fn dump_folder() -> Option<std::path::PathBuf> {
    std::env::var_os("DISK_ATLAS_BTRFS_CUTS").map(Into::into)
}

#[test]
fn the_extras_read_back_and_check_clean() {
    for op in extras() {
        let start = prepared(&op);
        let (target, volume) = open(&start);
        for s in &op.steps {
            s(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        }
        clean(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        let held = state(&volume);
        w(&volume).close().unwrap();
        let again = mount(target.clone()).unwrap();
        assert_eq!(state(&again), held, "{} reopened", op.name);
        assert!(
            held.iter().any(|l| l.starts_with("bystander|")),
            "{}: the bystander is gone",
            op.name
        );
        if let Some(folder) = dump_folder() {
            std::fs::write(
                folder.join(format!("done-{}.img", op.name)),
                target.snapshot(),
            )
            .unwrap();
            std::fs::write(
                folder.join(format!("done-{}.state", op.name)),
                held.join("\n"),
            )
            .unwrap();
            // The state after each step too, for the kernel to read back.
            for k in 1..op.steps.len() {
                let (target, volume) = open(&start);
                for s in &op.steps[..k] {
                    s(&volume).unwrap();
                }
                w(&volume).close().unwrap();
                let name = format!("step{k}-{}", op.name);
                std::fs::write(folder.join(format!("{name}.img")), target.snapshot()).unwrap();
                std::fs::write(
                    folder.join(format!("{name}.state")),
                    state(&volume).join("\n"),
                )
                .unwrap();
            }
        }
    }
}

fn cuts(mode: CutMode, label: &str) {
    for op in extras() {
        let start = prepared(&op);
        let ok = boundaries(&op, &start);
        let mut kept = BTreeMap::new();
        let found = run_crash_cuts(
            mode,
            &mut || start.clone(),
            &mut |device: Arc<dyn BlockTarget>| {
                let volume = mount_writable(device)?;
                for s in &op.steps {
                    s(&volume)?;
                }
                w(&volume).close()
            },
            &mut |_, image| {
                let target = Arc::new(MemTarget::new(image.to_vec()));
                let volume = mount_writable(target).map_err(|e| e.to_string())?;
                clean(&volume)?;
                if ok.contains(&state(&volume)) {
                    let supers: Vec<u8> = [0x1_0000usize, 0x400_0000]
                        .iter()
                        .flat_map(|&at| image[at..at + 4096].to_vec())
                        .collect();
                    kept.insert(supers, image.to_vec());
                    Ok(())
                } else {
                    Err("a state that is none of the steps' own".to_owned())
                }
            },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        assert!(found.is_clean(), "{} ({label}): {found}", op.name);
        if let Some(folder) = dump_folder() {
            for (i, image) in kept.values().enumerate() {
                std::fs::write(
                    folder.join(format!("cut-{}-{label}-{i}.img", op.name)),
                    image,
                )
                .unwrap();
            }
        }
    }
}

#[test]
fn a_cut_in_any_extra_leaves_a_state_between_the_steps() {
    cuts(CutMode::Fail, "fail");
}

#[test]
fn a_torn_write_in_any_extra_leaves_a_state_between_the_steps() {
    cuts(CutMode::TearSector, "torn");
}

/// A 64 MiB file of compressible data written into a folder that compresses,
/// per algorithm: read back, checked, timed, and cut at the usual points. With
/// `DISK_ATLAS_BTRFS_CUTS` the finished images (and, for LZO, the cut states)
/// are left there.
#[test]
#[ignore = "large: a 64 MiB file per algorithm, cut at every point; run with --release"]
#[allow(clippy::print_stderr)]
fn the_heavy_compressed_file() {
    let roomy = {
        use std::io::Read;
        let mut out = Vec::new();
        zstd::stream::read::Decoder::new(
            &include_bytes!("../fixtures/empty-writable-256m.img.zst")[..],
        )
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
        out
    };
    let big = text(64 << 20, 21);
    for (name, prop) in [("zstd", &b"zstd"[..]), ("zlib", b"zlib"), ("lzo", b"lzo")] {
        let (target, v) = open(&roomy);
        folder(&v, "d").unwrap();
        set(&v, "d", "btrfs.compression", prop).unwrap();
        w(&v).close().unwrap();
        let start = target.snapshot();
        let (target, v) = open(&start);
        let began = std::time::Instant::now();
        file(&v, "d/big", &big).unwrap();
        let wrote = began.elapsed();
        clean(&v).unwrap();
        let kinds = extent_kinds(&v, "d/big");
        assert!(kinds.len() >= 512, "{name}: {} extents", kinds.len());
        assert!(
            kinds.iter().all(|&(c, k)| c == v_code(name) && k == 1),
            "{name}: not every piece is compressed"
        );
        let held = state(&v);
        w(&v).close().unwrap();
        let again = mount(target.clone()).unwrap();
        assert_eq!(state(&again), held, "{name} reopened");
        eprintln!(
            "{name}: 64 MiB written in {:.2} s ({:.0} MiB/s), {} extents",
            wrote.as_secs_f64(),
            64.0 / wrote.as_secs_f64(),
            kinds.len()
        );
        if let Some(folder) = dump_folder() {
            std::fs::write(folder.join(format!("heavy-{name}.img")), target.snapshot()).unwrap();
            std::fs::write(folder.join(format!("heavy-{name}.state")), held.join("\n")).unwrap();
        }
        // Cuts: every distinct state is the one before or the one after.
        let before = {
            let (_, v) = open(&start);
            state(&v)
        };
        let mut kept = BTreeMap::new();
        let found = run_crash_cuts(
            CutMode::Fail,
            &mut || start.clone(),
            &mut |device: Arc<dyn BlockTarget>| {
                let volume = mount_writable(device)?;
                file(&volume, "d/big", &big)?;
                w(&volume).close()
            },
            &mut |_, image| {
                let target = Arc::new(MemTarget::new(image.to_vec()));
                let volume = mount_writable(target).map_err(|e| e.to_string())?;
                clean(&volume)?;
                let now = state(&volume);
                if now == before || now == held {
                    let supers: Vec<u8> = [0x1_0000usize, 0x400_0000]
                        .iter()
                        .flat_map(|&at| image[at..at + 4096].to_vec())
                        .collect();
                    if name == "lzo" {
                        kept.insert(supers, (image.to_vec(), now));
                    }
                    Ok(())
                } else {
                    Err("a state that is none of the steps' own".to_owned())
                }
            },
        )
        .unwrap();
        assert!(found.is_clean(), "{name}: {found}");
        eprintln!("{name}: {found}");
        if let Some(folder) = dump_folder() {
            for (i, (image, now)) in kept.values().enumerate() {
                std::fs::write(folder.join(format!("heavycut-{name}-{i}.img")), image).unwrap();
                std::fs::write(
                    folder.join(format!("heavycut-{name}-{i}.state")),
                    now.join("\n"),
                )
                .unwrap();
            }
        }
    }
}

fn v_code(name: &str) -> u8 {
    match name {
        "zlib" => 1,
        "lzo" => 2,
        _ => 3,
    }
}

// ---- what each kind does and refuses -------------------------------------------

fn value(v: &Btrfs, path: &str, name: &str) -> Option<Vec<u8>> {
    v.read_xattr(find(v, path).unwrap(), name, 1 << 20).unwrap()
}

#[test]
fn attributes_are_set_replaced_listed_and_removed() {
    let (target, v) = open(empty());
    file(&v, "a", b"x").unwrap();
    folder(&v, "d").unwrap();
    set(&v, "a", "user.one", b"1").unwrap();
    set(&v, "a", "user.two", b"").unwrap();
    set(&v, "a", "user.one", b"replaced").unwrap();
    set(&v, "d", "security.sel", &[0, 1, 2, 255]).unwrap();
    assert_eq!(value(&v, "a", "user.one").unwrap(), b"replaced");
    assert_eq!(value(&v, "a", "user.two").unwrap(), b"");
    assert_eq!(value(&v, "a", "user.none"), None);
    let mut names: Vec<String> = v
        .xattrs(find(&v, "a").unwrap())
        .unwrap()
        .into_iter()
        .map(|x| x.name)
        .collect();
    names.sort();
    assert_eq!(names, ["user.one", "user.two"]);
    assert!(matches!(
        v.read_xattr(find(&v, "a").unwrap(), "user.one", 3),
        Err(Error::Unsupported(_))
    ));
    // Names that hash alike live in one item and go one by one.
    set(&v, "a", "user.c1371838", b"first").unwrap();
    set(&v, "a", "user.c2000402", b"second").unwrap();
    unset(&v, "a", "user.c1371838").unwrap();
    assert_eq!(value(&v, "a", "user.c1371838"), None);
    assert_eq!(value(&v, "a", "user.c2000402").unwrap(), b"second");
    unset(&v, "a", "user.c2000402").unwrap();
    assert!(matches!(
        unset(&v, "a", "user.c2000402"),
        Err(Error::NoSuchStream { .. })
    ));
    // The largest value, and what is refused.
    let most = super::xattr::cap(16384) - "user.max".len();
    set(&v, "a", "user.max", &vec![1u8; most]).unwrap();
    assert!(matches!(
        set(&v, "a", "user.max", &vec![1u8; most + 1]),
        Err(Error::Unsupported(_))
    ));
    for bad in [
        "",
        "plain",
        "user.",
        "user.a\0b",
        &format!("user.{}", "n".repeat(251)),
    ] {
        assert!(
            matches!(set(&v, "a", bad, b"v"), Err(Error::InvalidName { .. })),
            "{bad:?}"
        );
    }
    for property in ["btrfs.anything", "btrfs.property"] {
        assert!(matches!(
            set(&v, "a", property, b"zstd"),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            unset(&v, "a", property),
            Err(Error::Unsupported(_))
        ));
    }
    clean(&v).unwrap();
    w(&v).close().unwrap();
    let again = mount(target).unwrap();
    assert_eq!(state(&again), state(&v));
}

#[test]
fn access_control_lists_are_kept_in_the_form_the_kernel_reads() {
    let (_, v) = open(empty());
    file(&v, "f", b"x").unwrap();
    folder(&v, "d").unwrap();
    // As `setfacl -m u:1000:r` leaves it (measured).
    let acl = hex_to_bytes(
        "0200000001000600ffffffff02000400e803000004000400ffffffff10000400ffffffff20000400ffffffff",
    );
    set(&v, "f", "system.posix_acl_access", &acl).unwrap();
    set(&v, "d", "system.posix_acl_default", &acl).unwrap();
    assert_eq!(value(&v, "f", "system.posix_acl_access").unwrap(), acl);
    assert!(set(&v, "f", "system.posix_acl_default", &acl).is_err());
    assert!(set(&v, "f", "system.posix_acl_access", b"not an acl").is_err());
    assert!(set(&v, "f", "system.other", &acl).is_err());
    let mut bad_tag = acl.clone();
    bad_tag[4] = 9;
    assert!(set(&v, "f", "system.posix_acl_access", &bad_tag).is_err());
    clean(&v).unwrap();
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_file_with_several_names_goes_by_its_names() {
    let (target, v) = open(empty());
    folder(&v, "d").unwrap();
    file(&v, "a", &vec![3u8; 50_000]).unwrap();
    link(&v, "a", "d/b").unwrap();
    link(&v, "a", "c").unwrap();
    let node = find(&v, "a").unwrap();
    assert_eq!(v.link_count(node).unwrap(), 3);
    assert_eq!(find(&v, "d/b").unwrap(), node);
    clean(&v).unwrap();
    // One node, three names: the node alone cannot say which to move or remove.
    assert!(matches!(remove(&v, "a"), Err(Error::Unsupported(_))));
    assert!(matches!(rename(&v, "a", "z"), Err(Error::Unsupported(_))));
    // What cannot be linked.
    assert!(matches!(link(&v, "d", "dd"), Err(Error::Unsupported(_))));
    assert!(matches!(
        link(&v, "a", "c"),
        Err(Error::AlreadyExists { .. })
    ));
    assert!(matches!(
        link(&v, "a", "bad/name"),
        Err(Error::NotFound { .. } | Error::Unsupported(_))
    ));
    let support = w(&v).write_support(node);
    assert!(support.links.is_yes() && support.streams.is_yes() && support.overwrite.is_yes());
    assert!(w(&v).write_support(v.root()).links.is_yes());
    assert!(!w(&v).write_support(find(&v, "d").unwrap()).links.is_yes());
    drop_name(&v, "a").unwrap();
    assert_eq!(v.link_count(node).unwrap(), 2);
    assert!(v.lookup(v.root(), "a").unwrap().is_none());
    // The data is still there under the other names.
    drop_name(&v, "c").unwrap();
    let kept = v.open(find(&v, "d/b").unwrap(), Stream::Data).unwrap();
    let mut got = vec![0u8; 50_000];
    kept.read_at(0, &mut got).unwrap();
    assert!(got.iter().all(|&b| b == 3));
    clean(&v).unwrap();
    let free = v.info().free_bytes.unwrap();
    drop_name(&v, "d/b").unwrap();
    assert!(
        v.info().free_bytes.unwrap() > free,
        "the data was not freed"
    );
    assert!(v.lookup(find(&v, "d").unwrap(), "b").unwrap().is_none());
    clean(&v).unwrap();
    // Removing a folder by its name, and a name that is not there.
    assert!(matches!(drop_name(&v, "d/b"), Err(Error::NotFound { .. })));
    drop_name(&v, "d").unwrap();
    clean(&v).unwrap();
    w(&v).close().unwrap();
    assert_eq!(state(&mount(target).unwrap()), state(&v));
}

#[test]
fn names_past_what_one_reference_item_holds_go_in_extended_references() {
    let (target, v) = open(empty());
    folder(&v, "d").unwrap();
    folder(&v, "e").unwrap();
    file(&v, "f", b"shared").unwrap();
    for i in 0..100 {
        link(&v, "f", &format!("d/{}", long_name(i))).unwrap();
    }
    link(&v, "f", "e/other").unwrap();
    let node = find(&v, "f").unwrap();
    assert_eq!(v.link_count(node).unwrap(), 102);
    clean(&v).unwrap();
    // Names in the first item and in the later ones, removed in a mixed order.
    for i in [0, 99, 59, 60, 61, 30, 98] {
        drop_name(&v, &format!("d/{}", long_name(i))).unwrap();
    }
    assert_eq!(v.link_count(node).unwrap(), 95);
    clean(&v).unwrap();
    for i in 0..100 {
        if ![0, 99, 59, 60, 61, 30, 98].contains(&i) {
            drop_name(&v, &format!("d/{}", long_name(i))).unwrap();
        }
    }
    drop_name(&v, "f").unwrap();
    assert_eq!(v.link_count(node).unwrap(), 1);
    clean(&v).unwrap();
    w(&v).close().unwrap();
    let again = mount(target).unwrap();
    assert_eq!(state(&again), state(&v));
}

#[test]
fn symbolic_links_are_made_read_back_and_removed() {
    let (target, v) = open(empty());
    file(&v, "a", b"hello").unwrap();
    folder(&v, "d").unwrap();
    symlink(&v, "s", "a").unwrap();
    symlink(&v, "d/abs", "/no/such/place").unwrap();
    let longest = "q".repeat(4095);
    symlink(&v, "d/longest", &longest).unwrap();
    let meta = v.metadata(find(&v, "s").unwrap()).unwrap();
    assert_eq!(meta.kind, NodeKind::Symlink);
    assert_eq!(meta.link_target.as_deref(), Some("a"));
    assert_eq!(
        v.metadata(find(&v, "d/longest").unwrap())
            .unwrap()
            .link_target
            .unwrap(),
        longest
    );
    assert_eq!(
        v.metadata(find(&v, "s").unwrap())
            .unwrap()
            .owner
            .unwrap()
            .mode
            & 0o7777,
        0o777
    );
    // Refused: an empty target, a zero byte, 4096 bytes, a name taken, junctions.
    assert!(matches!(symlink(&v, "e", ""), Err(Error::Unsupported(_))));
    assert!(matches!(
        symlink(&v, "e", "a\0b"),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        symlink(&v, "e", &"q".repeat(4096)),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        symlink(&v, "s", "a"),
        Err(Error::AlreadyExists { .. })
    ));
    let junction = w(&v).create_link(v.root(), "j", "a", LinkKind::Junction, &NewTimes::default());
    assert!(matches!(junction, Err(Error::Unsupported(_))));
    // Attributes: user.* is for files and folders only.
    let node = find(&v, "s").unwrap();
    assert!(set(&v, "s", "user.x", b"1").is_err());
    set(&v, "s", "security.x", b"1").unwrap();
    assert!(w(&v).write_support(node).streams.is_yes());
    assert!(!w(&v).write_support(node).overwrite.is_yes());
    assert!(
        w(&v)
            .overwrite(node, &mut &b"x"[..], 1, &NewTimes::default(), &mut |_| {
                ControlFlow::Continue(())
            })
            .is_err()
    );
    clean(&v).unwrap();
    remove(&v, "d/longest").unwrap();
    rename(&v, "s", "d/moved").unwrap();
    remove(&v, "d/moved").unwrap();
    remove(&v, "d/abs").unwrap();
    clean(&v).unwrap();
    w(&v).close().unwrap();
    assert_eq!(state(&mount(target).unwrap()), state(&v));
}

/// `DISK_ATLAS_BTRFS_LINKS=<image>`: a kernel-made volume (`links.sh`) with a file
/// of 102 names (many in `INODE_EXTREF` items), another of three, colliding
/// attribute names, an ACL, a large value and four symbolic links. The engine
/// removes, adds and replaces among them; the volume must check clean, and
/// what it holds goes to `<image>.state` for `extras-verify.py`.
#[test]
#[ignore = "edits the image named by DISK_ATLAS_BTRFS_LINKS"]
fn edit_a_links_image() {
    let path = std::env::var("DISK_ATLAS_BTRFS_LINKS").expect("DISK_ATLAS_BTRFS_LINKS");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let v = mount_writable(target.clone()).unwrap();
    let many = find(&v, "h/many").unwrap();
    assert_eq!(v.link_count(many).unwrap(), 102);
    assert_eq!(v.link_count(find(&v, "h/a").unwrap()).unwrap(), 3);
    assert_eq!(value(&v, "x", "user.none"), None);
    assert_eq!(value(&v, "x/f", "user.k").unwrap(), b"one");
    assert_eq!(value(&v, "x/f", "user.c2000402").unwrap(), b"second");
    assert_eq!(value(&v, "x/f", "user.big").unwrap().len(), 3000);
    assert!(value(&v, "x/f", "system.posix_acl_access").is_some());
    assert_eq!(
        v.metadata(find(&v, "x/sl_long").unwrap())
            .unwrap()
            .link_target
            .unwrap()
            .len(),
        3000
    );
    clean(&v).unwrap_or_else(|e| panic!("as the kernel made it: {e}"));
    let long = |i: usize| format!("N{i:03}{}", "x".repeat(245));
    // Symbolic links the kernel made.
    remove(&v, "x/sl_short").unwrap();
    remove(&v, "x/sl_long").unwrap();
    symlink(&v, "x/sl_new", "f").unwrap();
    // Attributes the kernel made.
    unset(&v, "x/f", "user.k").unwrap();
    set(&v, "x/f", "user.c1371838", b"changed").unwrap();
    unset(&v, "x/f", "user.c2000402").unwrap();
    set(&v, "x/f", "user.big", b"small now").unwrap();
    set(&v, "x/dir", "user.d", b"dirvalue replaced").unwrap();
    set(&v, "x/g", "user.new", b"n").unwrap();
    clean(&v).unwrap_or_else(|e| panic!("after symlinks and attributes: {e}"));
    // A file with several names is handled by name.
    assert!(matches!(remove(&v, "h/a"), Err(Error::Unsupported(_))));
    assert!(matches!(
        rename(&v, "h/many", "h/z"),
        Err(Error::Unsupported(_))
    ));
    drop_name(&v, "h/a2").unwrap();
    link(&v, "h/a", "x/a4").unwrap();
    for i in [0, 1, 59, 60, 61, 99, 40, 41] {
        drop_name(&v, &format!("h/{}", long(i))).unwrap();
    }
    drop_name(&v, "h2/many-other").unwrap();
    for i in 0..4 {
        link(&v, "h/many", &format!("x/m{i}")).unwrap();
    }
    link(&v, "h/many", "h2/m-long").unwrap();
    assert_eq!(v.link_count(many).unwrap(), 102 - 9 + 5);
    clean(&v).unwrap_or_else(|e| panic!("after names: {e}"));
    if std::env::var_os("DISK_ATLAS_BTRFS_LINKS_HALF").is_some() {
        w(&v).close().unwrap();
        std::fs::write(
            format!("{path}.state"),
            state(&v).join(
                "
",
            ),
        )
        .unwrap();
        return;
    }
    for i in 0..100 {
        if ![0, 1, 59, 60, 61, 99, 40, 41].contains(&i) {
            drop_name(&v, &format!("h/{}", long(i))).unwrap();
        }
    }
    assert_eq!(v.link_count(many).unwrap(), 6);
    drop_name(&v, "h/many").unwrap();
    for n in ["x/m0", "x/m1", "x/m2", "x/m3"] {
        drop_name(&v, n).unwrap();
    }
    // One name is left: now the plain remove works.
    assert_eq!(v.link_count(many).unwrap(), 1);
    remove(&v, "h2/m-long").unwrap();
    remove(&v, "h/solo").unwrap();
    drop_name(&v, "h/a").unwrap();
    drop_name(&v, "h2/a3").unwrap();
    clean(&v).unwrap_or_else(|e| panic!("after the last names: {e}"));
    w(&v).close().unwrap();
    let again = mount_writable(target).unwrap();
    clean(&again).unwrap_or_else(|e| panic!("after reopening: {e}"));
    assert_eq!(state(&again), state(&v));
    std::fs::write(format!("{path}.state"), state(&again).join("\n")).unwrap();
}

/// `DISK_ATLAS_BTRFS_SHARE_EXTRAS=<image>`: a kernel-made volume `vol` with its
/// snapshot `vol-snap` (`mkvol.sh`), whose leaves are shared. Attributes, names
/// and symbolic links are changed in each tree, so that the leaves holding
/// them are copied. Checks clean; the state goes to `<image>.state`.
#[test]
#[ignore = "edits the image named by DISK_ATLAS_BTRFS_SHARE_EXTRAS"]
fn edit_a_snapshot_image_with_extras() {
    let path =
        std::env::var("DISK_ATLAS_BTRFS_SHARE_EXTRAS").expect("DISK_ATLAS_BTRFS_SHARE_EXTRAS");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let v = mount_writable(target.clone()).unwrap();
    clean(&v).unwrap_or_else(|e| panic!("as the kernel made it: {e}"));
    // Attributes: each tree on its own file, and the same file number in both.
    set(&v, "vol/d/f5", "user.a", b"vol").unwrap();
    set(&v, "vol-snap/d/f5", "security.s", b"snap").unwrap();
    set(&v, "vol-snap/d/f6", "user.shared", &vec![7u8; 3000]).unwrap();
    set(&v, "vol/d", "user.dir", b"d").unwrap();
    set(&v, "vol-snap/d", "user.dir", b"snap d").unwrap();
    clean(&v).unwrap_or_else(|e| panic!("after attributes: {e}"));
    unset(&v, "vol/d/f5", "user.a").unwrap();
    set(&v, "vol/d/f5", "user.again", b"2").unwrap();
    // Names: a file gets a second name in one tree, loses its first in the other.
    link(&v, "vol-snap/d/f7", "vol-snap/d/f7-link").unwrap();
    link(&v, "vol-snap/d/f7", "vol-snap/x7").unwrap_or(());
    drop_name(&v, "vol/d/f7").unwrap();
    link(&v, "vol/d/f8", "vol/d/f8b").unwrap();
    drop_name(&v, "vol-snap/d/f8").unwrap();
    clean(&v).unwrap_or_else(|e| panic!("after names: {e}"));
    drop_name(&v, "vol-snap/d/f7").unwrap();
    // Symbolic links in each tree, one removed again.
    symlink(&v, "vol/d/sl", "f5").unwrap();
    symlink(&v, "vol-snap/d/sl", "f5").unwrap();
    symlink(&v, "vol-snap/d/sl2", &"s".repeat(3000)).unwrap();
    remove(&v, "vol-snap/d/sl").unwrap();
    // An overwritten file keeps its attributes.
    let d = vec![9u8; 40_000];
    w(&v)
        .overwrite(
            find(&v, "vol/d/f9").unwrap(),
            &mut &d[..],
            d.len() as u64,
            &NewTimes::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .unwrap();
    clean(&v).unwrap_or_else(|e| panic!("after everything: {e}"));
    w(&v).close().unwrap();
    let again = mount_writable(target).unwrap();
    clean(&again).unwrap_or_else(|e| panic!("after reopening: {e}"));
    assert_eq!(
        value(&again, "vol-snap/d/f6", "user.shared").unwrap().len(),
        3000
    );
    assert_eq!(value(&again, "vol/d/f6", "user.shared"), None);
    assert_eq!(value(&again, "vol/d/f5", "user.again").unwrap(), b"2");
    assert_eq!(
        value(&again, "vol-snap/d/f5", "security.s").unwrap(),
        b"snap"
    );
    assert!(
        again
            .lookup(find(&again, "vol/d").unwrap(), "f7")
            .unwrap()
            .is_none()
    );
    assert!(
        again
            .lookup(find(&again, "vol-snap/d").unwrap(), "f7")
            .unwrap()
            .is_none()
    );
    assert!(
        again
            .lookup(find(&again, "vol-snap/d").unwrap(), "f7-link")
            .unwrap()
            .is_some()
    );
    std::fs::write(format!("{path}.state"), state(&again).join("\n")).unwrap();
}

/// `DISK_ATLAS_BTRFS_NOEXTREF=<image>`: a volume made with `mkfs.btrfs -O
/// ^extref`. More names for one file in a folder than one reference item holds
/// are refused, the volume stays as it was, and its feature flags do not change.
#[test]
#[ignore = "reads the image named by DISK_ATLAS_BTRFS_NOEXTREF"]
fn a_volume_without_extended_references_refuses_the_overflow() {
    let path = std::env::var("DISK_ATLAS_BTRFS_NOEXTREF").expect("DISK_ATLAS_BTRFS_NOEXTREF");
    let target =
        Arc::new(atlas_fs_core::io::file::FileTarget::open(std::path::Path::new(&path)).unwrap());
    let v = mount_writable(target.clone()).unwrap();
    let mut refused = None;
    for i in 0..200 {
        match link(&v, "f", &format!("d/{}", long_name(i))) {
            Ok(()) => {}
            Err(e) => {
                refused = Some((i, e));
                break;
            }
        }
    }
    let (at, e) = refused.expect("the item never filled");
    assert!(at > 20, "{at} names fit");
    assert!(matches!(e, Error::Unsupported(_)), "{e}");
    clean(&v).unwrap();
    assert_eq!(
        v.link_count(find(&v, "f").unwrap()).unwrap() as usize,
        at + 1
    );
    let before = v.identity();
    w(&v).close().unwrap();
    let again = mount(target).unwrap();
    assert_eq!(again.identity(), before);
    let raw = std::fs::read(&path).unwrap();
    let flags = u64::from_le_bytes(raw[0x10_000 + 0xBC..0x10_000 + 0xC4].try_into().unwrap());
    assert_eq!(
        flags & (1 << 6),
        0,
        "the extended reference bit was set: {flags:#x}"
    );
}

/// The compressed write path on a volume kept in a file on a real drive, not in
/// memory: `DISK_ATLAS_BTRFS_DISK=<folder on the drive to measure>`, optionally
/// `DISK_ATLAS_BTRFS_REAL=<a real file>` (its first 64 MiB is the data; else
/// text-like data). Per algorithm and for a plain folder: 64 MiB written and
/// timed through the file's own positional I/O, then read back, checked and
/// remounted.
#[test]
#[ignore = "writes 64 MiB per algorithm into DISK_ATLAS_BTRFS_DISK; run with --release"]
#[allow(clippy::print_stderr)]
fn compressed_writes_to_an_image_file_on_a_real_drive() {
    use std::io::Read;
    let folder_path = std::path::PathBuf::from(std::env::var("DISK_ATLAS_BTRFS_DISK").unwrap());
    let mut roomy = Vec::new();
    zstd::stream::read::Decoder::new(
        &include_bytes!("../fixtures/empty-writable-256m.img.zst")[..],
    )
    .unwrap()
    .read_to_end(&mut roomy)
    .unwrap();
    let (big, label) = match std::env::var("DISK_ATLAS_BTRFS_REAL") {
        Ok(real) => {
            let mut data = Vec::new();
            std::fs::File::open(&real)
                .unwrap()
                .take(64 << 20)
                .read_to_end(&mut data)
                .unwrap();
            (data, "real file")
        }
        Err(_) => (text(64 << 20, 21), "text-like data"),
    };
    for (name, prop) in [
        ("plain", &b""[..]),
        ("zstd", b"zstd"),
        ("zlib", b"zlib"),
        ("lzo", b"lzo"),
    ] {
        let path = folder_path.join(format!("disk-{name}.img"));
        std::fs::write(&path, &roomy).unwrap();
        let target = Arc::new(atlas_fs_core::io::file::FileTarget::open(&path).unwrap());
        let v = mount_writable(target.clone()).unwrap();
        folder(&v, "d").unwrap();
        if !prop.is_empty() {
            set(&v, "d", "btrfs.compression", prop).unwrap();
        }
        w(&v).close().unwrap();
        let v = mount_writable(target.clone()).unwrap();
        let began = std::time::Instant::now();
        file(&v, "d/big", &big).unwrap();
        w(&v).close().unwrap();
        let wrote = began.elapsed();
        let v = mount_writable(target.clone()).unwrap();
        clean(&v).unwrap();
        let kinds = extent_kinds(&v, "d/big");
        let packed = kinds.iter().filter(|&&(c, _)| c != 0).count();
        eprintln!(
            "{name} ({label}, {} MiB): {:.2} s ({:.0} MiB/s), {} extents, {packed} compressed",
            big.len() >> 20,
            wrote.as_secs_f64(),
            (big.len() >> 20) as f64 / wrote.as_secs_f64(),
            kinds.len()
        );
    }
}
