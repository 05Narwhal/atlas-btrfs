// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seed inputs for the Btrfs fuzz target in `fuzz/`.
//!
//! A real image keeps its trees megabytes in, past the fuzz run's input limit,
//! so the seeds are the small volumes `synth` builds: a valid one, and one
//! whose file data is zlib compressed.

use super::crc::{extref_hash, name_hash};
use super::synth::{self, Volume};
use super::tree::{DIR_INDEX, EXTENT_DATA, INODE_EXTREF, INODE_ITEM, Key, XATTR_ITEM};

/// The seed volumes, by file name. Disk Atlas writes the head of each as a
/// `probe` seed too.
pub fn volumes() -> Vec<(&'static str, Vec<u8>)> {
    let plain = Volume::new().image();
    // `data.bin` as a compressed extent: a zlib stream of 4096 zeros.
    let mut zlib = Volume::new();
    zlib.data[0].1 = miniz_oxide::deflate::compress_to_vec_zlib(&[0u8; 4096], 6);
    for (key, data) in &mut zlib.fs_items {
        if *key == Key::new(258, EXTENT_DATA, 0) {
            *data = synth::regular_extent(1, 4096, synth::DATA, 4096, 0, 4096);
        }
    }
    // Attributes (two names that hash alike share an item), a second name in an
    // extended reference, and a symbolic link.
    let mut extras = Volume::new();
    let xattr = |name: &[u8], value: &[u8]| {
        let mut d = vec![0u8; 17];
        d.extend_from_slice(&1u64.to_le_bytes());
        d.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        d.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        d.push(8);
        d.extend_from_slice(name);
        d.extend_from_slice(value);
        d
    };
    let mut collide = xattr(b"user.c1371838", b"one");
    collide.extend(xattr(b"user.c2000402", b"two"));
    extras.fs_items.push((
        Key::new(257, XATTR_ITEM, u64::from(name_hash(b"user.c1371838"))),
        collide,
    ));
    extras.fs_items.push((
        Key::new(257, XATTR_ITEM, u64::from(name_hash(b"user.k"))),
        xattr(b"user.k", b"value"),
    ));
    let mut extref = Vec::new();
    extref.extend_from_slice(&256u64.to_le_bytes());
    extref.extend_from_slice(&9u64.to_le_bytes());
    extref.extend_from_slice(&5u16.to_le_bytes());
    extref.extend_from_slice(b"again");
    extras.fs_items.push((
        Key::new(
            257,
            INODE_EXTREF,
            u64::from(extref_hash(256, b"again").unwrap_or(0)),
        ),
        extref,
    ));
    extras.fs_items.push((
        Key::new(256, DIR_INDEX, 9),
        synth::dir_item(b"again", Key::new(257, INODE_ITEM, 0), 1),
    ));
    extras.fs_items.push((
        Key::new(260, INODE_ITEM, 0),
        synth::inode_item(0o120_777, 3, 1),
    ));
    extras.fs_items.push((
        Key::new(260, EXTENT_DATA, 0),
        synth::inline_extent(0, 3, b"abc"),
    ));
    extras.fs_items.extend(synth::file_entry(b"link", 260, 10));
    vec![
        ("btrfs-synth", plain),
        ("btrfs-synth-zlib", zlib.image()),
        ("btrfs-synth-extras", extras.image()),
    ]
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use atlas_fs_core::fs::FileSystem;
    use atlas_fs_core::io::block::MemSource;

    use super::volumes;

    /// The largest input the fuzz run accepts (`-max_len=1048576`).
    const MAX_SEED: usize = 1 << 20;

    /// Writes the seeds into `$ATLAS_FUZZ_SEEDS/btrfs_mount`, with a `btrfs-`
    /// prefix so other seeds in that folder stay. Run it with
    /// `cargo test --lib write_fuzz_seeds -- --ignored`.
    #[test]
    #[ignore = "writes files; run by the fuzz CI job"]
    fn write_fuzz_seeds() {
        let Some(root) = std::env::var_os("ATLAS_FUZZ_SEEDS") else {
            return;
        };
        let mount_dir = Path::new(&root).join("btrfs_mount");
        fs::create_dir_all(&mount_dir).expect("create seed directory");
        for (name, image) in volumes() {
            fs::write(mount_dir.join(name), &image).expect("write mount seed");
        }
    }

    /// Every seed fits the run's input limit, mounts and lists its root, so the
    /// target starts on the valid path.
    #[test]
    fn mount_seeds_are_valid_and_small() {
        for (name, image) in volumes() {
            assert!(image.len() <= MAX_SEED, "{name}: {} bytes", image.len());
            let volume = crate::mount(Arc::new(MemSource::new(image)))
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(volume.read_dir(volume.root()).is_ok(), "{name}");
        }
    }

    /// The extras seed reaches the attribute, extended reference and symbolic
    /// link readers.
    #[test]
    fn the_extras_seed_holds_what_it_is_for() {
        let (_, image) = volumes()
            .into_iter()
            .find(|(n, _)| *n == "btrfs-synth-extras")
            .unwrap();
        let v = crate::mount(Arc::new(MemSource::new(image))).unwrap();
        let hello = v.lookup(v.root(), "hello.txt").unwrap().unwrap();
        assert_eq!(v.xattrs(hello).unwrap().len(), 3);
        assert_eq!(
            v.read_xattr(hello, "user.c2000402", 100).unwrap().unwrap(),
            b"two"
        );
        assert!(v.link_count(hello).unwrap() >= 1);
        let link = v.lookup(v.root(), "link").unwrap().unwrap();
        assert_eq!(
            v.metadata(link).unwrap().link_target.as_deref(),
            Some("abc")
        );
    }
}
