# atlas-btrfs

[![crates.io](https://img.shields.io/crates/v/atlas-btrfs.svg)](https://crates.io/crates/atlas-btrfs) [![docs](https://img.shields.io/badge/docs-disk--atlas.julianloy.com-blue)](https://disk-atlas.julianloy.com/docs) [![CI](https://github.com/05Narwhal/atlas-btrfs/actions/workflows/ci.yml/badge.svg)](https://github.com/05Narwhal/atlas-btrfs/actions/workflows/ci.yml) ![License](https://img.shields.io/crates/l/atlas-btrfs.svg)

**A Btrfs reader and writer with subvolumes, compression and checksum verification.**

`atlas-btrfs` mounts a Btrfs volume from any `BlockSource` and implements `atlas_fs_core::fs::FileSystem`, so folders, names, file content and allocation come through the same trait as every other `atlas-*` reader.

## Features

- One-device volumes: the **chunk map** from the superblock's bootstrap array and the chunk tree.
- The **default subvolume**, with other subvolumes shown as folders.
- **Inline, regular, preallocated and sparse** extents.
- **zlib, LZO** (in-house decoder) and **zstd** compression.
- **Checksums verified on every tree block** (crc32c, xxhash64, sha256 or blake2b); the address each block records is checked too.

## Writing

`mount_writable` takes a `BlockTarget` and returns the same volume with `FileSystem::writer()`:

- Create files and folders, overwrite, rename, move and remove; set dates, permissions and owners.
- Every operation is one copy-on-write transaction: data and new tree blocks, a flush, then the superblock copies. A cut leaves the old volume or the new one. Only the first 512 bytes of the superblock change, so a torn superblock write is harmless.
- Data checksums for all four checksum kinds, the extent tree, the free space tree, the block group tree and new chunks are kept right.
- `FileSystemWrite::batch` commits many new files together.
- `FileSystemWrite::check` verifies the trees, the space bookkeeping, names, link counts, extent references and checksum coverage.

- **Compression.** A file whose `btrfs.compression` property (or its folder's, inherited at create) asks for it is written in compressed extents of up to 128 KiB: **zstd** (level from the property, else 3), **zlib** or **LZO** (pure-Rust compressor, the kernel's per-sector framing). A piece that does not save a whole sector is stored plain, and a file that does not compress is not tried again after eight misses in a row. The first zstd or LZO extent or property sets the superblock's incompat bit in the same commit. `NOCOMPRESS` and no-copy-on-write files stay plain; setting or clearing the property moves the inode flags as the kernel does.
- Extended attributes, hard links (extended references when a name does not fit), symbolic links, shared data and snapshots are written and kept right.

**Refused for writing:** volumes without the free space tree or skinny metadata, quotas, mixed block groups, an unreplayed log, seeding volumes, RAID profiles, read-only subvolumes, and removing or renaming a file with several hard links by one name.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem};
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open(Path::new("volume.img"))?);
let volume = atlas_btrfs::mount(source)?;
println!("{}", volume.info().name);

let mut stream = volume.read_dir(volume.root())?;
let mut batch = DirBatch::new();
while stream.next_batch(&mut batch, 256)? == DirProgress::More {}
for entry in batch.iter() {
    println!("{}", entry.name);
}
```

## How it works

A node id packs the subvolume and the inode: the low 40 bits are the inode number and the bits above are the subvolume's id (0 for the default subvolume). In the default subvolume a node id is simply the inode number.

File data is not checked against its data checksums when it is read.

## Limits

Not supported: more than one device, RAID0, RAID5, RAID6 and RAID10 profiles, encryption, send streams, reading extended attributes, zoned devices, and log tree replay (a volume that was not unmounted cleanly may show the state before its last changes).

## Safety and robustness

- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **On-disk bytes are hostile.** Every length, offset and count read from a disk is validated before use. Damage is returned as an error, never a panic, an unchecked index or an unbounded loop.
- **Lints enforce it.** Clippy's `indexing_slicing`, `arithmetic_side_effects`, `unwrap_used`, `expect_used` and `panic` lints are on for the library code.
- **Writes only when asked.** `mount` never writes; only `mount_writable` does.
- **Fuzzed.** `cargo-fuzz` targets in `fuzz/` run the parser on arbitrary bytes and the writer on damaged volumes.

## Feature flags

- `test-util`: exposes the synthetic test image builders and fuzz seed inputs this crate's own tests use, for tests of crates built on it. It is not part of the stable API.

## Install

```toml
[dependencies]
atlas-btrfs = "26.1.0-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

Minimum supported Rust version: 1.88 (edition 2024).

## Documentation

Guides and reference live at [disk-atlas.julianloy.com/docs](https://disk-atlas.julianloy.com/docs).

## Licence

GPL-3.0-or-later (see [LICENSE](LICENSE)). Releases before 26.1.0-a were published under MIT OR Apache-2.0 and stay under that licence; the change applies to 26.1.0-a and later.

<!-- atlas-family -->
## The atlas family

`atlas-btrfs` is one of the `atlas-*` crates: read-only, safe-Rust readers for disk formats, built for [Disk Atlas](https://github.com/05Narwhal/DiskAtlas), a fast cross-platform file explorer that reads disks the host OS cannot. They share the traits in [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core).

| Crate | What it reads |
|---|---|
| [`atlas-fs-core`](https://github.com/05Narwhal/atlas-fs-core) | Core traits and types for reading filesystems and disk images: BlockSource, FileSystem, DirStream and one error type |
| [`atlas-partition`](https://github.com/05Narwhal/atlas-partition) | Read GPT, MBR and Apple Partition Map partition tables, with damage reported instead of hidden |
| [`atlas-fat`](https://github.com/05Narwhal/atlas-fat) | Read FAT12, FAT16 and FAT32 volumes: boot sector, cluster chains, 8.3 and long names |
| [`atlas-exfat`](https://github.com/05Narwhal/atlas-exfat) | Read exFAT volumes: boot sector, allocation bitmap, entry sets, contiguous and chained files |
| [`atlas-ntfs`](https://github.com/05Narwhal/atlas-ntfs) | Read NTFS volumes: MFT records, attribute lists, $I30 indexes, LZNT1 compression, alternate data streams and reparse points |
| [`atlas-hfsplus`](https://github.com/05Narwhal/atlas-hfsplus) | Read HFS+ and HFSX volumes: catalog and extents B-trees, hard links, decmpfs compression, extended attributes and journal replay |
| [`atlas-hfs`](https://github.com/05Narwhal/atlas-hfs) | Read classic HFS (Mac OS Standard) volumes: master directory block, catalog and extents B-trees, forks, Mac text encodings |
| [`atlas-apfs`](https://github.com/05Narwhal/atlas-apfs) | Read APFS containers: checkpoints, object maps, volumes, snapshots, sealed volumes, extended attributes and decmpfs compression |
| [`atlas-btrfs`](https://github.com/05Narwhal/atlas-btrfs) | Read and write Btrfs volumes: chunk map, subvolumes, inline, regular and sparse extents, zlib, LZO and zstd compression read and written, crc32c checksums |
| [`atlas-xfs`](https://github.com/05Narwhal/atlas-xfs) | Read XFS volumes, versions 4 and 5: shortform, block, leaf and node directories, extent and B-tree data forks |
| [`atlas-iso9660`](https://github.com/05Narwhal/atlas-iso9660) | Read ISO 9660 (ECMA-119) discs with Joliet and Rock Ridge extensions |
| [`atlas-udf`](https://github.com/05Narwhal/atlas-udf) | Read UDF (ECMA-167, OSTA UDF 1.02 to 2.60) discs and images: metadata partitions, extended entries, sparse files |
| [`atlas-dmg`](https://github.com/05Narwhal/atlas-dmg) | Read Apple disk images (UDIF .dmg): zlib, bzip2, LZFSE, LZMA and ADC chunks, plus a bounded property list parser |
| [`atlas-sparsebundle`](https://github.com/05Narwhal/atlas-sparsebundle) | Read Apple sparse bundle and sparse image disk images |
| [`atlas-dc42`](https://github.com/05Narwhal/atlas-dc42) | Read DiskCopy 4.2 floppy disk images |
| [`atlas-vhd`](https://github.com/05Narwhal/atlas-vhd) | Read Microsoft VHD and VHDX virtual disks: fixed, dynamic and differencing images |
| [`atlas-vmdk`](https://github.com/05Narwhal/atlas-vmdk) | Read VMware VMDK virtual disks: monolithic sparse, stream-optimized and descriptor-based images |
| [`atlas-vdi`](https://github.com/05Narwhal/atlas-vdi) | Read VirtualBox VDI virtual disks: dynamic and fixed images |
| [`atlas-luks`](https://github.com/05Narwhal/atlas-luks) | Read LUKS1 and LUKS2 encrypted volumes: keyslot unlock with PBKDF2 or Argon2, AES-XTS and AES-CBC sector decryption |
| [`atlas-bitlocker`](https://github.com/05Narwhal/atlas-bitlocker) | Read BitLocker encrypted volumes: FVE metadata, password and recovery-password unlock, AES-XTS and AES-CBC sector decryption |

Made by Julian A. Loy · [julianloy.com](https://julianloy.com) · [Documentation](https://disk-atlas.julianloy.com/docs)
