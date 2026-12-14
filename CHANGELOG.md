# Changelog

## 26.1.1-a

- Licence: MPL-2.0 (26.1.0-a was published under GPL-3.0-or-later and stays under it, and is yanked). The version moves to 26.1.1-a so the new licence is on crates.io.
Compressed writes: files whose `btrfs.compression` property (or their folder's) names zstd, zlib or LZO are written in compressed extents, with the superblock's incompat bit set by the first zstd or LZO extent or property; `btrfs.compression` can be set and removed. New dependency: `lzokay-native` (MIT).

## 26.0.3-a

Tree block and superblock checksums are verified for all four kinds (crc32c, xxhash64, sha256, blake2b); before, only crc32c was. New dependencies: `sha2` and `blake2`. Groundwork for writing, not public yet: the chunk map keeps both copies of a DUP chunk, and a copy-on-write tree writer edits, splits and joins tree blocks.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

New version scheme (26.MAJOR.MINOR-a|b|s: year, major, minor, alpha, beta or stable). No code changes. Replaces 0.1.0, which is yanked.

## 0.1.0

- Initial release, extracted from Disk Atlas: Btrfs volumes: chunk map, subvolumes, inline, regular and sparse extents, zlib, LZO and zstd compression, crc32c checksums.
