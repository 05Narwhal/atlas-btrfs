// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes the Btrfs writer: damaged metadata with right checksums, then write
//! operations. See `atlas_btrfs::fuzz_write`.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    atlas_btrfs::fuzz_write::run(data);
});
