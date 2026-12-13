// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing Btrfs: the tree writer (copy on write of tree blocks), the
//! structural check of a tree, and the space bookkeeping (extent tree, block
//! groups, free space tree).

pub(crate) mod check;
mod commit;
mod compress;
#[cfg(test)]
mod extras_tests;
#[cfg(test)]
mod fs_tests;
mod links;
mod ops;
mod packed;
mod share;
mod tx;
mod volume;
mod xattr;
pub(crate) use volume::Writer;
pub(crate) mod dataref;
pub(crate) mod fsck;
mod node;
pub(crate) mod refs;
pub(crate) mod roots;
pub(crate) mod space;
#[cfg(test)]
mod tests;
pub(crate) mod txn;
