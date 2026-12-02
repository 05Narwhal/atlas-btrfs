// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing Btrfs: the tree writer (copy on write of tree blocks) and the
//! structural check of a tree.

pub(crate) mod check;
mod node;
#[cfg(test)]
mod tests;
pub(crate) mod txn;
