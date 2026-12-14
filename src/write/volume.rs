// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writer of a mounted volume: [`FileSystemWrite`] on top of one
//! transaction at a time.
//!
//! Each operation is one transaction and one commit. Inside
//! [`FileSystemWrite::batch`] creations share a transaction, with a savepoint
//! before each, so a creation that fails or is cancelled leaves the others.
//! Readers keep seeing the last commit.

use std::io::Read;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use super::super::inode::FIRST_INO;
use super::super::tree::{Key, ROOT_ITEM, Trees};
use super::super::{Loc, Shared, open_trees, read_view, unsupported};
use super::commit::RawSuper;
use super::compress;
use super::fsck;
use super::links;
use super::ops::{
    self, Fresh, I_ATIME, I_CTIME, I_MTIME, I_OTIME, Kind, S_IFMT, attach, delete_inode, drop_data,
    folder, load_inode, make, store_inode, valid_name, writable_subvolume, write_data,
};
use super::tx::Tx;
use super::xattr;
use crate::other;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    Allowed, CheckReport, FileSystemWrite, LinkKind, NewFile, NewTimes, NodeId, NodeKind, Owner,
    SetTimes, Timestamp, WriteSupport,
};
use atlas_fs_core::io::block::BlockTarget;

/// Read-only compatible features a writer keeps right: the free space tree,
/// its valid bit, verity and the block group tree.
const COMPAT_RO_WRITABLE: u64 = 1 | 2 | 4 | 8;
const INCOMPAT_MIXED_GROUPS: u64 = 1 << 2;
const INCOMPAT_SIMPLE_QUOTA: u64 = 1 << 16;
const QUOTA_TREE_ID: u64 = 8;
/// A batch commits once this many new tree blocks wait in memory.
const BATCH_BLOCKS: usize = 2048;

struct State {
    /// Creations of a batch, not yet committed.
    pending: Option<Tx>,
    depth: u32,
    /// The highest inode number handed out, so that a number is not used
    /// again while a caller may still hold it.
    last_ino: u64,
    /// A write to the device failed: what is on it is not known.
    broken: bool,
}

pub(crate) struct Writer {
    shared: Shared,
    target: Arc<dyn BlockTarget>,
    state: Mutex<State>,
}

/// Refuses volumes with features the writer does not keep right.
fn refusal(trees: &Trees) -> Result<()> {
    let sb = trees.superblock();
    if sb.compat_ro & !COMPAT_RO_WRITABLE != 0 {
        return Err(unsupported("writing a Btrfs volume with newer features"));
    }
    if sb.incompat & INCOMPAT_MIXED_GROUPS != 0 {
        return Err(unsupported(
            "writing a Btrfs volume with mixed block groups",
        ));
    }
    let quota = trees.seek_ge(sb.root, Key::new(QUOTA_TREE_ID, ROOT_ITEM, 0))?;
    let has_quota = match &quota {
        Some(c) => {
            let key = c.key()?;
            key.objectid == QUOTA_TREE_ID && key.ty == ROOT_ITEM
        }
        None => false,
    };
    if has_quota || sb.incompat & INCOMPAT_SIMPLE_QUOTA != 0 {
        return Err(unsupported(
            "writing a Btrfs volume with quotas on (turn them off on Linux)",
        ));
    }
    Ok(())
}

fn now() -> Timestamp {
    Timestamp::from_system_time(SystemTime::now())
}

fn from_times(times: &NewTimes) -> Fresh {
    Fresh {
        mode: None,
        owner: None,
        created: times.created,
        modified: times.modified,
    }
}

/// The algorithm data written to `ino` is compressed with, if any.
fn algo_of(tx: &Tx, root: u64, ino: u64, flags: u64) -> Result<Option<compress::Algo>> {
    if flags & compress::COMPRESS == 0 {
        return Ok(None);
    }
    let value = xattr::get(tx, root, ino, compress::PROPERTY)?;
    Ok(compress::algo_for(flags, value.as_deref()))
}

impl Writer {
    pub fn new(shared: Shared, target: Arc<dyn BlockTarget>) -> Result<Self> {
        {
            let view = read_view(&shared);
            refusal(&view.trees)?;
            RawSuper::read(&*target, view.trees.superblock())?;
            // Loading the allocator refuses the layouts it cannot keep.
            Tx::begin(Arc::clone(&view.trees))?;
        }
        Ok(Self {
            shared,
            target,
            state: Mutex::new(State {
                pending: None,
                depth: 0,
                last_ino: 0,
                broken: false,
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn loc(&self, node: NodeId) -> Result<Loc> {
        read_view(&self.shared).unpack(node)
    }

    fn node(&self, loc: Loc) -> Result<NodeId> {
        read_view(&self.shared)
            .pack(loc)
            .ok_or_else(|| other("an inode number past what a node can name"))
    }

    fn begin(&self) -> Result<Tx> {
        let trees = Arc::clone(&read_view(&self.shared).trees);
        Tx::begin(trees)
    }

    /// Reads the volume as it is on the device now and shows it to readers.
    fn reload(&self) -> Result<()> {
        let source = self.target.clone();
        let trees = open_trees(source)?;
        let mut view = self.shared.write().unwrap_or_else(PoisonError::into_inner);
        trees.inherit(&view.trees);
        view.root_tree = trees.superblock().root;
        view.trees = Arc::new(trees);
        view.forget();
        Ok(())
    }

    fn commit(&self, state: &mut State, tx: Tx) -> Result<()> {
        if !tx.changed() {
            return Ok(());
        }
        let done = tx.commit(&*self.target);
        if matches!(done, Err(Error::Io { .. })) {
            state.broken = true;
        }
        // Whatever happened, the device says what the volume is now.
        if let Err(e) = self.reload() {
            state.broken = true;
            done?;
            return Err(e);
        }
        done.map(|_| ())
    }

    fn flush_pending(&self, state: &mut State) -> Result<()> {
        match state.pending.take() {
            Some(tx) => self.commit(state, tx),
            None => Ok(()),
        }
    }

    /// Runs one operation in a transaction and commits it, or, for a
    /// creation inside a batch, keeps it pending.
    fn run<T>(
        &self,
        creation: bool,
        change: impl FnOnce(&mut Tx, &mut u64) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.state();
        if state.broken {
            return Err(Error::unsupported(
                "writing after a failed write to the device (open the volume again)",
            ));
        }
        let (mut tx, savepoint) = match state.pending.take() {
            Some(tx) => (tx.clone(), Some(tx)),
            None => (self.begin()?, None),
        };
        let mut last = state.last_ino;
        match change(&mut tx, &mut last) {
            Ok(value) => {
                state.last_ino = last;
                if creation && state.depth > 0 && tx.txn.dirty_blocks() < BATCH_BLOCKS {
                    state.pending = Some(tx);
                } else {
                    drop(savepoint);
                    self.commit(&mut state, tx)?;
                }
                Ok(value)
            }
            Err(e) => {
                state.pending = savepoint;
                Err(e)
            }
        }
    }

    fn new_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        with: &Fresh,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let dir = self.loc(parent)?;
        let ino = self.run(true, |tx, last| {
            let ino = make(tx, dir.root, dir.ino, name, Kind::File, with, *last, now())?;
            *last = ino;
            let flags = load_inode(tx, dir.root, ino)?.flags();
            let algo = algo_of(tx, dir.root, ino, flags)?;
            let written = write_data(tx, &*self.target, flags, algo, data, len, progress)?;
            attach(tx, dir.root, ino, written)?;
            Ok(ino)
        })?;
        self.node(Loc {
            root: dir.root,
            ino,
        })
    }

    fn new_folder(&self, parent: NodeId, name: &str, with: &Fresh) -> Result<NodeId> {
        let dir = self.loc(parent)?;
        let ino = self.run(true, |tx, last| {
            let ino = make(
                tx,
                dir.root,
                dir.ino,
                name,
                Kind::Folder,
                with,
                *last,
                now(),
            )?;
            *last = ino;
            Ok(ino)
        })?;
        self.node(Loc {
            root: dir.root,
            ino,
        })
    }

    /// Changes the inode of `node`.
    fn change_inode(&self, node: NodeId, change: impl FnOnce(&mut ops::InodeItem)) -> Result<()> {
        let at = self.loc(node)?;
        self.run(false, |tx, _| {
            writable_subvolume(tx, at.root)?;
            let mut inode = load_inode(tx, at.root, at.ino)?;
            ops::must_be_changeable(&inode)?;
            inode.touch(tx.txn.generation(), now());
            change(&mut inode);
            store_inode(tx, at.root, at.ino, &inode)
        })
    }
}

impl FileSystemWrite for Writer {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        let broken = self.state().broken;
        let view = read_view(&self.shared);
        let found = view.node_inode(node).map(|(loc, _, inode)| {
            let volume_root = loc.root == view.default_root && loc.ino == view.root_ino;
            (
                loc.ino == FIRST_INO,
                inode.is_dir(),
                inode.kind(),
                volume_root,
            )
        });
        drop(view);
        let (refused, top, folder, kind, volume_root) = match found {
            _ if broken => (
                Some("a write to the device failed: open the volume again"),
                false,
                false,
                NodeKind::Other,
                false,
            ),
            Ok((top, folder, kind, root)) => (None, top, folder, kind, root),
            Err(_) => (
                Some("this item cannot be read"),
                false,
                false,
                NodeKind::Other,
                false,
            ),
        };
        let when = |ok: bool, why: &'static str| match refused {
            Some(r) => Allowed::No(r.into()),
            None if ok => Allowed::Yes,
            None => Allowed::No(why.into()),
        };
        let no = |why: &'static str| Allowed::No(why.into());
        WriteSupport {
            create: when(folder, "not a folder"),
            rename: when(!top, "a volume or subvolume is renamed on Linux"),
            remove: when(!top, "a volume or subvolume is removed on Linux"),
            overwrite: when(
                kind == NodeKind::File,
                "only the data of a file is replaced",
            ),
            // As on NTFS: files, and the volume's top folder (which tells the app that
            // this volume's files can have several names).
            links: when(!folder || volume_root, "a folder has one name"),
            streams: when(true, ""),
            security: no("Btrfs keeps owners and permissions instead"),
            clone: no("clones are not written yet"),
            unix: when(true, ""),
        }
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        self.new_folder(parent, name, &from_times(times))
    }

    fn create_dir_as(
        &self,
        parent: NodeId,
        name: &str,
        times: &NewTimes,
        owner: Owner,
    ) -> Result<NodeId> {
        let with = Fresh {
            mode: Some(u32::from(owner.mode)),
            owner: Some((owner.user, owner.group)),
            ..from_times(times)
        };
        self.new_folder(parent, name, &with)
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        self.new_file(parent, name, data, len, &from_times(times), progress)
    }

    fn create_file_with(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn Read,
        spec: &NewFile,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        if !spec.holes.is_empty() {
            return Err(Error::unsupported("sparse files"));
        }
        if spec.compress == Some(true) {
            return Err(Error::unsupported("compressed files"));
        }
        let with = Fresh {
            mode: spec.unix.map(|u| u.mode),
            owner: spec.unix.map(|u| (u.uid, u.gid)),
            ..from_times(&spec.times)
        };
        self.new_file(parent, name, data, spec.len, &with, progress)
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let at = self.loc(node)?;
        self.run(false, |tx, _| {
            writable_subvolume(tx, at.root)?;
            let inode = load_inode(tx, at.root, at.ino)?;
            if inode.is_dir() {
                return Err(Error::IsADirectory { node: node.0 });
            }
            if !inode.is_file() {
                return Err(Error::unsupported("writing the data of this kind of item"));
            }
            ops::must_be_changeable(&inode)?;
            // The new data first: the old extents stay until the commit.
            let algo = algo_of(tx, at.root, at.ino, inode.flags())?;
            let written = write_data(tx, &*self.target, inode.flags(), algo, data, len, progress)?;
            drop_data(tx, at.root, at.ino)?;
            attach(tx, at.root, at.ino, written)?;
            let when = now();
            let mut inode = load_inode(tx, at.root, at.ino)?;
            inode.touch(tx.txn.generation(), when);
            inode.set_time(I_MTIME, times.modified.unwrap_or(when));
            store_inode(tx, at.root, at.ino, &inode)
        })
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let at = self.loc(node)?;
        let to = self.loc(new_parent)?;
        valid_name(new_name)?;
        if at.root != to.root {
            return Err(Error::unsupported(
                "moving between subvolumes (copy instead)",
            ));
        }
        self.run(false, |tx, _| {
            writable_subvolume(tx, at.root)?;
            let from = ops::sole_name(tx, at.root, at.ino)?;
            let inode = load_inode(tx, at.root, at.ino)?;
            ops::must_be_changeable(&inode)?;
            folder(tx, at.root, to.ino)?;
            if from.parent == to.ino && from.name == new_name.as_bytes() {
                return Ok(());
            }
            ops::must_be_free(tx, at.root, to.ino, new_name)?;
            if inode.is_dir() && ops::is_inside(tx, at.root, to.ino, at.ino)? {
                return Err(Error::unsupported("moving a folder into itself"));
            }
            let ftype = ops::find_entry(tx, at.root, from.parent, &from.name)?
                .ok_or_else(|| other("a name has no directory item"))?
                .1;
            let when = now();
            ops::remove_entry(tx, at.root, at.ino, &from, when)?;
            ops::add_entry(
                tx,
                at.root,
                to.ino,
                new_name.as_bytes(),
                at.ino,
                ftype,
                when,
            )?;
            let mut inode = load_inode(tx, at.root, at.ino)?;
            inode.touch(tx.txn.generation(), when);
            store_inode(tx, at.root, at.ino, &inode)
        })
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        let at = self.loc(node)?;
        self.run(false, |tx, _| {
            writable_subvolume(tx, at.root)?;
            let name = ops::sole_name(tx, at.root, at.ino)?;
            let inode = load_inode(tx, at.root, at.ino)?;
            ops::must_be_changeable(&inode)?;
            folder(tx, at.root, name.parent)?;
            if inode.mode() & S_IFMT == ops::S_IFDIR && !ops::is_empty(tx, at.root, at.ino)? {
                return Err(Error::NotEmpty);
            }
            ops::remove_entry(tx, at.root, at.ino, &name, now())?;
            delete_inode(tx, at.root, at.ino)
        })
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        valid_name(name)?;
        let dir = self.loc(parent)?;
        let state = self.state();
        let taken = match &state.pending {
            Some(tx) => ops::find_entry(tx, dir.root, dir.ino, name.as_bytes())?.is_some(),
            None => read_view(&self.shared)
                .find(dir, name.as_bytes())?
                .is_some(),
        };
        if taken {
            return Err(Error::AlreadyExists { name: name.into() });
        }
        Ok(())
    }

    fn batch(&self, f: &mut dyn FnMut(&dyn FileSystemWrite) -> Result<()>) -> Result<()> {
        {
            let mut state = self.state();
            state.depth = state.depth.saturating_add(1);
        }
        let done = f(self);
        let committed = {
            let mut state = self.state();
            state.depth = state.depth.saturating_sub(1);
            if state.depth == 0 {
                self.flush_pending(&mut state)
            } else {
                Ok(())
            }
        };
        done.and(committed)
    }

    fn write_xattr(
        &self,
        node: NodeId,
        name: &str,
        data: &mut dyn Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let at = self.loc(node)?;
        let most = xattr::cap(read_view(&self.shared).trees.superblock().node_size);
        let size = usize::try_from(len)
            .ok()
            .filter(|n| n.saturating_add(name.len()) <= most)
            .ok_or_else(|| Error::unsupported("an attribute larger than this volume takes"))?;
        let mut value = vec![0u8; size];
        ops::read_exactly(data, &mut value)?;
        if progress(len).is_break() {
            return Err(Error::Cancelled);
        }
        self.run(true, |tx, _| {
            xattr::set(tx, at.root, at.ino, name, &value, now())
        })
    }

    fn remove_xattr(&self, node: NodeId, name: &str) -> Result<()> {
        let at = self.loc(node)?;
        self.run(false, |tx, _| {
            xattr::remove(tx, at.root, at.ino, name, now())
        })
    }

    fn link(&self, node: NodeId, new_parent: NodeId, name: &str) -> Result<()> {
        let at = self.loc(node)?;
        let to = self.loc(new_parent)?;
        if at.root != to.root {
            return Err(Error::unsupported(
                "a link between subvolumes (copy instead)",
            ));
        }
        self.run(true, |tx, _| {
            links::link_in(tx, at.root, at.ino, to.ino, name, now())
        })
    }

    fn remove_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let dir = self.loc(parent)?;
        self.run(false, |tx, _| {
            links::unlink_name(tx, dir.root, dir.ino, name, now())
        })
    }

    fn create_link(
        &self,
        parent: NodeId,
        name: &str,
        target: &str,
        kind: LinkKind,
        times: &NewTimes,
    ) -> Result<NodeId> {
        if !matches!(kind, LinkKind::Symlink { .. }) {
            return Err(Error::unsupported("junctions"));
        }
        let dir = self.loc(parent)?;
        let with = from_times(times);
        let ino = self.run(true, |tx, last| {
            let ino = links::make_link(
                tx,
                dir.root,
                dir.ino,
                name,
                target.as_bytes(),
                &with,
                *last,
                now(),
            )?;
            *last = ino;
            Ok(ino)
        })?;
        self.node(Loc {
            root: dir.root,
            ino,
        })
    }

    fn set_times(&self, node: NodeId, times: &SetTimes) -> Result<()> {
        self.change_inode(node, |inode| {
            if let Some(t) = times.created {
                inode.set_time(I_OTIME, t);
            }
            if let Some(t) = times.modified {
                inode.set_time(I_MTIME, t);
            }
            if let Some(t) = times.accessed {
                inode.set_time(I_ATIME, t);
            }
            if let Some(t) = times.changed {
                inode.set_time(I_CTIME, t);
            }
        })
    }

    fn set_mode(&self, node: NodeId, mode: u32) -> Result<()> {
        self.change_inode(node, |inode| {
            let kind = inode.mode() & S_IFMT;
            inode.set_mode(kind | (mode & 0o7777));
        })
    }

    fn set_owner(&self, node: NodeId, uid: u32, gid: u32) -> Result<()> {
        self.change_inode(node, |inode| inode.set_owner(uid, gid))
    }

    fn check(&self) -> Result<CheckReport> {
        let mut state = self.state();
        self.flush_pending(&mut state)?;
        let source = self.target.clone();
        fsck::check(Arc::new(open_trees(source)?))
    }

    fn close(&self) -> Result<()> {
        let mut state = self.state();
        self.flush_pending(&mut state)?;
        self.target.flush()
    }
}
