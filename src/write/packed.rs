// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing a file's data as compressed extents.
//!
//! The file is read in pieces of 128 KiB; a batch of pieces is compressed on
//! several threads, then the results are written in order. A piece that does
//! not shrink by a whole sector joins a run of plain pieces, written as one
//! plain extent (up to a few MiB) so an incompressible file is not a million
//! small extents. After a few pieces in a row that did not shrink, the rest of
//! the file is not tried (the cost of compressing random data is then not
//! paid for every piece).

use std::io::Read;
use std::ops::ControlFlow;

use super::super::{limit, other};
use super::compress::{Algo, PIECE, pack_piece};
use super::ops::{
    IO_CHUNK, MAX_ITEMS, NODATASUM, Written, csum_add, extent_head, read_exactly, reserve_for,
    round_up, set_compression,
};
use super::tx::Tx;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::BlockTarget;

/// Pieces compressed at once at most.
const MAX_THREADS: usize = 8;
/// Pieces in a row that did not shrink after which the rest is written plain.
const GIVE_UP: u32 = 8;

/// Writes `bytes` (a whole number of sectors) at the new data address `at`
/// and returns the checksums of its sectors, none when `flags` ask for none.
fn store(tx: &Tx, target: &dyn BlockTarget, flags: u64, at: u64, bytes: &[u8]) -> Result<Vec<u8>> {
    let sb = tx.txn.trees().superblock();
    let csum = sb.csum;
    let sector = usize::try_from(sb.sector_size).map_err(|_| other("sector size"))?;
    let step = usize::try_from(IO_CHUNK).map_err(|_| other("write length"))?;
    let mut sums = Vec::new();
    let mut done = 0usize;
    for part in bytes.chunks(step) {
        let logical = at
            .checked_add(done as u64)
            .ok_or_else(|| other("an address overflows"))?;
        for physical in tx
            .txn
            .copies(logical, part.len() as u64)?
            .at
            .into_iter()
            .flatten()
        {
            target.write_at(physical, part)?;
        }
        if flags & NODATASUM == 0 {
            for piece in part.chunks(sector) {
                let field = csum.field(piece);
                sums.extend_from_slice(field.get(..csum.len()).unwrap_or_default());
            }
        }
        done = done.saturating_add(part.len());
    }
    Ok(sums)
}

/// Names a new extent in `out`.
fn note(out: &mut Written, at: u64, disk_len: u64, at_file: u64, item: Vec<u8>) -> Result<()> {
    if out.extents.len() >= MAX_ITEMS {
        return Err(limit("extents of a file", MAX_ITEMS as u64));
    }
    out.items.push((at_file, item));
    out.extents.push((at, disk_len, at_file));
    Ok(())
}

/// Writes `bytes` (a whole number of sectors, the file's data from `at_file`
/// on) as plain extents.
fn put_plain(
    tx: &mut Tx,
    target: &dyn BlockTarget,
    flags: u64,
    out: &mut Written,
    bytes: &[u8],
    mut at_file: u64,
) -> Result<()> {
    let sector = u64::from(tx.txn.trees().superblock().sector_size);
    let generation = tx.txn.generation();
    let mut rest = bytes;
    while !rest.is_empty() {
        let mut want = rest.len() as u64;
        tx.txn.reserve_metadata(reserve_for(tx, want))?;
        let at = loop {
            match tx.txn.alloc_data(want) {
                Ok(at) => break at,
                Err(Error::NoSpace { .. }) if want > sector => {
                    want = round_up(want / 2, sector)?;
                }
                Err(e) => return Err(e),
            }
        };
        let take = usize::try_from(want).map_err(|_| other("write length"))?;
        let (now, later) = rest.split_at(take.min(rest.len()));
        let sums = store(tx, target, flags, at, now)?;
        let mut item = extent_head(generation, want, 1);
        item.extend_from_slice(&at.to_le_bytes());
        item.extend_from_slice(&want.to_le_bytes());
        item.extend_from_slice(&0u64.to_le_bytes());
        item.extend_from_slice(&want.to_le_bytes());
        note(out, at, want, at_file, item)?;
        if !sums.is_empty() {
            csum_add(tx, at, &sums)?;
        }
        at_file = at_file.saturating_add(want);
        rest = later;
    }
    Ok(())
}

/// Writes `packed` (one piece compressed with `algo`, which stands for `ram`
/// bytes of the file from `at_file`) as one compressed extent.
#[allow(clippy::too_many_arguments)]
fn put_packed(
    tx: &mut Tx,
    target: &dyn BlockTarget,
    flags: u64,
    out: &mut Written,
    algo: Algo,
    packed: &[u8],
    ram: u64,
    at_file: u64,
) -> Result<()> {
    let sector = u64::from(tx.txn.trees().superblock().sector_size);
    let disk_len = round_up(packed.len() as u64, sector)?;
    tx.txn.reserve_metadata(reserve_for(tx, disk_len))?;
    let at = tx.txn.alloc_data(disk_len)?;
    let mut padded = packed.to_vec();
    padded.resize(
        usize::try_from(disk_len).map_err(|_| other("extent length"))?,
        0,
    );
    let sums = store(tx, target, flags, at, &padded)?;
    let mut item = extent_head(tx.txn.generation(), ram, 1);
    set_compression(&mut item, algo.code());
    item.extend_from_slice(&at.to_le_bytes());
    item.extend_from_slice(&disk_len.to_le_bytes());
    item.extend_from_slice(&0u64.to_le_bytes());
    item.extend_from_slice(&ram.to_le_bytes());
    note(out, at, disk_len, at_file, item)?;
    if !sums.is_empty() {
        csum_add(tx, at, &sums)?;
    }
    out.incompat |= algo.incompat();
    Ok(())
}

/// One piece's compressed bytes, or none when compressing did not pay.
type Packed = Result<Option<Vec<u8>>>;

/// Compresses `pieces` (each a whole number of sectors) on several threads.
fn pack_all(algo: Algo, pieces: &[(u64, Vec<u8>)], sector: usize) -> Vec<Packed> {
    if let [(_, one)] = pieces {
        return vec![pack_piece(algo, one, sector)];
    }
    std::thread::scope(|scope| {
        let jobs: Vec<_> = pieces
            .iter()
            .map(|(_, p)| scope.spawn(move || pack_piece(algo, p, sector)))
            .collect();
        jobs.into_iter()
            .map(|job| {
                job.join()
                    .unwrap_or_else(|_| Err(other("a compressor stopped")))
            })
            .collect()
    })
}

/// Writes `len` bytes of `data` as the file's extents, compressed with `algo`
/// where that saves a sector, into `out`.
#[allow(clippy::too_many_arguments)]
pub(super) fn write_packed(
    tx: &mut Tx,
    target: &dyn BlockTarget,
    flags: u64,
    algo: Algo,
    data: &mut dyn Read,
    len: u64,
    out: &mut Written,
    progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
) -> Result<()> {
    let sector = u64::from(tx.txn.trees().superblock().sector_size);
    let sector_bytes = usize::try_from(sector).map_err(|_| other("sector size"))?;
    let total = round_up(len, sector)?;
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZero::get)
        .unwrap_or(1)
        .clamp(1, MAX_THREADS);
    let piece_max = round_up(PIECE as u64, sector)?;
    let mut at_file = 0u64;
    let mut run: Vec<u8> = Vec::new();
    let mut run_at = 0u64;
    let mut misses = 0u32;
    while at_file < total {
        let mut batch: Vec<(u64, Vec<u8>)> = Vec::new();
        while batch.len() < threads && at_file < total {
            let size = total.saturating_sub(at_file).min(piece_max);
            let mut buf = vec![0u8; usize::try_from(size).map_err(|_| other("piece length"))?];
            let have = usize::try_from(len.saturating_sub(at_file).min(size))
                .map_err(|_| other("piece length"))?;
            read_exactly(data, buf.get_mut(..have).unwrap_or_default())?;
            batch.push((at_file, buf));
            at_file = at_file.saturating_add(size);
        }
        let results: Vec<Packed> = if misses >= GIVE_UP {
            batch.iter().map(|_| Ok(None)).collect()
        } else {
            pack_all(algo, &batch, sector_bytes)
        };
        for ((at, buf), packed) in batch.into_iter().zip(results) {
            let size = buf.len() as u64;
            match packed? {
                Some(c) => {
                    if !run.is_empty() {
                        put_plain(tx, target, flags, out, &run, run_at)?;
                        run.clear();
                    }
                    put_packed(tx, target, flags, out, algo, &c, size, at)?;
                    misses = 0;
                }
                None => {
                    misses = misses.saturating_add(1);
                    if run.is_empty() {
                        run_at = at;
                    }
                    run.extend_from_slice(&buf);
                    if run.len() as u64 >= IO_CHUNK {
                        put_plain(tx, target, flags, out, &run, run_at)?;
                        run.clear();
                    }
                }
            }
            if progress(at.saturating_add(size).min(len)).is_break() {
                return Err(Error::Cancelled);
            }
        }
    }
    if !run.is_empty() {
        put_plain(tx, target, flags, out, &run, run_at)?;
    }
    Ok(())
}
