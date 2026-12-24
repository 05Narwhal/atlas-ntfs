// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reading and writing the bytes of a stream through its run list: the
//! write side's way to reach `$MFT`, `$LogFile`, index blocks and file data
//! without a `FileData` (whose run list is fixed when it is built).

use std::sync::Arc;

use super::index::IndexStore;
use crate::le::other;
use crate::runs::Run;
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

const STRUCTURE: &str = "NTFS stream";

/// Walks `[offset, offset + len)` of a stream over `runs` and calls
/// `f(disk offset, stream offset, length)` for each piece that lies in one
/// run. A hole or a range outside the runs is an error.
fn pieces(
    runs: &[Run],
    cluster_size: u64,
    offset: u64,
    len: u64,
    f: &mut dyn FnMut(u64, u64, u64) -> Result<()>,
) -> Result<()> {
    let mut at = offset;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "stream range overflows"))?;
    while at < end {
        let vcn = at.checked_div(cluster_size).unwrap_or(0);
        // Runs are in VCN order.
        let i = runs.partition_point(|r| r.vcn.saturating_add(r.len) <= vcn);
        let run = runs.get(i).filter(|r| r.vcn <= vcn).ok_or_else(|| {
            other(
                STRUCTURE,
                Location::Unspecified,
                "range is outside the runs",
            )
        })?;
        let lcn = run
            .lcn
            .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "range is in a hole"))?;
        let into = at.saturating_sub(run.vcn.saturating_mul(cluster_size));
        let run_left = run.len.saturating_mul(cluster_size).saturating_sub(into);
        let take = run_left.min(end.saturating_sub(at));
        let disk = lcn
            .checked_mul(cluster_size)
            .and_then(|b| b.checked_add(into))
            .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "disk offset overflows"))?;
        f(disk, at.saturating_sub(offset), take)?;
        at = at.saturating_add(take);
    }
    Ok(())
}

fn usize_of(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| other(STRUCTURE, Location::Unspecified, "length overflows"))
}

/// Where `[offset, offset + len)` of the stream is on the volume, as `(byte offset, length)`.
pub(crate) fn extents(
    runs: &[Run],
    cluster_size: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    pieces(runs, cluster_size, offset, len, &mut |disk, _, take| {
        out.push((disk, take));
        Ok(())
    })?;
    Ok(out)
}

/// Reads `buf.len()` bytes at stream offset `offset`.
pub fn read(
    source: &dyn BlockSource,
    runs: &[Run],
    cluster_size: u64,
    offset: u64,
    buf: &mut [u8],
) -> Result<()> {
    let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    pieces(runs, cluster_size, offset, len, &mut |disk, at, take| {
        let (a, b) = (usize_of(at)?, usize_of(at.saturating_add(take))?);
        let dst = buf
            .get_mut(a..b)
            .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "piece outside the buffer"))?;
        source.read_at(disk, dst)
    })
}

/// Writes `data` at stream offset `offset`.
pub fn write(
    target: &dyn BlockTarget,
    runs: &[Run],
    cluster_size: u64,
    offset: u64,
    data: &[u8],
) -> Result<()> {
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    pieces(runs, cluster_size, offset, len, &mut |disk, at, take| {
        let (a, b) = (usize_of(at)?, usize_of(at.saturating_add(take))?);
        let src = data
            .get(a..b)
            .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "piece outside the data"))?;
        target.write_at(disk, src)
    })
}

/// Fills `[offset, offset + len)` with `byte`, in pieces of at most 1 MiB.
pub fn fill(
    target: &dyn BlockTarget,
    runs: &[Run],
    cluster_size: u64,
    offset: u64,
    len: u64,
    byte: u8,
) -> Result<()> {
    const PIECE: u64 = 1 << 20;
    let chunk = vec![byte; usize_of(len.min(PIECE))?];
    pieces(runs, cluster_size, offset, len, &mut |disk, _, take| {
        let mut done = 0u64;
        while done < take {
            let n = take.saturating_sub(done).min(PIECE);
            let src = chunk
                .get(..usize_of(n)?)
                .ok_or_else(|| other(STRUCTURE, Location::Unspecified, "fill piece"))?;
            target.write_at(disk.saturating_add(done), src)?;
            done = done.saturating_add(n);
        }
        Ok(())
    })
}

/// Reads index blocks of `$INDEX_ALLOCATION` through a run list.
pub struct RunsStore {
    /// The volume.
    pub source: Arc<dyn BlockSource>,
    /// The attribute's runs.
    pub runs: Vec<Run>,
    /// Bytes per cluster.
    pub cluster_size: u64,
}

impl IndexStore for RunsStore {
    fn read_block(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        read(&*self.source, &self.runs, self.cluster_size, offset, buf)
    }
}

/// An error for a structure the writer will not edit.
pub fn refuse(reason: impl Into<std::borrow::Cow<'static, str>>) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atlas_fs_core::io::block::MemSource;

    #[test]
    fn pieces_cross_runs_and_stop_at_holes() {
        let runs = [
            Run {
                vcn: 0,
                len: 2,
                lcn: Some(10),
            },
            Run {
                vcn: 2,
                len: 1,
                lcn: None,
            },
            Run {
                vcn: 3,
                len: 1,
                lcn: Some(3),
            },
        ];
        let mut seen = Vec::new();
        pieces(&runs, 8, 12, 4, &mut |d, a, t| {
            seen.push((d, a, t));
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![(92, 0, 4)]);
        let mut seen = Vec::new();
        pieces(&runs, 8, 14, 4, &mut |d, a, t| {
            seen.push((d, a, t));
            Ok(())
        })
        .unwrap_err();
        // A range that ends in the hole is refused after its first piece.
        assert_eq!(seen, vec![(94, 0, 2)]);
        assert!(pieces(&runs, 8, 24, 8, &mut |_, _, _| Ok(())).is_ok());
        assert!(pieces(&runs, 8, 28, 8, &mut |_, _, _| Ok(())).is_err());
        assert!(pieces(&runs, 8, u64::MAX, 2, &mut |_, _, _| Ok(())).is_err());
        let src = MemSource::new(vec![0u8; 8]);
        assert!(read(&src, &runs, 8, 0, &mut [0u8; 4]).is_err());
    }
}
