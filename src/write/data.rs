// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Streaming file data into clusters (design §5.6, §6.4, §6.5): plain,
//! sparse and LZNT1-compressed.
//!
//! Compressed and sparse data are cut into **units of 16 clusters**. The run
//! list always covers whole units (the last one too), which is what Windows
//! writes (measured on `compressed-folder.vhd`: a 3,800-byte file has one data
//! cluster and a 15-cluster hole, allocated size 65,536, compressed size 4,096).
//!
//! Where a unit is concerned:
//!
//! - compressed file: all zeros is a hole; LZNT1 chunks that fit in fewer than
//!   16 clusters are stored in that many clusters and the rest of the unit is a
//!   hole; anything else is stored raw in all 16 clusters (the reader tells
//!   the three apart by how many clusters of the unit have a location);
//! - sparse file: a unit inside a hole is a hole, the other units are plain.
//!
//! The `data` reader of a file with `holes` yields **only the bytes outside
//! the holes**, in order: a hole costs nothing to read.

use std::io::Read;
use std::ops::{ControlFlow, Range};

use super::engine::Vol;
use super::lznt1::Compressor;
use super::ops::Stored;
use super::stream::{self, refuse};
use crate::attr::FLAG_COMPRESSED;
use crate::runs::Run;
use atlas_fs_core::error::{Error, IoContext, Result};

/// Clusters in a compression unit (exponent 4): what compressed files use,
/// and sparse files on clusters of 4 KiB or less.
pub(crate) const UNIT_CLUSTERS: u64 = 16;
/// The exponent written to the attribute header for [`UNIT_CLUSTERS`].
pub(crate) const UNIT_SHIFT: u8 = 4;

/// The unit of a sparse stream: 16 clusters, or one cluster when they are
/// bigger than 4 KiB (the `$UsnJrnl:$J` of Windows' 64 KiB-cluster volumes
/// has exponent 0, measured).
pub(crate) fn sparse_unit(cs: u64) -> (u64, u8) {
    if cs <= MAX_COMPRESS_CLUSTER {
        (UNIT_CLUSTERS, UNIT_SHIFT)
    } else {
        (1, 0)
    }
}
/// The attribute flag of a sparse stream.
pub(crate) const FLAG_SPARSE: u16 = 0x8000;
/// Compression needs clusters of at most this many bytes (Windows' rule).
pub(crate) const MAX_COMPRESS_CLUSTER: u64 = 4096;
/// Bytes streamed per piece of plain file data.
const PIECE: u64 = 1 << 20;
/// Bytes of file data read before a batch is compressed and written.
const BATCH: u64 = 4 << 20;

/// How a file's data is stored.
pub(crate) struct DataOpts<'a> {
    /// Byte ranges that are holes (as `NewFile::holes`).
    pub holes: &'a [Range<u64>],
    /// Write LZNT1 units (already false when the clusters are too big).
    pub compress: bool,
}

/// Checks that `holes` are non-empty, sorted, disjoint and inside `len`,
/// and joins neighbours.
pub(crate) fn check_holes(holes: &[Range<u64>], len: u64) -> Result<Vec<Range<u64>>> {
    let bad = || Error::unsupported("holes must be sorted, disjoint and inside the file");
    let mut out: Vec<Range<u64>> = Vec::with_capacity(holes.len());
    for h in holes {
        if h.start >= h.end || h.end > len {
            return Err(bad());
        }
        match out.last_mut() {
            Some(last) if h.start < last.end => return Err(bad()),
            Some(last) if h.start == last.end => last.end = h.end,
            _ => out.push(h.clone()),
        }
    }
    Ok(out)
}

fn usz(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| refuse("length overflows"))
}

/// The file's bytes in order, with the holes filled by zeros and never read.
pub(crate) struct Src<'a> {
    data: &'a mut dyn Read,
    holes: &'a [Range<u64>],
    next: usize,
    pos: u64,
}

impl<'a> Src<'a> {
    pub(crate) fn new(data: &'a mut dyn Read, holes: &'a [Range<u64>]) -> Self {
        Self {
            data,
            holes,
            next: 0,
            pos: 0,
        }
    }

    /// Fills `buf` with the next `buf.len()` bytes of the file.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = self.pos;
            while self.holes.get(self.next).is_some_and(|h| h.end <= pos) {
                self.next = self.next.saturating_add(1);
            }
            let left = u64::try_from(buf.len().saturating_sub(done)).unwrap_or(u64::MAX);
            let (zero, n) = match self.holes.get(self.next) {
                Some(h) if h.start <= pos => (true, left.min(h.end.saturating_sub(pos))),
                Some(h) => (false, left.min(h.start.saturating_sub(pos))),
                None => (false, left),
            };
            let end = done.saturating_add(usz(n)?);
            let piece = buf
                .get_mut(done..end)
                .ok_or_else(|| refuse("piece outside the buffer"))?;
            if zero {
                piece.fill(0);
            } else {
                self.data.read_exact(piece).map_err(|e| {
                    Error::io(
                        IoContext::Read {
                            offset: pos,
                            len: n,
                        },
                        e,
                    )
                })?;
            }
            done = end;
            self.pos = pos.saturating_add(n);
        }
        Ok(())
    }

    /// Passes over `n` bytes that lie inside a hole.
    pub(crate) fn skip(&mut self, n: u64) {
        self.pos = self.pos.saturating_add(n);
    }
}

/// The holes rounded inward to whole units (a hole that reaches the end of
/// the file keeps its end), as a cursor over units.
struct UnitHoles {
    ranges: Vec<Range<u64>>,
    next: usize,
}

impl UnitHoles {
    fn new(holes: &[Range<u64>], len: u64, unit: u64) -> Self {
        let ranges = holes
            .iter()
            .filter_map(|h| {
                let a = h.start.div_ceil(unit).saturating_mul(unit);
                let b = if h.end == len {
                    len
                } else {
                    h.end.checked_div(unit).unwrap_or(0).saturating_mul(unit)
                };
                (a < b).then_some(a..b)
            })
            .collect();
        Self { ranges, next: 0 }
    }

    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Where the next hole after `a` starts, without moving the cursor.
    fn next_start(&self, a: u64) -> Option<u64> {
        self.ranges
            .iter()
            .skip(self.next)
            .find(|r| r.start > a)
            .map(|r| r.start)
    }

    /// When the unit that starts at `a` lies in a hole, how many units of
    /// that hole follow from it (at least one); asked in increasing order.
    fn hole_units(&mut self, a: u64, ub: u64) -> Option<u64> {
        while self.ranges.get(self.next).is_some_and(|r| r.end <= a) {
            self.next = self.next.saturating_add(1);
        }
        let r = self.ranges.get(self.next).filter(|r| r.start <= a)?;
        Some(r.end.saturating_sub(a).div_ceil(ub).max(1))
    }

    /// True when `[a, b)` (asked in increasing order) lies in a hole.
    fn covers(&mut self, a: u64, b: u64) -> bool {
        while self.ranges.get(self.next).is_some_and(|r| r.end <= a) {
            self.next = self.next.saturating_add(1);
        }
        self.ranges
            .get(self.next)
            .is_some_and(|r| r.start <= a && b <= r.end)
    }
}

/// Builds a run list: adjacent data runs and adjacent holes are joined.
struct RunBuilder {
    runs: Vec<Run>,
    vcn: u64,
    kept: u64,
}

impl RunBuilder {
    fn new() -> Self {
        Self {
            runs: Vec::new(),
            vcn: 0,
            kept: 0,
        }
    }

    fn data(&mut self, lcn: u64, len: u64) {
        if len == 0 {
            return;
        }
        if let Some(last) = self.runs.last_mut()
            && last.lcn.is_some_and(|l| l.saturating_add(last.len) == lcn)
        {
            last.len = last.len.saturating_add(len);
        } else {
            self.runs.push(Run {
                vcn: self.vcn,
                len,
                lcn: Some(lcn),
            });
        }
        self.vcn = self.vcn.saturating_add(len);
        self.kept = self.kept.saturating_add(len);
    }

    fn hole(&mut self, len: u64) {
        if len == 0 {
            return;
        }
        if let Some(last) = self.runs.last_mut()
            && last.lcn.is_none()
        {
            last.len = last.len.saturating_add(len);
        } else {
            self.runs.push(Run {
                vcn: self.vcn,
                len,
                lcn: None,
            });
        }
        self.vcn = self.vcn.saturating_add(len);
    }
}

/// Hands out the clusters of an allocation in pieces.
struct Cursor {
    runs: Vec<Run>,
    at: usize,
    used: u64,
}

impl Cursor {
    fn new(runs: Vec<Run>) -> Self {
        Self {
            runs,
            at: 0,
            used: 0,
        }
    }

    /// The next `n` clusters as `(lcn, len)` pieces.
    fn take(&mut self, mut n: u64) -> Result<Vec<(u64, u64)>> {
        let mut out = Vec::new();
        while n > 0 {
            let run = self
                .runs
                .get(self.at)
                .ok_or_else(|| refuse("allocation ran out"))?;
            let lcn = run
                .lcn
                .ok_or_else(|| refuse("allocation has a hole"))?
                .saturating_add(self.used);
            let left = run.len.saturating_sub(self.used);
            let t = left.min(n);
            out.push((lcn, t));
            n = n.saturating_sub(t);
            self.used = self.used.saturating_add(t);
            if self.used >= run.len {
                self.at = self.at.saturating_add(1);
                self.used = 0;
            }
        }
        Ok(out)
    }
}

/// What a unit of a compressed file becomes.
enum Unit {
    Hole,
    /// The unit's bytes, before compression.
    Data(Vec<u8>),
    /// LZNT1 chunks in fewer than 16 clusters.
    Packed(Vec<u8>),
    /// The unit's bytes, stored in all 16 clusters.
    Raw(Vec<u8>),
}

fn pack(c: &mut Compressor, unit: Unit, cs: u64) -> Unit {
    let Unit::Data(bytes) = unit else {
        return unit;
    };
    let mut out = Vec::with_capacity(bytes.len().saturating_div(2).saturating_add(64));
    c.compress(&bytes, &mut out);
    let clusters = u64::try_from(out.len()).unwrap_or(u64::MAX).div_ceil(cs);
    if clusters < UNIT_CLUSTERS {
        Unit::Packed(out)
    } else {
        Unit::Raw(bytes)
    }
}

fn threads_for(jobs: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(8)
        .min(jobs.div_ceil(2))
        .max(1)
}

/// Compresses every `Data` unit of `units`, on as many threads as pay off.
fn pack_all(units: &mut [Unit], cs: u64) {
    let threads = threads_for(units.len());
    if threads <= 1 {
        let mut c = Compressor::new();
        for u in units.iter_mut() {
            let taken = std::mem::replace(u, Unit::Hole);
            *u = pack(&mut c, taken, cs);
        }
        return;
    }
    let per = units.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        for group in units.chunks_mut(per) {
            s.spawn(move || {
                let mut c = Compressor::new();
                for u in group.iter_mut() {
                    let taken = std::mem::replace(u, Unit::Hole);
                    *u = pack(&mut c, taken, cs);
                }
            });
        }
    });
}

impl Vol {
    /// Reads `len` bytes from `data` and stores them (design §5.6): in the
    /// record when they fit `resident_room`, else in clusters as `opts` says.
    pub(crate) fn store_data(
        &mut self,
        data: &mut dyn Read,
        len: u64,
        resident_room: usize,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
        opts: &DataOpts<'_>,
    ) -> Result<Stored> {
        let holes = check_holes(opts.holes, len)?;
        let mut src = Src::new(data, &holes);
        if len <= resident_room as u64 {
            let mut buf = vec![0u8; usz(len)?];
            src.read(&mut buf)?;
            if progress(len).is_break() {
                return Err(Error::Cancelled);
            }
            let mut stored = Stored::resident(buf);
            // A compressed file says so on its `$DATA` even while it is
            // resident: Windows reports the attribute from that flag (N7).
            if opts.compress && self.cs <= MAX_COMPRESS_CLUSTER {
                stored.flags = FLAG_COMPRESSED;
            }
            return Ok(stored);
        }
        let compress = opts.compress && self.cs <= MAX_COMPRESS_CLUSTER;
        let unit_clusters = if compress {
            UNIT_CLUSTERS
        } else {
            sparse_unit(self.cs).0
        };
        let unit_bytes = self.cs.saturating_mul(unit_clusters);
        let mut unit_holes = UnitHoles::new(&holes, len, unit_bytes);
        if compress {
            self.store_compressed(&mut src, len, &mut unit_holes, progress)
        } else if !unit_holes.is_empty() {
            self.store_sparse(&mut src, len, &mut unit_holes, progress)
        } else {
            let runs = self.clusters.alloc(len.div_ceil(self.cs))?;
            self.stream_into(&mut src, &runs, len, 0, progress)?;
            Ok(Stored::plain(runs, len, self.cs))
        }
    }

    /// Streams the next `bytes` bytes of `src` into `runs` (which hold them,
    /// rounded up to clusters), in pieces of 1 MiB; the tail of the last
    /// cluster is zeroed. `done` is what earlier calls did, for `progress`.
    fn stream_into(
        &mut self,
        src: &mut Src<'_>,
        runs: &[Run],
        bytes: u64,
        done: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let cs = self.cs;
        let piece = PIECE.checked_div(cs).unwrap_or(1).max(1).saturating_mul(cs);
        let mut buf = vec![0u8; usz(piece.min(bytes.div_ceil(cs).saturating_mul(cs)))?];
        let mut at = 0u64;
        while at < bytes {
            let want = piece.min(bytes.saturating_sub(at));
            let w = usz(want)?;
            let padded = usz(want.div_ceil(cs).saturating_mul(cs))?;
            let chunk = buf
                .get_mut(..padded)
                .ok_or_else(|| refuse("piece larger than its buffer"))?;
            let (head, tail) = chunk.split_at_mut(w.min(padded));
            src.read(head)?;
            tail.fill(0);
            stream::write(&*self.target, runs, cs, at, chunk)?;
            at = at.saturating_add(want);
            if progress(done.saturating_add(at)).is_break() {
                return Err(Error::Cancelled);
            }
        }
        Ok(())
    }

    /// A sparse file: the units outside the holes are plain, the others are
    /// holes, and the run list covers whole units.
    fn store_sparse(
        &mut self,
        src: &mut Src<'_>,
        len: u64,
        holes: &mut UnitHoles,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<Stored> {
        let cs = self.cs;
        let (unit, shift) = sparse_unit(cs);
        let ub = cs.saturating_mul(unit);
        let units = len.div_ceil(ub);
        let mut b = RunBuilder::new();
        let mut done = 0u64;
        let mut u = 0u64;
        while u < units {
            let a = u.saturating_mul(ub);
            if let Some(k) = holes.hole_units(a, ub) {
                let e = len.min(a.saturating_add(k.saturating_mul(ub)));
                src.skip(e.saturating_sub(a));
                b.hole(k.saturating_mul(unit));
                done = done.saturating_add(e.saturating_sub(a));
                u = u.saturating_add(k);
                continue;
            }
            // The span of units up to the next hole.
            let v = holes
                .next_start(a)
                .map_or(units, |s| s.checked_div(ub).unwrap_or(units))
                .min(units);
            let end = len.min(v.saturating_mul(ub));
            let bytes = end.saturating_sub(a);
            let runs = self.clusters.alloc(bytes.div_ceil(cs))?;
            self.stream_into(src, &runs, bytes, done, progress)?;
            done = done.saturating_add(bytes);
            let mut cur = Cursor::new(runs);
            for (lcn, n) in cur.take(bytes.div_ceil(cs))? {
                b.data(lcn, n);
            }
            // The last span may stop inside a unit: the rest of it is a hole.
            let covered = v.saturating_mul(unit);
            let have = b.vcn;
            b.hole(covered.saturating_sub(have));
            u = v;
        }
        Ok(Stored::units(b, units, unit, shift, cs, len, FLAG_SPARSE))
    }

    /// A compressed file (design §6.4): units are read in batches, compressed
    /// on several threads, then allocated and written in order.
    fn store_compressed(
        &mut self,
        src: &mut Src<'_>,
        len: u64,
        holes: &mut UnitHoles,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<Stored> {
        let cs = self.cs;
        let ub = cs.saturating_mul(UNIT_CLUSTERS);
        let units = len.div_ceil(ub);
        let batch_units = BATCH.checked_div(ub).unwrap_or(1).max(1);
        let mut b = RunBuilder::new();
        let mut u = 0u64;
        while u < units {
            let upto = units.min(u.saturating_add(batch_units));
            // A hole of many units is one step.
            if let Some(k) = holes.hole_units(u.saturating_mul(ub), ub) {
                let a = u.saturating_mul(ub);
                let e = len.min(a.saturating_add(k.saturating_mul(ub)));
                src.skip(e.saturating_sub(a));
                b.hole(k.saturating_mul(UNIT_CLUSTERS));
                u = u.saturating_add(k);
                if progress(e).is_break() {
                    return Err(Error::Cancelled);
                }
                continue;
            }
            let mut batch: Vec<Unit> = Vec::new();
            for k in u..upto {
                let a = k.saturating_mul(ub);
                let e = len.min(a.saturating_add(ub));
                if holes.covers(a, e) {
                    src.skip(e.saturating_sub(a));
                    batch.push(Unit::Hole);
                    continue;
                }
                let mut buf = vec![0u8; usz(e.saturating_sub(a))?];
                src.read(&mut buf)?;
                batch.push(if buf.iter().all(|&x| x == 0) {
                    Unit::Hole
                } else {
                    Unit::Data(buf)
                });
            }
            pack_all(&mut batch, cs);
            let clusters_of = |unit: &Unit| -> u64 {
                match unit {
                    Unit::Packed(p) => u64::try_from(p.len()).unwrap_or(u64::MAX).div_ceil(cs),
                    Unit::Raw(_) => UNIT_CLUSTERS,
                    Unit::Hole | Unit::Data(_) => 0,
                }
            };
            let total = batch
                .iter()
                .fold(0u64, |t, unit| t.saturating_add(clusters_of(unit)));
            let allocated = self.clusters.alloc(total)?;
            if total > 0 {
                // One buffer for the batch's clusters, in allocation order.
                let mut image = vec![0u8; usz(total.saturating_mul(cs))?];
                let mut at = 0usize;
                for unit in &batch {
                    let (bytes, clusters) = match unit {
                        Unit::Packed(p) => (p.as_slice(), clusters_of(unit)),
                        Unit::Raw(r) => (r.as_slice(), UNIT_CLUSTERS),
                        Unit::Hole | Unit::Data(_) => continue,
                    };
                    let dst = image
                        .get_mut(at..at.saturating_add(bytes.len()))
                        .ok_or_else(|| refuse("unit larger than its clusters"))?;
                    dst.copy_from_slice(bytes);
                    at = at.saturating_add(usz(clusters.saturating_mul(cs))?);
                }
                stream::write(&*self.target, &allocated, cs, 0, &image)?;
            }
            let mut cursor = Cursor::new(allocated);
            for unit in &batch {
                let clusters = clusters_of(unit);
                for (lcn, n) in cursor.take(clusters)? {
                    b.data(lcn, n);
                }
                b.hole(UNIT_CLUSTERS.saturating_sub(clusters));
            }
            u = upto;
            if progress(len.min(upto.saturating_mul(ub))).is_break() {
                return Err(Error::Cancelled);
            }
        }
        Ok(Stored::units(
            b,
            units,
            UNIT_CLUSTERS,
            UNIT_SHIFT,
            cs,
            len,
            FLAG_COMPRESSED,
        ))
    }
}

impl Stored {
    pub(crate) fn resident(bytes: Vec<u8>) -> Self {
        let len = u64::try_from(bytes.len()).unwrap_or(0);
        Self {
            runs: Vec::new(),
            resident: Some(bytes),
            len,
            coverage: 0,
            kept: 0,
            flags: 0,
            unit_shift: 0,
        }
    }

    pub(crate) fn plain(runs: Vec<Run>, len: u64, cs: u64) -> Self {
        let kept = runs
            .iter()
            .filter(|r| r.lcn.is_some())
            .fold(0u64, |a, r| a.saturating_add(r.len))
            .saturating_mul(cs);
        Self {
            runs,
            resident: None,
            len,
            coverage: kept,
            kept,
            flags: 0,
            unit_shift: 0,
        }
    }

    fn units(
        b: RunBuilder,
        units: u64,
        unit: u64,
        unit_shift: u8,
        cs: u64,
        len: u64,
        flags: u16,
    ) -> Self {
        Self {
            runs: b.runs,
            resident: None,
            len,
            coverage: units.saturating_mul(unit).saturating_mul(cs),
            kept: b.kept.saturating_mul(cs),
            flags,
            unit_shift,
        }
    }

    /// True for a sparse stream.
    pub(crate) fn is_sparse(&self) -> bool {
        self.flags & FLAG_SPARSE != 0
    }
}

/// A `Read` over the first `len` bytes of a block source (the old data of a
/// file that is rewritten).
pub(crate) struct SourceRead {
    src: std::sync::Arc<dyn atlas_fs_core::io::block::BlockSource>,
    pos: u64,
    len: u64,
}

impl SourceRead {
    pub(crate) fn new(src: std::sync::Arc<dyn atlas_fs_core::io::block::BlockSource>) -> Self {
        let len = src.len();
        Self { src, pos: 0, len }
    }

    pub(crate) fn len(&self) -> u64 {
        self.len
    }
}

impl Read for SourceRead {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let n = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
        let Some(dst) = buf.get_mut(..n) else {
            return Ok(0);
        };
        if n == 0 {
            return Ok(0);
        }
        self.src
            .read_at(self.pos, dst)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.pos = self.pos.saturating_add(u64::try_from(n).unwrap_or(0));
        Ok(n)
    }
}
