// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Free space: a bit array over `$Bitmap` (clusters) or `$MFT:$BITMAP`
//! (records), and the cluster allocator on top of it (design §5.1).
//!
//! Local to `atlas-ntfs` until `atlas-fs-core`'s shared `alloc::Bitmap` (unit
//! F1) is on `dev`; the interface here (pieces, dirty pieces, word scans) is
//! the one that replaces it.
//!
//! * [`Bits`] loads the array lazily in 64 KiB pieces, remembers which pieces
//!   changed and scans a 64-bit word at a time. Bits at or past the valid bit
//!   count read as used and are never changed (the padding bits of the last
//!   byte stay as they are on disk).
//! * [`ClusterMap`] hands out runs of clusters for a whole request or not at
//!   all, next-fit from a hint, one contiguous run first, else the largest
//!   free runs (at most [`MAX_RUNS`] of them). The MFT zone is kept for `$MFT`
//!   growth until the rest of the volume is full. Protected ranges (the boot
//!   sector, the backup boot sector, every system file's clusters) are never
//!   handed out, whatever the bitmap says.
//! * Allocations and frees are kept apart (design §4.3): an allocation sets
//!   its bits now, a free is withheld until [`ClusterMap::commit_frees`]; a
//!   cluster freed in this operation is not handed out again before that. A
//!   [`Mark`] rolls back what an operation that failed or was cancelled took.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::sync::Arc;

use crate::le;
use crate::runs::Run;
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "NTFS allocation bitmap";

/// Bytes per piece of the bit array.
pub const PIECE: usize = 64 * 1024;
const PIECE_BITS: u64 = (PIECE as u64) * 8;
/// Most runs one allocation returns (design §5.1).
pub const MAX_RUNS: usize = 4096;

struct Piece {
    data: Vec<u8>,
    dirty: bool,
}

/// A bit array backed by a [`BlockSource`], loaded lazily. Bit `i` is bit
/// `i % 8` of byte `i / 8`.
pub struct Bits {
    source: Option<Arc<dyn BlockSource>>,
    /// Bytes of the array.
    bytes: u64,
    /// Bits that are real; the rest read as used.
    bits: u64,
    pieces: BTreeMap<u64, Piece>,
}

impl Bits {
    /// The array in `source` (`source.len()` bytes), `bits` of whose bits are
    /// real.
    pub fn new(source: Arc<dyn BlockSource>, bits: u64) -> Result<Self> {
        let bytes = source.len();
        Self::with(Some(source), bytes, bits)
    }

    /// An array with no backing bytes yet, all clear (used to grow one).
    pub fn empty(bytes: u64, bits: u64) -> Result<Self> {
        Self::with(None, bytes, bits)
    }

    fn with(source: Option<Arc<dyn BlockSource>>, bytes: u64, bits: u64) -> Result<Self> {
        if bits > bytes.saturating_mul(8) {
            return Err(le::invalid(
                STRUCTURE,
                Location::Unspecified,
                "bits past the end of the bitmap",
                bits,
            ));
        }
        Ok(Self {
            source,
            bytes,
            bits,
            pieces: BTreeMap::new(),
        })
    }

    /// Real bits.
    pub fn bits(&self) -> u64 {
        self.bits
    }

    /// Bytes in the array.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Makes the array cover `bits` bits in `bytes` bytes (growth; the new
    /// bits are clear). Never shrinks.
    pub fn grow(&mut self, bytes: u64, bits: u64) -> Result<()> {
        if bytes < self.bytes || bits < self.bits || bits > bytes.saturating_mul(8) {
            return Err(le::invalid(
                STRUCTURE,
                Location::Unspecified,
                "bitmap growth",
                bits,
            ));
        }
        // A piece that was the short last one gets zero bytes appended.
        let new_len = |idx: u64| -> usize {
            usize::try_from(
                bytes
                    .saturating_sub(idx.saturating_mul(PIECE as u64))
                    .min(PIECE as u64),
            )
            .unwrap_or(PIECE)
        };
        for (idx, p) in self.pieces.iter_mut() {
            let want = new_len(*idx);
            if want > p.data.len() {
                p.data.resize(want, 0);
                p.dirty = true;
            }
        }
        self.bytes = bytes;
        self.bits = bits;
        Ok(())
    }

    fn piece(&mut self, idx: u64) -> Result<&mut Piece> {
        if !self.pieces.contains_key(&idx) {
            let offset = idx.saturating_mul(PIECE as u64);
            let len = usize::try_from(self.bytes.saturating_sub(offset).min(PIECE as u64))
                .unwrap_or(PIECE);
            let mut data = vec![0u8; len];
            if let Some(src) = &self.source {
                let have = src.len().saturating_sub(offset).min(len as u64);
                let have = usize::try_from(have).unwrap_or(0);
                if let Some(dst) = data.get_mut(..have) {
                    src.read_at(offset, dst)?;
                }
            }
            self.pieces.insert(idx, Piece { data, dirty: false });
        }
        self.pieces
            .get_mut(&idx)
            .ok_or_else(|| le::other(STRUCTURE, Location::Unspecified, "piece missing"))
    }

    /// Bit `i`; bits past the real ones are set.
    pub fn get(&mut self, i: u64) -> Result<bool> {
        if i >= self.bits {
            return Ok(true);
        }
        let piece = self.piece(i / PIECE_BITS)?;
        let at = usize::try_from((i % PIECE_BITS) / 8).unwrap_or(usize::MAX);
        let byte = piece.data.get(at).copied().unwrap_or(0xFF);
        Ok(byte & (1u8 << (i % 8)) != 0)
    }

    /// The first bit in `[from, to)` equal to `want`, scanning a word at a
    /// time. Bits past the real ones count as set.
    pub fn find(&mut self, from: u64, to: u64, want: bool) -> Result<Option<u64>> {
        let end = to.min(self.bits);
        let mut p = from;
        while p < end {
            let idx = p / PIECE_BITS;
            let base = idx.saturating_mul(PIECE_BITS);
            let piece = self.piece(idx)?;
            let piece_end = base
                .saturating_add((piece.data.len() as u64).saturating_mul(8))
                .min(end);
            let mut q = p.saturating_sub(base);
            let qend = piece_end.saturating_sub(base);
            if qend <= q {
                // A piece shorter than its bits (cannot happen after `with`);
                // never loop on it.
                return Ok(None);
            }
            while q < qend {
                let byte = usize::try_from(q / 8).unwrap_or(usize::MAX);
                if q.is_multiple_of(64) && q.saturating_add(64) <= qend {
                    let word = piece
                        .data
                        .get(byte..byte.saturating_add(8))
                        .and_then(|w| <[u8; 8]>::try_from(w).ok())
                        .map_or(0, u64::from_le_bytes);
                    let hit = if want { word } else { !word };
                    if hit == 0 {
                        q = q.saturating_add(64);
                        continue;
                    }
                    return Ok(Some(
                        base.saturating_add(q)
                            .saturating_add(u64::from(hit.trailing_zeros())),
                    ));
                }
                let set = piece
                    .data
                    .get(byte)
                    .is_some_and(|b| b & (1u8 << (q % 8)) != 0);
                if set == want {
                    return Ok(Some(base.saturating_add(q)));
                }
                q = q.saturating_add(1);
            }
            p = piece_end;
        }
        // Past the real bits everything reads as set.
        if want && to > self.bits {
            return Ok(Some(self.bits.max(from)));
        }
        Ok(None)
    }

    /// The first free run in `[from, to)`: `(start, length)`.
    pub fn next_free_run(&mut self, from: u64, to: u64) -> Result<Option<(u64, u64)>> {
        let Some(start) = self.find(from, to, false)? else {
            return Ok(None);
        };
        let end = self.find(start, to, true)?.unwrap_or(to).min(to);
        Ok(Some((start, end.saturating_sub(start))))
    }

    /// Sets or clears `[lo, hi)`. The range must lie inside the real bits.
    pub fn set_range(&mut self, lo: u64, hi: u64, value: bool) -> Result<()> {
        if hi > self.bits || lo > hi {
            return Err(le::invalid(
                STRUCTURE,
                Location::Unspecified,
                "bit range outside the bitmap",
                hi,
            ));
        }
        let mut p = lo;
        while p < hi {
            let idx = p / PIECE_BITS;
            let base = idx.saturating_mul(PIECE_BITS);
            let piece = self.piece(idx)?;
            let piece_end = hi.min(base.saturating_add(PIECE_BITS));
            let mut q = p.saturating_sub(base);
            let qend = piece_end.saturating_sub(base);
            while q < qend {
                let byte = usize::try_from(q / 8).unwrap_or(usize::MAX);
                if q.is_multiple_of(8) && q.saturating_add(8) <= qend {
                    let whole = (qend.saturating_sub(q) / 8) as usize;
                    if let Some(s) = piece.data.get_mut(byte..byte.saturating_add(whole)) {
                        s.fill(if value { 0xFF } else { 0 });
                    }
                    q = q.saturating_add((whole as u64).saturating_mul(8));
                } else {
                    if let Some(b) = piece.data.get_mut(byte) {
                        if value {
                            *b |= 1u8 << (q % 8);
                        } else {
                            *b &= !(1u8 << (q % 8));
                        }
                    }
                    q = q.saturating_add(1);
                }
            }
            piece.dirty = true;
            p = piece_end;
        }
        Ok(())
    }

    /// Sets `[lo, hi)` in memory without marking the pieces for writing: a
    /// range that must not be handed out. If a piece is written for another
    /// reason the bits go out as set, which they already are on any volume the
    /// preflight accepted.
    pub fn force_used(&mut self, lo: u64, hi: u64) -> Result<()> {
        let hi = hi.min(self.bits);
        if lo >= hi {
            return Ok(());
        }
        let before: Vec<(u64, bool)> = self.pieces.iter().map(|(i, p)| (*i, p.dirty)).collect();
        self.set_range(lo, hi, true)?;
        // Restore the dirty flags: pieces that were clean stay clean.
        let first = lo / PIECE_BITS;
        let last = (hi.saturating_sub(1)) / PIECE_BITS;
        for idx in first..=last {
            let was = before.iter().find(|(i, _)| *i == idx).map(|(_, d)| *d);
            if let Some(p) = self.pieces.get_mut(&idx) {
                p.dirty = was.unwrap_or(false);
            }
        }
        Ok(())
    }

    /// Counts clear bits in `[lo, hi)` (the free space).
    pub fn count_clear(&mut self, lo: u64, hi: u64) -> Result<u64> {
        let hi = hi.min(self.bits);
        let mut n = 0u64;
        let mut p = lo;
        while p < hi {
            let Some((s, len)) = self.next_free_run(p, hi)? else {
                break;
            };
            n = n.saturating_add(len);
            p = s.saturating_add(len);
        }
        Ok(n)
    }

    /// The pieces changed since the last call, as `(byte offset, bytes)` in
    /// offset order; they are marked clean.
    pub fn take_dirty(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        for (idx, p) in self.pieces.iter_mut() {
            if p.dirty {
                p.dirty = false;
                out.push((idx.saturating_mul(PIECE as u64), p.data.clone()));
            }
        }
        out
    }

    /// Marks every piece changed (all are loaded first): the whole array is to be written.
    pub fn mark_all_dirty(&mut self) -> Result<()> {
        let last = self.bytes.div_ceil(PIECE as u64);
        for idx in 0..last {
            self.piece(idx)?.dirty = true;
        }
        Ok(())
    }

    /// True when a piece is waiting to be written.
    pub fn is_dirty(&self) -> bool {
        self.pieces.values().any(|p| p.dirty)
    }
}

/// A savepoint of a [`ClusterMap`].
#[derive(Debug, Clone, Copy)]
pub struct Mark {
    taken: usize,
    withheld: usize,
}

/// The cluster allocator over `$Bitmap`.
pub struct ClusterMap {
    bits: Bits,
    total: u64,
    zone: (u64, u64),
    hint: u64,
    /// Ranges handed out by this operation, in order.
    taken: Vec<(u64, u64)>,
    /// Ranges freed by this operation, withheld until `commit_frees`.
    withheld: Vec<(u64, u64)>,
    /// Free clusters, counted once from the bitmap and kept up to date.
    free: Option<u64>,
}

impl ClusterMap {
    /// The allocator over `bits` for a volume of `total` clusters.
    pub fn new(bits: Bits, total: u64) -> Self {
        Self {
            bits,
            total,
            zone: (0, 0),
            hint: 0,
            taken: Vec::new(),
            withheld: Vec::new(),
            free: None,
        }
    }

    /// Clusters of the volume.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Marks `[lo, lo + len)` as never to be handed out (see
    /// [`Bits::force_used`]).
    pub fn protect(&mut self, lo: u64, len: u64) -> Result<()> {
        self.bits.force_used(lo, lo.saturating_add(len))
    }

    /// Reserves the MFT zone after `$MFT`'s last cluster, as Windows does.
    pub fn reserve_zone(&mut self, mft_end: u64) {
        let (start, end) = Self::default_zone(mft_end, self.total);
        self.set_zone(start, end.saturating_sub(start));
    }

    /// Sets the MFT zone: `len` clusters from `start`.
    pub fn set_zone(&mut self, start: u64, len: u64) {
        let end = start.saturating_add(len).min(self.total);
        self.zone = (start.min(end), end);
    }

    /// The zone Windows would reserve after `$MFT`'s last cluster.
    pub fn default_zone(mft_end: u64, total: u64) -> (u64, u64) {
        (mft_end, mft_end.saturating_add(total / 8).min(total))
    }

    /// Where the next search starts.
    pub fn set_hint(&mut self, lcn: u64) {
        self.hint = lcn;
    }

    /// The savepoint of the operation's current state.
    pub fn mark(&self) -> Mark {
        Mark {
            taken: self.taken.len(),
            withheld: self.withheld.len(),
        }
    }

    /// Gives back every allocation and drops every free since `mark`.
    pub fn rollback(&mut self, mark: Mark) -> Result<()> {
        while self.taken.len() > mark.taken {
            if let Some((s, e)) = self.taken.pop() {
                self.bits.set_range(s, e, false)?;
                self.free = self.free.map(|f| f.saturating_add(e.saturating_sub(s)));
            }
        }
        self.withheld.truncate(mark.withheld);
        Ok(())
    }

    /// Forgets the operation's allocations (they were committed).
    pub fn finish(&mut self) {
        self.taken.clear();
    }

    /// Free clusters, counted from the bitmap (a full scan).
    pub fn free_clusters(&mut self) -> Result<u64> {
        if let Some(f) = self.free {
            return Ok(f);
        }
        let total = self.total;
        let f = self.bits.count_clear(0, total)?;
        self.free = Some(f);
        Ok(f)
    }

    /// The pieces to write after the allocations (design §4.3 step 2).
    pub fn take_dirty(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.bits.take_dirty()
    }

    /// Windows outside the MFT zone, or the whole volume.
    fn windows(&self, hint: u64, zone: bool) -> Vec<(u64, u64)> {
        let regions: Vec<(u64, u64)> = if zone || self.zone.0 >= self.zone.1 {
            vec![(0, self.total)]
        } else {
            vec![(0, self.zone.0), (self.zone.1, self.total)]
        };
        let hint = hint.min(self.total);
        let mut after = Vec::new();
        let mut before = Vec::new();
        for (a, b) in regions {
            if b <= hint {
                before.push((a, b));
            } else if a >= hint {
                after.push((a, b));
            } else {
                after.push((hint, b));
                before.push((a, hint));
            }
        }
        after.extend(before);
        after
    }

    fn contiguous(&mut self, n: u64, windows: &[(u64, u64)]) -> Result<Option<u64>> {
        for &(a, b) in windows {
            let mut p = a;
            while p < b {
                let Some((s, len)) = self.bits.next_free_run(p, b)? else {
                    break;
                };
                if len >= n {
                    return Ok(Some(s));
                }
                p = s.saturating_add(len);
            }
        }
        Ok(None)
    }

    /// The largest free runs in the windows (at most [`MAX_RUNS`]), and the
    /// free clusters seen.
    fn largest(&mut self, windows: &[(u64, u64)]) -> Result<(Vec<(u64, u64)>, u64)> {
        let mut heap: BinaryHeap<Reverse<(u64, u64)>> = BinaryHeap::new();
        let mut seen = 0u64;
        for &(a, b) in windows {
            let mut p = a;
            while p < b {
                let Some((s, len)) = self.bits.next_free_run(p, b)? else {
                    break;
                };
                seen = seen.saturating_add(len);
                heap.push(Reverse((len, s)));
                if heap.len() > MAX_RUNS {
                    heap.pop();
                }
                p = s.saturating_add(len);
            }
        }
        let mut runs: Vec<(u64, u64)> = heap.into_iter().map(|Reverse((l, s))| (s, l)).collect();
        runs.sort_by_key(|&(s, l)| (Reverse(l), s));
        Ok((runs, seen))
    }

    fn take(&mut self, ranges: &[(u64, u64)]) -> Result<Vec<Run>> {
        let mut out = Vec::with_capacity(ranges.len());
        let mut vcn = 0u64;
        for &(s, l) in ranges {
            let e = s.saturating_add(l);
            self.bits.set_range(s, e, true)?;
            self.taken.push((s, e));
            self.free = self.free.map(|f| f.saturating_sub(l));
            out.push(Run {
                vcn,
                len: l,
                lcn: Some(s),
            });
            vcn = vcn.saturating_add(l);
            self.hint = e;
        }
        Ok(out)
    }

    fn allocate(&mut self, n: u64, prefer_zone: bool) -> Result<Vec<Run>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        if n > self.total {
            return Err(Error::NoSpace {
                needed: n,
                free: 0,
                what: "volume full",
            });
        }
        // Passes, whole request or nothing: (1) contiguous, outside the zone
        // (or inside it for `$MFT`); (2) contiguous anywhere; (3) the largest
        // runs outside the zone; (4) the largest runs anywhere.
        let hint = self.hint;
        let passes: [(Vec<(u64, u64)>, bool); 4] = if prefer_zone {
            [
                (vec![self.zone], true),
                (self.windows(hint, false), true),
                (self.windows(hint, true), true),
                (self.windows(hint, true), false),
            ]
        } else {
            [
                (self.windows(hint, false), true),
                (self.windows(hint, true), true),
                (self.windows(hint, false), false),
                (self.windows(hint, true), false),
            ]
        };
        let mut seen_all = 0u64;
        for (windows, contiguous) in passes {
            if contiguous {
                if let Some(s) = self.contiguous(n, &windows)? {
                    return self.take(&[(s, n)]);
                }
                continue;
            }
            let (runs, seen) = self.largest(&windows)?;
            seen_all = seen_all.max(seen);
            let mut left = n;
            let mut pick = Vec::new();
            for (s, l) in runs {
                if left == 0 {
                    break;
                }
                let t = l.min(left);
                pick.push((s, t));
                left = left.saturating_sub(t);
            }
            if left == 0 {
                pick.sort_unstable();
                return self.take(&pick);
            }
        }
        let free = self.free_clusters()?;
        Err(Error::NoSpace {
            needed: n,
            free,
            what: if free >= n {
                "too fragmented"
            } else {
                "volume full"
            },
        })
    }

    /// `n` clusters as runs (VCNs from 0), or [`Error::NoSpace`] before any
    /// bit is set.
    pub fn alloc(&mut self, n: u64) -> Result<Vec<Run>> {
        self.allocate(n, false)
    }

    /// `n` clusters for `$MFT`'s growth: the MFT zone first.
    pub fn alloc_mft(&mut self, n: u64) -> Result<Vec<Run>> {
        // The next-fit place of everything else stays where it was: moved to
        // `$MFT`'s end, data would be put just past the zone, where `$MFT`
        // grows next.
        let hint = self.hint;
        let runs = self.allocate(n, true);
        self.hint = hint;
        runs
    }

    /// `n` clusters for `$MFT` in one run, the MFT zone first, or `None` when
    /// no free run is that long.
    pub fn alloc_mft_run(&mut self, n: u64) -> Result<Option<Vec<Run>>> {
        let hint = self.hint;
        for windows in [vec![self.zone], self.windows(hint, true)] {
            if let Some(s) = self.contiguous(n, &windows)? {
                let runs = self.take(&[(s, n)]);
                self.hint = hint;
                return runs.map(Some);
            }
        }
        Ok(None)
    }

    /// Withholds `runs` (the sparse ones are skipped) until
    /// [`Self::commit_frees`]. A range that is not allocated, or lies outside
    /// the volume, is an error and nothing is withheld.
    pub fn free(&mut self, runs: &[Run]) -> Result<()> {
        let mut ranges = Vec::new();
        for r in runs {
            let Some(lcn) = r.lcn else { continue };
            let end = lcn.saturating_add(r.len);
            if end > self.total || r.len == 0 {
                return Err(le::invalid(
                    STRUCTURE,
                    Location::Unspecified,
                    "freed clusters outside the volume",
                    end,
                ));
            }
            if self.bits.find(lcn, end, false)?.is_some() {
                return Err(le::invalid(
                    STRUCTURE,
                    Location::Unspecified,
                    "freed clusters that are not allocated",
                    lcn,
                ));
            }
            ranges.push((lcn, end));
        }
        self.withheld.extend(ranges);
        Ok(())
    }

    /// Clears `free` and sets `used`, `(first, count)` stretches, for a repair of the
    /// bitmap. Call it between operations only.
    pub(crate) fn mend(&mut self, free: &[(u64, u64)], used: &[(u64, u64)]) -> Result<()> {
        for &(lo, len) in free {
            self.bits.set_range(lo, lo.saturating_add(len), false)?;
        }
        for &(lo, len) in used {
            self.bits.set_range(lo, lo.saturating_add(len), true)?;
        }
        // Counted again when next asked for.
        self.free = None;
        Ok(())
    }

    /// Clears the withheld frees (design §4.3 step 4) and returns how many
    /// clusters they were. The caller writes [`Self::take_dirty`] after.
    pub fn commit_frees(&mut self) -> Result<u64> {
        let ranges = std::mem::take(&mut self.withheld);
        let mut n = 0u64;
        for (s, e) in ranges {
            self.bits.set_range(s, e, false)?;
            n = n.saturating_add(e.saturating_sub(s));
        }
        self.free = self.free.map(|f| f.saturating_add(n));
        Ok(n)
    }

    /// Frees withheld so far.
    pub fn withheld(&self) -> u64 {
        self.withheld
            .iter()
            .fold(0u64, |a, (s, e)| a.saturating_add(e.saturating_sub(*s)))
    }

    /// True when cluster `lcn` is allocated.
    pub fn is_used(&mut self, lcn: u64) -> Result<bool> {
        self.bits.get(lcn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use atlas_fs_core::io::block::MemSource;

    fn bits_of(bytes: Vec<u8>, bits: u64) -> Bits {
        Bits::new(Arc::new(MemSource::new(bytes)), bits).unwrap()
    }

    fn map(bytes: Vec<u8>, bits: u64) -> ClusterMap {
        ClusterMap::new(bits_of(bytes, bits), bits)
    }

    fn all_free(clusters: u64) -> ClusterMap {
        map(vec![0u8; clusters.div_ceil(8) as usize], clusters)
    }

    fn used(m: &mut ClusterMap) -> Vec<bool> {
        (0..m.total).map(|i| m.is_used(i).unwrap()).collect()
    }

    #[test]
    fn find_scans_words_and_stops_at_the_real_bits() {
        let mut b = bits_of(vec![0xFF; 40], 300);
        b.set_range(130, 131, false).unwrap();
        assert_eq!(b.find(0, 300, false).unwrap(), Some(130));
        assert_eq!(b.find(131, 300, false).unwrap(), None);
        assert_eq!(b.find(0, 300, true).unwrap(), Some(0));
        assert_eq!(b.find(130, 300, true).unwrap(), Some(131));
        // Past the real bits everything is used and never changes.
        assert!(b.get(300).unwrap());
        assert_eq!(b.find(299, 400, false).unwrap(), None);
        assert!(b.set_range(299, 301, false).is_err());
    }

    #[test]
    fn pieces_load_lazily_and_only_changed_ones_are_written() {
        let mut data = vec![0u8; PIECE * 3];
        data[PIECE + 5] = 0xFF;
        let mut b = bits_of(data, (PIECE as u64) * 24);
        assert_eq!(
            b.find(0, PIECE as u64 * 24, true).unwrap(),
            Some(PIECE as u64 * 8 + 40)
        );
        assert!(!b.is_dirty());
        b.set_range(PIECE as u64 * 16 + 1, PIECE as u64 * 16 + 9, true)
            .unwrap();
        let dirty = b.take_dirty();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].0, PIECE as u64 * 2);
        assert!(b.take_dirty().is_empty());
        // A range across two pieces dirties both.
        b.set_range(PIECE as u64 * 8 - 4, PIECE as u64 * 8 + 4, true)
            .unwrap();
        assert_eq!(b.take_dirty().len(), 2);
    }

    #[test]
    fn next_fit_wraps_and_prefers_one_run() {
        let mut m = all_free(64);
        m.set_hint(40);
        let r = m.alloc(10).unwrap();
        assert_eq!((r[0].lcn, r[0].len), (Some(40), 10));
        // No room after the hint any more for 20: wraps to the start.
        let r = m.alloc(20).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].lcn, Some(0));
    }

    #[test]
    fn a_full_volume_says_no_space_and_sets_nothing() {
        let mut m = map(vec![0xFF; 8], 64);
        let before = used(&mut m);
        match m.alloc(1) {
            Err(Error::NoSpace { what, free, .. }) => {
                assert_eq!(what, "volume full");
                assert_eq!(free, 0);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(before, used(&mut m));
        assert!(m.alloc(0).unwrap().is_empty());
        assert!(m.alloc(65).is_err());
    }

    #[test]
    fn one_cluster_holes_make_many_runs_up_to_the_cap() {
        // Every other cluster free: 6000 holes in 12000 clusters.
        let clusters = 12_000u64;
        let mut bytes = vec![0xAAu8; clusters.div_ceil(8) as usize];
        // 0xAA = bits 1,3,5,7 set: even clusters are free.
        let mut m = map(std::mem::take(&mut bytes), clusters);
        let r = m.alloc(3).unwrap();
        assert_eq!(r.len(), 3);
        assert!(r.iter().all(|x| x.len == 1));
        assert_eq!(r.iter().map(|x| x.len).sum::<u64>(), 3);
        // VCNs run on from 0.
        assert_eq!(r.iter().map(|x| x.vcn).collect::<Vec<_>>(), vec![0, 1, 2]);
        // One more run than the cap is "too fragmented", not "full".
        match m.alloc(MAX_RUNS as u64 + 1) {
            Err(Error::NoSpace { what, free, .. }) => {
                assert_eq!(what, "too fragmented");
                assert!(free > MAX_RUNS as u64);
            }
            other => panic!("{other:?}"),
        }
        let r = m.alloc(MAX_RUNS as u64).unwrap();
        assert_eq!(r.len(), MAX_RUNS);
    }
    #[test]
    fn the_largest_free_runs_are_used_when_nothing_is_contiguous() {
        // Free runs of 5, 3 and 4 clusters separated by used ones.
        let mut m = all_free(32);
        m.bits.set_range(0, 32, true).unwrap();
        m.bits.set_range(2, 7, false).unwrap();
        m.bits.set_range(10, 13, false).unwrap();
        m.bits.set_range(20, 24, false).unwrap();
        let r = m.alloc(9).unwrap();
        let lens: Vec<u64> = r.iter().map(|x| x.len).collect();
        assert_eq!(lens.iter().sum::<u64>(), 9);
        // 5 and 4 whole, in LCN order; the 3-run is left alone.
        assert_eq!(
            r.iter().map(|x| x.lcn).collect::<Vec<_>>(),
            vec![Some(2), Some(20)]
        );
        assert!(!m.is_used(10).unwrap());
    }

    #[test]
    fn the_mft_zone_is_kept_until_the_rest_is_full() {
        let mut m = all_free(100);
        m.set_zone(50, 20);
        let r = m.alloc(30).unwrap();
        assert!(r.iter().all(|x| {
            let l = x.lcn.unwrap();
            l + x.len <= 50 || l >= 70
        }));
        // 80 clusters outside the zone in all; 50 more do not fit there.
        let r = m.alloc(50).unwrap();
        assert!(r.iter().any(|x| {
            let l = x.lcn.unwrap();
            l < 70 && l + x.len > 50
        }));
        // `$MFT` growth takes the zone first.
        let mut m = all_free(100);
        m.set_zone(50, 20);
        let r = m.alloc_mft(8).unwrap();
        assert_eq!(r[0].lcn, Some(50));
    }

    #[test]
    fn a_cluster_freed_in_this_operation_is_not_handed_out_again() {
        let mut m = all_free(16);
        let all = m.alloc(16).unwrap();
        m.free(&all[..1]).unwrap();
        assert_eq!(m.withheld(), 16);
        assert!(m.alloc(1).is_err());
        assert!(m.is_used(0).unwrap());
        assert_eq!(m.commit_frees().unwrap(), 16);
        assert_eq!(m.alloc(4).unwrap().len(), 1);
        // A range that is not allocated cannot be freed.
        let mut m = all_free(16);
        let bad = [Run {
            vcn: 0,
            len: 2,
            lcn: Some(3),
        }];
        assert!(m.free(&bad).is_err());
        let out = [Run {
            vcn: 0,
            len: 2,
            lcn: Some(15),
        }];
        assert!(m.free(&out).is_err());
        assert_eq!(m.withheld(), 0);
    }

    #[test]
    fn rollback_gives_back_what_the_operation_took() {
        let mut m = all_free(64);
        let before = used(&mut m);
        let mark = m.mark();
        let r = m.alloc(10).unwrap();
        m.free(&r[..1]).unwrap();
        m.rollback(mark).unwrap();
        assert_eq!(before, used(&mut m));
        assert_eq!(m.withheld(), 0);
    }

    #[test]
    fn protected_ranges_and_padding_bits_stay_as_they_are() {
        // 10 real bits in two bytes; bits 10..16 are on-disk padding (set).
        let mut m = map(vec![0b0000_0000, 0b1111_1100], 10);
        m.protect(0, 1).unwrap();
        assert!(!m.bits.is_dirty());
        let r = m.alloc(9).unwrap();
        assert_eq!((r[0].lcn, r[0].len), (Some(1), 9));
        let dirty = m.take_dirty();
        assert_eq!(dirty[0].1[0], 0xFF);
        assert_eq!(dirty[0].1[1], 0b1111_1111);
        assert!(m.alloc(1).is_err());
        // Padding is never handed out, even when asked for the exact size.
        let mut m = map(vec![0xFF, 0b1111_1100], 10);
        assert!(m.alloc(3).is_err());
    }

    #[test]
    fn the_bitmap_may_not_claim_more_bits_than_it_has() {
        assert!(Bits::new(Arc::new(MemSource::new(vec![0u8; 4])), 33).is_err());
        let mut b = Bits::empty(4, 32).unwrap();
        assert!(b.grow(2, 32).is_err());
        b.grow(8, 64).unwrap();
        b.set_range(60, 64, true).unwrap();
        let d = b.take_dirty();
        assert_eq!(d[0].1.len(), 8);
        assert_eq!(d[0].1[7], 0xF0);
    }

    #[test]
    fn random_bitmaps_allocate_free_and_agree_with_a_model() {
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..60 {
            let clusters = 200 + rnd() % 3000;
            let mut bytes = vec![0u8; clusters.div_ceil(8) as usize];
            for b in bytes.iter_mut() {
                *b = if rnd() % 3 == 0 {
                    (rnd() & 0xFF) as u8
                } else {
                    0
                };
            }
            let mut m = map(bytes, clusters);
            let mut model = used(&mut m);
            for _ in 0..20 {
                let n = 1 + rnd() % 40;
                let Ok(runs) = m.alloc(n) else { continue };
                assert_eq!(runs.iter().map(|r| r.len).sum::<u64>(), n);
                for r in &runs {
                    for c in r.lcn.unwrap()..r.lcn.unwrap() + r.len {
                        assert!(!model[c as usize], "cluster {c} handed out twice");
                        model[c as usize] = true;
                    }
                }
                if rnd() % 2 == 0 {
                    m.free(&runs).unwrap();
                    m.commit_frees().unwrap();
                    for r in &runs {
                        for c in r.lcn.unwrap()..r.lcn.unwrap() + r.len {
                            model[c as usize] = false;
                        }
                    }
                }
            }
            assert_eq!(model, used(&mut m));
        }
    }

    /// Rule 5: a scan over a 32 MiB bitmap (268 million clusters) that is full
    /// except for a hole at the end. Run with `--ignored --nocapture`.
    #[test]
    #[ignore = "timing"]
    #[allow(clippy::print_stdout)]
    fn time_a_scan_over_a_big_bitmap() {
        let clusters = 32u64 * 1024 * 1024 * 8;
        let mut bytes = vec![0xFFu8; (clusters / 8) as usize];
        let end = bytes.len();
        bytes[end - 100..].fill(0);
        let mut m = map(bytes, clusters);
        let t = std::time::Instant::now();
        let r = m.alloc(600).unwrap();
        println!(
            "alloc over 32 MiB bitmap: {:?} ({:?})",
            t.elapsed(),
            r[0].lcn
        );
    }
}
