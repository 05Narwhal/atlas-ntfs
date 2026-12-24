// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! MFT records: which are free, and how `$MFT` grows (design §5.2).
//!
//! * [`RecordMap`] is `$MFT:$BITMAP`. New files get records from 24 up;
//!   records 16 to 23 are kept for `$MFT`'s own extension records. A reused
//!   record keeps its slot and gets its **sequence number + 1** (wrapping past
//!   0xFFFF to 1) **when it is handed out**: that is the one place the number
//!   goes up, so a delete never touches it. Frees are withheld until
//!   [`RecordMap::commit_frees`] (design §4.3 step 4), as for clusters.
//! * [`grow`] adds records to `$MFT` (at least 64, more for a big one): more
//!   clusters for its `$DATA` from the MFT zone first, in one run while one that
//!   long is free, the bitmap covering them, and record 0 (with its
//!   extension records in 16 to 23 when the run list no longer fits) laid out
//!   again. It changes memory only: the caller writes what [`Growth`] lists in
//!   the order of design §4.3.
//!
//! Measured on Windows-made volumes (N1, see the design's "Changes during
//! build"): the bitmap calls records 16 to 23 free, and free records are either
//! all zero (4 KiB clusters) or a valid but not-in-use record (64 KiB
//! clusters), so "free" for a slot below 24 is judged by the bitmap **and** the
//! record's own header. New records of a grown `$MFT` are written all zero.

use std::ops::Range;
use std::sync::Arc;

use super::alloc::{Bits, ClusterMap};
use super::record::{self, Attr, NonRes, Placed, Placement, Rec, Value, align8, next_sequence};
use crate::attr;
use crate::le;
use crate::runs::Run;
use crate::upcase::Upcase;
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "NTFS $MFT";

/// The first record number a new file gets.
pub const FIRST_FILE: u64 = 24;
/// The records kept for `$MFT`'s own extension records.
pub const EXTENSION_SLOTS: Range<u64> = 16..24;
/// The fewest records a growth adds; every growth adds a multiple of it.
pub const GROW_RECORDS: u64 = 64;
/// The most bytes of records one growth adds.
const GROW_MAX_BYTES: u64 = 32 << 20;

/// How many records to add to an `$MFT` of `records`, on a volume with
/// `free_bytes` free: a sixteenth of what it has, so that the number of its
/// runs grows slowly (a fixed 64 filled the extension records at a few
/// hundred thousand files), but no more than a sixteenth of the free space.
pub(crate) fn growth_size(records: u64, record_size: u64, free_bytes: u64) -> u64 {
    let most = (free_bytes / 16)
        .min(GROW_MAX_BYTES)
        .checked_div(record_size)
        .unwrap_or(0);
    whole_growths((records / 16).min(most))
}

/// `records` rounded down to a multiple of [`GROW_RECORDS`], at least one.
fn whole_growths(records: u64) -> u64 {
    (records / GROW_RECORDS)
        .saturating_mul(GROW_RECORDS)
        .max(GROW_RECORDS)
}

/// A savepoint of a [`RecordMap`].
#[derive(Debug, Clone, Copy)]
pub struct Mark {
    taken: usize,
    withheld: usize,
}

/// `$MFT:$BITMAP`.
pub struct RecordMap {
    bits: Bits,
    records: u64,
    hint: u64,
    taken: Vec<u64>,
    withheld: Vec<u64>,
}

impl RecordMap {
    /// The map of a `$MFT` of `records` records, from the bitmap in `source`.
    /// Only `records` bits count, however many bytes the bitmap has (Windows'
    /// holds more than it needs); the bytes beyond are kept as they are.
    pub fn new(source: Arc<dyn BlockSource>, records: u64) -> Result<Self> {
        Ok(Self {
            bits: Bits::new(source, records)?,
            records,
            hint: FIRST_FILE,
            taken: Vec::new(),
            withheld: Vec::new(),
        })
    }

    /// Records `$MFT` holds.
    pub fn records(&self) -> u64 {
        self.records
    }

    /// True when a record from 24 up is free.
    pub fn has_free(&mut self) -> Result<bool> {
        Ok(self.bits.find(FIRST_FILE, self.records, false)?.is_some())
    }

    /// True when at least `k` records from 24 up are free.
    pub fn has_free_n(&mut self, k: u64) -> Result<bool> {
        let from = self.hint.clamp(FIRST_FILE, self.records.max(FIRST_FILE));
        let mut at = from;
        let mut found = 0u64;
        while found < k {
            match self.bits.find(at, self.records, false)? {
                Some(i) => {
                    found = found.saturating_add(1);
                    at = i.saturating_add(1);
                }
                None => break,
            }
        }
        let mut at = FIRST_FILE;
        while found < k && at < from {
            match self.bits.find(at, from, false)? {
                Some(i) => {
                    found = found.saturating_add(1);
                    at = i.saturating_add(1);
                }
                None => break,
            }
        }
        Ok(found >= k)
    }

    fn take(&mut self, n: u64, seq_of: &mut dyn FnMut(u64) -> Result<u16>) -> Result<(u64, u16)> {
        let seq = next_sequence(seq_of(n)?);
        self.bits.set_range(n, n.saturating_add(1), true)?;
        self.taken.push(n);
        Ok((n, seq))
    }

    /// The next free record from 24 up with its new sequence number, next-fit
    /// from the last one handed out. `seq_of(n)` reads the sequence number in
    /// the record's old header (0 when it has none). [`Error::NoSpace`] with
    /// "no free records" when there is none: grow `$MFT` and try again.
    pub fn alloc(&mut self, seq_of: &mut dyn FnMut(u64) -> Result<u16>) -> Result<(u64, u16)> {
        let from = self.hint.clamp(FIRST_FILE, self.records.max(FIRST_FILE));
        let found = match self.bits.find(from, self.records, false)? {
            Some(n) => Some(n),
            None => self.bits.find(FIRST_FILE, from, false)?,
        };
        let Some(n) = found else {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "no free records",
            });
        };
        let r = self.take(n, seq_of)?;
        self.hint = n.saturating_add(1);
        Ok(r)
    }

    /// A slot from 16 to 23 for an extension record of `$MFT`. `header(n)`
    /// gives `(in use, sequence number)` from the record's own header: a slot
    /// is free when the bitmap and the header both say so.
    pub fn alloc_low(
        &mut self,
        header: &mut dyn FnMut(u64) -> Result<(bool, u16)>,
    ) -> Result<(u64, u16)> {
        for n in EXTENSION_SLOTS {
            if self.bits.get(n)? {
                continue;
            }
            let (in_use, old) = header(n)?;
            if in_use {
                continue;
            }
            let mut seq_of = |_n: u64| Ok(old);
            return self.take(n, &mut seq_of);
        }
        Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "MFT full",
        })
    }

    /// Withholds record `n` until [`Self::commit_frees`]. System records
    /// (below 16) and records that are not allocated cannot be freed.
    pub fn free(&mut self, n: u64) -> Result<()> {
        if n < EXTENSION_SLOTS.start || n >= self.records || !self.bits.get(n)? {
            return Err(le::invalid(
                STRUCTURE,
                Location::Object(n),
                "freed record that is not allocated",
                n,
            ));
        }
        self.withheld.push(n);
        Ok(())
    }

    /// Marks `free` records free and `used` ones in use, for a repair of the bitmap. Call
    /// it between operations only.
    pub(crate) fn mend(&mut self, free: &[u64], used: &[u64]) -> Result<()> {
        for &n in free {
            self.bits.set_range(n, n.saturating_add(1), false)?;
            self.hint = self.hint.min(n.max(FIRST_FILE));
        }
        for &n in used {
            self.bits.set_range(n, n.saturating_add(1), true)?;
        }
        Ok(())
    }

    /// Clears the withheld frees; returns how many.
    pub fn commit_frees(&mut self) -> Result<usize> {
        let list = std::mem::take(&mut self.withheld);
        for n in &list {
            self.bits.set_range(*n, n.saturating_add(1), false)?;
        }
        Ok(list.len())
    }

    /// The savepoint of the operation's current state.
    pub fn mark(&self) -> Mark {
        Mark {
            taken: self.taken.len(),
            withheld: self.withheld.len(),
        }
    }

    /// Gives back every record taken and drops every free since `mark`.
    pub fn rollback(&mut self, mark: Mark) -> Result<()> {
        while self.taken.len() > mark.taken {
            if let Some(n) = self.taken.pop() {
                self.bits.set_range(n, n.saturating_add(1), false)?;
                self.hint = self.hint.min(n);
            }
        }
        self.withheld.truncate(mark.withheld);
        Ok(())
    }

    /// Forgets the operation's allocations (they were committed).
    pub fn finish(&mut self) {
        self.taken.clear();
    }

    /// The pieces to write (design §4.3 step 2 and 4), as `(byte offset in
    /// the bitmap, bytes)`.
    pub fn take_dirty(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.bits.take_dirty()
    }

    /// True when record `n` is allocated.
    pub fn is_used(&mut self, n: u64) -> Result<bool> {
        self.bits.get(n)
    }
}

/// What a growth of `$MFT` changed; the caller writes it (design §4.3).
#[derive(Debug)]
pub struct Growth {
    /// Record 0 and its extension records, laid out again. Write the
    /// extension records first, then record 0 and its mirror.
    pub placed: Placed,
    /// The numbers of the records added: write them as zeros.
    pub new_records: Range<u64>,
    /// The clusters `$MFT:$BITMAP` now occupies, when they changed.
    pub bitmap_runs: Option<Vec<Run>>,
    /// The whole bitmap to write after a growth, as `(offset, bytes)`.
    pub bitmap_write: Vec<(u64, Vec<u8>)>,
}

/// What [`grow`] needs to know of the volume.
pub struct GrowParams<'a> {
    /// Bytes per record.
    pub record_size: usize,
    /// Bytes per cluster.
    pub cluster_size: u64,
    /// `$UpCase`.
    pub upcase: &'a Upcase,
    /// The extension records record 0 has now, `(number, sequence)`.
    pub reuse: Vec<(u64, u16)>,
    /// Records to add, a multiple of [`GROW_RECORDS`] ([`growth_size`]); fewer
    /// are added when no free run is long enough for them.
    pub add: u64,
}

fn unnamed(a: &Attr, ty: u32) -> bool {
    a.ty == ty && a.name.is_empty()
}

fn clusters_of(runs: &[Run]) -> u64 {
    runs.iter().fold(0u64, |a, r| a.saturating_add(r.len))
}

/// Appends `new` (cluster runs, VCNs from 0) to `runs`, which end at VCN
/// `end`, merging with the last run when the clusters are adjacent.
pub(crate) fn append_runs(runs: &mut Vec<Run>, end: u64, new: &[Run]) {
    let mut vcn = end;
    for r in new {
        if let (Some(last), Some(lcn)) = (runs.last_mut(), r.lcn)
            && last.lcn.is_some_and(|l| l.saturating_add(last.len) == lcn)
        {
            last.len = last.len.saturating_add(r.len);
            vcn = vcn.saturating_add(r.len);
            continue;
        }
        runs.push(Run {
            vcn,
            len: r.len,
            lcn: r.lcn,
        });
        vcn = vcn.saturating_add(r.len);
    }
}

/// Grows `$MFT` by [`GrowParams::add`] records. `rec0` is record 0 with its
/// extension records' attributes merged in ([`record::flatten`]); `header(n)`
/// reads `(in use, sequence number)` from record `n`'s header for the
/// extension slots. On an error nothing stays allocated.
pub fn grow(
    rec0: Rec,
    params: GrowParams<'_>,
    clusters: &mut ClusterMap,
    records: &mut RecordMap,
    header: &mut dyn FnMut(u64) -> Result<(bool, u16)>,
) -> Result<Growth> {
    let (mark_c, mark_r) = (clusters.mark(), records.mark());
    let out = grow_inner(rec0, params, clusters, records, header);
    if out.is_err() {
        // Rolling back cannot fail on bits that were just set.
        let _ = clusters.rollback(mark_c);
        let _ = records.rollback(mark_r);
    }
    out
}

fn grow_inner(
    mut rec0: Rec,
    params: GrowParams<'_>,
    clusters: &mut ClusterMap,
    records: &mut RecordMap,
    header: &mut dyn FnMut(u64) -> Result<(bool, u16)>,
) -> Result<Growth> {
    let cs = params.cluster_size.max(1);
    let rs = params.record_size as u64;
    let bad = |what: &'static str, v: u64| le::invalid(STRUCTURE, Location::Object(0), what, v);
    // The `$DATA` extents, in VCN order.
    let mut data: Vec<usize> = (0..rec0.attrs.len())
        .filter(|&i| {
            rec0.attrs
                .get(i)
                .is_some_and(|a| unnamed(a, attr::DATA) && matches!(a.value, Value::NonResident(_)))
        })
        .collect();
    data.sort_by_key(|&i| match rec0.attrs.get(i).map(|a| &a.value) {
        Some(Value::NonResident(n)) => n.start_vcn,
        _ => u64::MAX,
    });
    let (Some(&first_i), Some(&last_i)) = (data.first(), data.last()) else {
        return Err(bad("$MFT has no non-resident $DATA", 0));
    };
    let (old_real, old_alloc) = match rec0.attrs.get(first_i).map(|a| &a.value) {
        Some(Value::NonResident(n)) if n.start_vcn == 0 => (n.real, n.allocated),
        _ => return Err(bad("$MFT's first extent is missing", 0)),
    };
    let have: u64 = data
        .iter()
        .filter_map(|&i| match rec0.attrs.get(i).map(|a| &a.value) {
            Some(Value::NonResident(n)) => Some(clusters_of(&n.runs)),
            _ => None,
        })
        .fold(0u64, u64::saturating_add);
    if !old_real.is_multiple_of(rs)
        || old_alloc != have.saturating_mul(cs)
        || old_real.checked_div(rs).unwrap_or(0) != records.records()
    {
        return Err(bad(
            "$MFT size disagrees with its runs or its bitmap",
            old_real,
        ));
    }
    let old_records = records.records();
    // 1. More clusters for `$DATA`, from the MFT zone first. A long run or a
    //    shorter growth: pieces are what fills record 0.
    let mut add = params.add.max(GROW_RECORDS);
    let (new_records, need, runs) = loop {
        let new_records = old_records.saturating_add(add);
        let need = new_records.saturating_mul(rs).div_ceil(cs);
        let extra = need.saturating_sub(have);
        if extra == 0 || add <= GROW_RECORDS {
            break (new_records, need, clusters.alloc_mft(extra)?);
        }
        if let Some(runs) = clusters.alloc_mft_run(extra)? {
            break (new_records, need, runs);
        }
        add = whole_growths(add / 2);
    };
    let new_real = new_records.saturating_mul(rs);
    if !runs.is_empty()
        && let Some(Attr {
            value: Value::NonResident(n),
            ..
        }) = rec0.attrs.get_mut(last_i)
    {
        let end = n.start_vcn.saturating_add(clusters_of(&n.runs));
        append_runs(&mut n.runs, end, &runs);
    }
    if let Some(Attr {
        value: Value::NonResident(n),
        ..
    }) = rec0.attrs.get_mut(first_i)
    {
        n.allocated = need.saturating_mul(cs).max(n.allocated);
        n.real = new_real;
        n.init = new_real;
    }
    // 2. The bitmap covers the new records.
    let need_bytes = align8(usize::try_from(new_records.div_ceil(8)).unwrap_or(usize::MAX)) as u64;
    let now_bytes = records.bits.bytes();
    let new_bytes = need_bytes.max(now_bytes);
    let mut bitmap_runs = None;
    let mut rewrite = false;
    if let Some(i) =
        (0..rec0.attrs.len()).find(|&i| rec0.attrs.get(i).is_some_and(|a| unnamed(a, attr::BITMAP)))
    {
        let id = rec0.attrs.get(i).map_or(0, |a| a.id);
        let resident = matches!(
            rec0.attrs.get(i).map(|a| &a.value),
            Some(Value::Resident { .. })
        );
        if resident {
            // Windows keeps it non-resident; so do we once it grows.
            let runs = clusters.alloc(new_bytes.div_ceil(cs).max(1))?;
            let allocated = clusters_of(&runs).saturating_mul(cs);
            if let Some(a) = rec0.attrs.get_mut(i) {
                *a = Attr {
                    ty: attr::BITMAP,
                    name: Vec::new(),
                    flags: 0,
                    id,
                    value: Value::NonResident(NonRes::new(
                        runs.clone(),
                        allocated,
                        new_bytes,
                        new_bytes,
                    )),
                };
            }
            bitmap_runs = Some(runs);
            rewrite = true;
        } else if let Some(Attr {
            value: Value::NonResident(n),
            ..
        }) = rec0.attrs.get_mut(i)
            && new_bytes > n.real
        {
            {
                if new_bytes > n.allocated {
                    let more = new_bytes.saturating_sub(n.allocated).div_ceil(cs);
                    let runs = clusters.alloc(more)?;
                    let end = n.start_vcn.saturating_add(clusters_of(&n.runs));
                    append_runs(&mut n.runs, end, &runs);
                    n.allocated = n.allocated.saturating_add(more.saturating_mul(cs));
                    bitmap_runs = Some(n.runs.clone());
                }
                n.real = new_bytes;
                n.init = new_bytes;
                rewrite = true;
            }
        }
    } else {
        return Err(bad("$MFT has no $BITMAP", 0));
    }
    // 3. Record 0 laid out again, the extension records from 16 to 23.
    let size = params.record_size;
    let mut ext_header = |n: u64| header(n);
    let mut alloc_record = || records_alloc_low(&mut *records, &mut ext_header);
    let mut alloc_clusters = |n: u64| clusters.alloc(n);
    let mut ctx = Placement {
        record_size: size,
        cluster_size: cs,
        upcase: params.upcase,
        reuse: params.reuse,
        pin_first_extent: Some(attr::DATA),
        alloc_record: &mut alloc_record,
        alloc_clusters: &mut alloc_clusters,
    };
    let placed = record::place(rec0, &mut ctx)?;
    // The reader finds extension records through the VCN 0 extent only: every
    // one of them must lie inside it.
    let covered = placed
        .records
        .first()
        .and_then(|b| {
            b.attrs.iter().find_map(|a| match &a.value {
                Value::NonResident(n)
                    if a.ty == attr::DATA && a.name.is_empty() && n.start_vcn == 0 =>
                {
                    Some(clusters_of(&n.runs).saturating_mul(cs))
                }
                _ => None,
            })
        })
        .unwrap_or(0);
    if placed
        .records
        .iter()
        .skip(1)
        .any(|r| r.number.saturating_add(1).saturating_mul(rs) > covered)
    {
        return Err(Error::NoSpace {
            needed: 1,
            free: 0,
            what: "MFT full",
        });
    }
    // 4. Memory: the bitmap now spans the new records.
    records.bits.grow(new_bytes, new_records)?;
    // Whatever bytes sat past the old count, the new records are free.
    records.bits.set_range(old_records, new_records, false)?;
    records.records = new_records;
    let bitmap_write = if rewrite {
        records.bits.mark_all_dirty()?;
        records.bits.take_dirty()
    } else {
        Vec::new()
    };
    Ok(Growth {
        placed,
        new_records: old_records..new_records,
        bitmap_runs,
        bitmap_write,
    })
}

fn records_alloc_low(
    records: &mut RecordMap,
    header: &mut dyn FnMut(u64) -> Result<(bool, u16)>,
) -> Result<(u64, u16)> {
    records.alloc_low(header)
}
