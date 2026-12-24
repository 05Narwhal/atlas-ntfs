// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Replaying a `$LogFile` Windows did not close, **in memory** (Y5 N1). Nothing is written to
//! the volume: the changed sectors live in an [`Overlay`] that reads go through.
//!
//! Redo applies every record from the client's oldest one, skipping a `FILE` record or `INDX`
//! block whose own LSN says it already has the change; then the transactions the log never
//! ended are undone, newest change first. The operations are the ones Windows 11 logged on the
//! volumes this was measured on. Anything else (an operation not listed, a target that does not
//! hold together) makes the whole replay give up with a reason: a half-replayed volume is worse
//! than the volume as it is.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::boot::Geometry;
use super::le::{u16_at, u32_at, u64_at};
use super::lfs::{Log, LogRecord, NtfsOp, RECORD_NORMAL, Unreadable};
use super::record::apply_fixups;
use atlas_fs_core::error::{Location, Result};
use atlas_fs_core::io::block::{BlockSource, check_range};

const SECTOR: u64 = 512;
/// Bounds of the changed sectors kept, per log size: a real log changes a small part of its
/// own size in sectors, a hostile one is stopped before it holds much memory.
const MIN_SECTORS: u64 = 1 << 14;
const MAX_SECTORS: u64 = 1 << 19;

/// The volume with the sectors a replay changed laid over it.
pub struct Overlay {
    base: Arc<dyn BlockSource>,
    sectors: BTreeMap<u64, Box<[u8; 512]>>,
    /// Most sectors it may hold.
    limit: usize,
}

impl Overlay {
    fn new(base: Arc<dyn BlockSource>) -> Self {
        Self {
            base,
            sectors: BTreeMap::new(),
            limit: 0,
        }
    }

    /// The number of 512-byte sectors the replay changed.
    pub fn changed_sectors(&self) -> usize {
        self.sectors.len()
    }

    fn write(&mut self, at: u64, data: &[u8]) -> Result<()> {
        check_range(at, data.len(), self.len())?;
        let mut done = 0usize;
        while done < data.len() {
            let pos = at.saturating_add(done as u64);
            let index = pos / SECTOR;
            let inside = usize::try_from(pos % SECTOR).unwrap_or(0);
            let take = 512usize
                .saturating_sub(inside)
                .min(data.len().saturating_sub(done));
            if !self.sectors.contains_key(&index) {
                let mut old = Box::new([0u8; 512]);
                let start = index.saturating_mul(SECTOR);
                let have = usize::try_from(self.base.len().saturating_sub(start))
                    .map_or(512, |n| n.min(512));
                if let Some(dst) = old.get_mut(..have) {
                    self.base.read_at(start, dst)?;
                }
                self.sectors.insert(index, old);
            }
            if let (Some(sector), Some(src)) = (
                self.sectors.get_mut(&index),
                data.get(done..done.saturating_add(take)),
            ) && let Some(dst) = sector.get_mut(inside..inside.saturating_add(take))
            {
                dst.copy_from_slice(src);
            }
            done = done.saturating_add(take);
        }
        Ok(())
    }
}

impl BlockSource for Overlay {
    fn len(&self) -> u64 {
        self.base.len()
    }

    fn sector_size(&self) -> u32 {
        self.base.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.saturating_add(buf.len() as u64);
        let (lo, hi) = (offset / SECTOR, end.saturating_sub(1) / SECTOR);
        // A range the replay holds whole needs no read of the volume.
        let held = self.sectors.range(lo..=hi).count() as u64;
        if held != hi.saturating_sub(lo).saturating_add(1) {
            self.base.read_at(offset, buf)?;
        }
        for (&index, sector) in self.sectors.range(lo..=hi) {
            let start = index.saturating_mul(SECTOR);
            let from = start.max(offset);
            let to = start.saturating_add(SECTOR).min(end);
            let (Ok(a), Ok(b), Ok(len)) = (
                usize::try_from(from.saturating_sub(offset)),
                usize::try_from(from.saturating_sub(start)),
                usize::try_from(to.saturating_sub(from)),
            ) else {
                continue;
            };
            if let (Some(dst), Some(src)) = (
                buf.get_mut(a..a.saturating_add(len)),
                sector.get(b..b.saturating_add(len)),
            ) {
                dst.copy_from_slice(src);
            }
        }
        Ok(())
    }
}

/// What a replay did.
pub struct Replayed {
    /// The volume with the changes.
    pub overlay: Overlay,
    /// Records whose change was applied.
    pub redone: usize,
    /// Changes of unfinished transactions taken back.
    pub undone: usize,
}

/// Operation codes (the published NTFS log record types).
pub(crate) mod op {
    pub const NOOP: u16 = 0x00;
    pub const COMPENSATION: u16 = 0x01;
    pub const INIT_RECORD: u16 = 0x02;
    pub const FREE_RECORD: u16 = 0x03;
    pub const WRITE_RECORD_END: u16 = 0x04;
    pub const CREATE_ATTR: u16 = 0x05;
    pub const DELETE_ATTR: u16 = 0x06;
    pub const RESIDENT_VALUE: u16 = 0x07;
    pub const NONRESIDENT_VALUE: u16 = 0x08;
    pub const MAPPING_PAIRS: u16 = 0x09;
    /// Clusters that were freed: what the log said about them earlier is not to be redone.
    pub const DELETE_DIRTY_CLUSTERS: u16 = 0x0A;
    pub const ATTR_SIZES: u16 = 0x0B;
    pub const ADD_ENTRY_ROOT: u16 = 0x0C;
    pub const DEL_ENTRY_ROOT: u16 = 0x0D;
    pub const ADD_ENTRY_BLOCK: u16 = 0x0E;
    pub const DEL_ENTRY_BLOCK: u16 = 0x0F;
    pub const WRITE_BLOCK_END: u16 = 0x10;
    pub const ENTRY_VCN_ROOT: u16 = 0x11;
    pub const ENTRY_VCN_BLOCK: u16 = 0x12;
    pub const FILE_NAME_ROOT: u16 = 0x13;
    pub const FILE_NAME_BLOCK: u16 = 0x14;
    pub const SET_BITS: u16 = 0x15;
    pub const CLEAR_BITS: u16 = 0x16;
    pub const END_TOP_LEVEL: u16 = 0x18;
    pub const PREPARE: u16 = 0x19;
    pub const COMMIT: u16 = 0x1A;
    pub const FORGET: u16 = 0x1B;
    pub const OPEN_ATTRIBUTE: u16 = 0x1C;
    pub const OPEN_TABLE_DUMP: u16 = 0x1D;
    pub const NAMES_DUMP: u16 = 0x1E;
    pub const DIRTY_PAGES_DUMP: u16 = 0x1F;
    pub const TRANSACTIONS_DUMP: u16 = 0x20;
    pub const DATA_ROOT: u16 = 0x21;
    pub const DATA_BLOCK: u16 = 0x22;
    /// Logged by Windows 11 with no data; its replay changes nothing on the disk (measured).
    pub const UNNAMED_25: u16 = 0x25;
}

/// What an operation changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Nothing,
    Record,
    IndexBlock,
    Bytes,
}

fn kind_of(code: u16) -> Option<Kind> {
    use op::*;
    Some(match code {
        NOOP
        | COMPENSATION
        | DELETE_DIRTY_CLUSTERS
        | END_TOP_LEVEL
        | PREPARE
        | COMMIT
        | FORGET
        | OPEN_ATTRIBUTE
        | OPEN_TABLE_DUMP
        | NAMES_DUMP
        | DIRTY_PAGES_DUMP
        | TRANSACTIONS_DUMP
        | UNNAMED_25 => Kind::Nothing,
        INIT_RECORD | FREE_RECORD | WRITE_RECORD_END | CREATE_ATTR | DELETE_ATTR
        | RESIDENT_VALUE | MAPPING_PAIRS | ATTR_SIZES | ADD_ENTRY_ROOT | DEL_ENTRY_ROOT
        | ENTRY_VCN_ROOT | FILE_NAME_ROOT | DATA_ROOT => Kind::Record,
        ADD_ENTRY_BLOCK | DEL_ENTRY_BLOCK | WRITE_BLOCK_END | ENTRY_VCN_BLOCK | FILE_NAME_BLOCK
        | DATA_BLOCK => Kind::IndexBlock,
        NONRESIDENT_VALUE | SET_BITS | CLEAR_BITS => Kind::Bytes,
        _ => return None,
    })
}

type Step = std::result::Result<(), Unreadable>;

/// Cluster ranges, kept merged: first cluster to one past the last.
#[derive(Default)]
struct Ranges(BTreeMap<u64, u64>);

impl Ranges {
    fn add(&mut self, first: u64, count: u64) {
        let mut start = first;
        let mut end = first.saturating_add(count);
        if let Some((&a, &b)) = self.0.range(..=start).next_back()
            && b >= start
        {
            start = a;
            end = end.max(b);
        }
        while let Some((&a, &b)) = self.0.range(start..=end).next() {
            end = end.max(b);
            self.0.remove(&a);
        }
        self.0.insert(start, end);
    }

    fn holds(&self, cluster: u64) -> bool {
        self.0
            .range(..=cluster)
            .next_back()
            .is_some_and(|(_, &end)| cluster < end)
    }
}

/// Which records change clusters that a later record says were freed. Their redo is left
/// out: the clusters may hold something else by now.
fn overtaken(records: &[(&LogRecord, NtfsOp)]) -> std::result::Result<Vec<bool>, Unreadable> {
    const BAD: Unreadable = "a list of freed clusters is truncated";
    let mut freed = Ranges::default();
    let mut out = vec![false; records.len()];
    for ((_, n), skip) in records.iter().zip(out.iter_mut()).rev() {
        if n.redo_op == op::DELETE_DIRTY_CLUSTERS {
            if !n.redo.len().is_multiple_of(16) {
                return Err(BAD);
            }
            for pair in n.redo.as_chunks::<16>().0 {
                let (Ok(first), Ok(count)) = (u64_at(pair, 0), u64_at(pair, 8)) else {
                    return Err(BAD);
                };
                freed.add(first, count);
            }
        } else {
            *skip = n.lcns.iter().any(|&c| freed.holds(c));
        }
    }
    Ok(out)
}

/// The structure an operation changes, gathered from the clusters it names.
struct Target<'a> {
    op: &'a NtfsOp,
    cluster: u64,
    clusters: u64,
}

impl Target<'_> {
    /// The volume ranges of `len` bytes starting `skip` bytes into the structure (which
    /// starts at `cluster_index` sectors into the first named cluster).
    fn ranges(
        &self,
        skip: usize,
        len: usize,
    ) -> std::result::Result<Vec<(u64, usize)>, Unreadable> {
        let mut at = u64::from(self.op.cluster_index)
            .saturating_mul(SECTOR)
            .saturating_add(skip as u64);
        let mut left = len;
        let mut out = Vec::new();
        while left > 0 {
            let which = at
                .checked_div(self.cluster)
                .and_then(|w| usize::try_from(w).ok())
                .ok_or("a target is too far")?;
            let inside = at.checked_rem(self.cluster).unwrap_or(0);
            let &lcn = self
                .op
                .lcns
                .get(which)
                .ok_or("a record names too few clusters for its target")?;
            // Cluster 0 holds the boot sector: no logged change goes there.
            if lcn == 0 || lcn >= self.clusters {
                return Err("a record names a cluster outside the volume");
            }
            let take =
                usize::try_from(self.cluster.saturating_sub(inside)).map_or(left, |n| n.min(left));
            out.push((
                lcn.saturating_mul(self.cluster).saturating_add(inside),
                take,
            ));
            at = at.saturating_add(take as u64);
            left = left.saturating_sub(take);
        }
        Ok(out)
    }

    fn read(
        &self,
        v: &Overlay,
        skip: usize,
        len: usize,
    ) -> Result<std::result::Result<Vec<u8>, Unreadable>> {
        let ranges = match self.ranges(skip, len) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let mut out = vec![0u8; len];
        let mut done = 0usize;
        for (at, n) in ranges {
            if let Some(dst) = out.get_mut(done..done.saturating_add(n)) {
                v.read_at(at, dst)?;
            }
            done = done.saturating_add(n);
        }
        Ok(Ok(out))
    }

    fn write(&self, v: &mut Overlay, skip: usize, data: &[u8]) -> Result<Step> {
        let ranges = match self.ranges(skip, data.len()) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let mut done = 0usize;
        for (at, n) in ranges {
            if let Some(src) = data.get(done..done.saturating_add(n)) {
                v.write(at, src)?;
            }
            done = done.saturating_add(n);
        }
        if v.sectors.len() > v.limit {
            return Ok(Err("the replay changes more than it can hold"));
        }
        Ok(Ok(()))
    }
}

/// Puts the update sequence protection back on a structure [`apply_fixups`] opened.
fn protect(buf: &mut [u8]) -> Step {
    const BAD: Unreadable = "a logged structure has no usable update sequence array";
    let offset = usize::from(u16_at(buf, 4).map_err(|_| BAD)?);
    let count = usize::from(u16_at(buf, 6).map_err(|_| BAD)?);
    if count != (buf.len() / 512).saturating_add(1)
        || offset < 0x28
        || offset.saturating_add(count.saturating_mul(2)) > 510
    {
        return Err(BAD);
    }
    let mut usn = u16_at(buf, offset).map_err(|_| BAD)?;
    if usn == 0 || usn == 0xFFFF {
        usn = 1;
        put(buf, offset, &usn.to_le_bytes())?;
    }
    for i in 1..count {
        let at = i.saturating_mul(512).saturating_sub(2);
        let saved = u16_at(buf, at).map_err(|_| BAD)?;
        put(
            buf,
            offset.saturating_add(i.saturating_mul(2)),
            &saved.to_le_bytes(),
        )?;
        put(buf, at, &usn.to_le_bytes())?;
    }
    Ok(())
}

fn put(buf: &mut [u8], at: usize, data: &[u8]) -> Step {
    at.checked_add(data.len())
        .and_then(|end| buf.get_mut(at..end))
        .map(|dst| dst.copy_from_slice(data))
        .ok_or("a change is outside its structure")
}

fn get16(buf: &[u8], at: usize) -> std::result::Result<usize, Unreadable> {
    u16_at(buf, at)
        .map(usize::from)
        .map_err(|_| "a change is outside its structure")
}

fn get32(buf: &[u8], at: usize) -> std::result::Result<usize, Unreadable> {
    u32_at(buf, at)
        .ok()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or("a change is outside its structure")
}

fn set32(buf: &mut [u8], at: usize, v: usize) -> Step {
    let v = u32::try_from(v).map_err(|_| "a size does not fit")?;
    put(buf, at, &v.to_le_bytes())
}

/// Replaces `buf[at..at + old]` with `new` inside the used part of a structure, moving what
/// follows. `used` is the structure's used length; the new used length is returned.
fn splice(
    buf: &mut [u8],
    used: usize,
    at: usize,
    old: usize,
    new: &[u8],
) -> std::result::Result<usize, Unreadable> {
    const BAD: Unreadable = "a change does not fit its structure";
    let tail = at.checked_add(old).filter(|&e| e <= used).ok_or(BAD)?;
    if used > buf.len() {
        return Err(BAD);
    }
    let new_used = used
        .checked_sub(old)
        .and_then(|n| n.checked_add(new.len()))
        .ok_or(BAD)?;
    if new_used > buf.len() {
        return Err(BAD);
    }
    buf.copy_within(tail..used, at.saturating_add(new.len()));
    put(buf, at, new)?;
    Ok(new_used)
}

/// The highest VCN the mapping pairs of the attribute at `attr` reach.
fn highest_vcn(buf: &[u8], attr: usize) -> std::result::Result<u64, Unreadable> {
    const BAD: Unreadable = "mapping pairs do not hold together";
    let lowest = u64_at(buf, attr.saturating_add(0x10)).map_err(|_| BAD)?;
    let mut at = attr.saturating_add(get16(buf, attr.saturating_add(0x20))?);
    let end = attr.saturating_add(get32(buf, attr.saturating_add(4))?);
    let mut total = 0u64;
    while at < end {
        let head = *buf.get(at).ok_or(BAD)?;
        if head == 0 {
            break;
        }
        let (len, off) = (usize::from(head & 15), usize::from(head >> 4));
        let mut run = 0u64;
        for i in (0..len.min(8)).rev() {
            run =
                run << 8 | u64::from(*buf.get(at.saturating_add(1).saturating_add(i)).ok_or(BAD)?);
        }
        total = total.checked_add(run).ok_or(BAD)?;
        at = at.saturating_add(1usize.saturating_add(len).saturating_add(off));
    }
    Ok(lowest.wrapping_add(total).wrapping_sub(1))
}

/// Applies operation `code` with its data to a `FILE` record (deprotected). `old` is the
/// length the data replaces.
fn on_record(buf: &mut [u8], code: u16, n: &NtfsOp, data: &[u8], old: usize) -> Step {
    use op::*;
    if code == INIT_RECORD {
        buf.fill(0);
        return put(buf, 0, data);
    }
    let used = get32(buf, 0x18)?;
    let attr = usize::from(n.record_offset);
    let at = attr
        .checked_add(usize::from(n.attribute_offset))
        .ok_or("a change is outside its structure")?;
    let new_used = match code {
        FREE_RECORD => {
            let flags = get16(buf, 0x16)? & !1;
            put(buf, 0x16, &u16::try_from(flags).unwrap_or(0).to_le_bytes())?;
            let seq = u16::try_from(get16(buf, 0x10)?).unwrap_or(0);
            let seq = seq.wrapping_add(1).max(1);
            return put(buf, 0x10, &seq.to_le_bytes());
        }
        WRITE_RECORD_END => {
            put(buf, at, data)?;
            at.saturating_add(data.len())
        }
        CREATE_ATTR => {
            let id = get16(data, 0x0E)?;
            if id >= get16(buf, 0x28)? {
                put(
                    buf,
                    0x28,
                    &u16::try_from(id.saturating_add(1))
                        .unwrap_or(0)
                        .to_le_bytes(),
                )?;
            }
            splice(buf, used, attr, 0, data)?
        }
        DELETE_ATTR => {
            let len = get32(buf, attr.saturating_add(4))?;
            splice(buf, used, attr, len, &[])?
        }
        RESIDENT_VALUE => {
            if data.len() == old {
                put(buf, at, data)?;
                return Ok(());
            }
            // The value changes length: move what follows, then fix the two lengths.
            let attr_len = get32(buf, attr.saturating_add(4))?;
            let value_at = get16(buf, attr.saturating_add(0x14))?;
            let new_value = usize::from(n.attribute_offset)
                .saturating_add(data.len())
                .checked_sub(value_at)
                .filter(|_| usize::from(n.attribute_offset) >= value_at)
                .ok_or("a value change starts before the value")?;
            let new_len = align8(value_at.saturating_add(new_value));
            let mut tail = vec![0u8; new_len.saturating_sub(usize::from(n.attribute_offset))];
            put(&mut tail, 0, data)?;
            let old_tail = attr_len
                .checked_sub(usize::from(n.attribute_offset))
                .ok_or("a value change is outside its attribute")?;
            let used = splice(buf, used, at, old_tail, &tail)?;
            set32(buf, attr.saturating_add(4), new_len)?;
            set32(buf, attr.saturating_add(0x10), new_value)?;
            used
        }
        MAPPING_PAIRS => {
            let attr_len = get32(buf, attr.saturating_add(4))?;
            let new_len = align8(usize::from(n.attribute_offset).saturating_add(data.len()));
            let mut tail = vec![0u8; new_len.saturating_sub(usize::from(n.attribute_offset))];
            put(&mut tail, 0, data)?;
            let old_tail = attr_len
                .checked_sub(usize::from(n.attribute_offset))
                .ok_or("mapping pairs start outside their attribute")?;
            let used = splice(buf, used, at, old_tail, &tail)?;
            set32(buf, attr.saturating_add(4), new_len)?;
            let high = highest_vcn(buf, attr)?;
            put(buf, attr.saturating_add(0x18), &high.to_le_bytes())?;
            used
        }
        ATTR_SIZES => {
            // Allocated, valid, file size, and the on-disk total of a compressed stream.
            let field = |i: usize| {
                data.get(i.saturating_mul(8)..i.saturating_mul(8).saturating_add(8))
                    .ok_or("new sizes are truncated")
            };
            put(buf, attr.saturating_add(0x28), field(0)?)?;
            put(buf, attr.saturating_add(0x38), field(1)?)?;
            put(buf, attr.saturating_add(0x30), field(2)?)?;
            if data.len() >= 32 && get16(buf, attr.saturating_add(0x20))? >= 0x48 {
                put(buf, attr.saturating_add(0x40), field(3)?)?;
            }
            return Ok(());
        }
        ADD_ENTRY_ROOT | DEL_ENTRY_ROOT => {
            let (delta_old, new): (usize, &[u8]) = if code == ADD_ENTRY_ROOT {
                (0, data)
            } else {
                (get16(buf, at.saturating_add(8))?, &[])
            };
            let used = splice(buf, used, at, delta_old, new)?;
            let resize = |v: usize| {
                v.saturating_add(new.len())
                    .checked_sub(delta_old)
                    .ok_or("a size is wrong")
            };
            let value = attr.saturating_add(get16(buf, attr.saturating_add(0x14))?);
            let attr_len = resize(get32(buf, attr.saturating_add(4))?)?;
            set32(buf, attr.saturating_add(4), attr_len)?;
            let value_len = resize(get32(buf, attr.saturating_add(0x10))?)?;
            set32(buf, attr.saturating_add(0x10), value_len)?;
            for field in [value.saturating_add(0x14), value.saturating_add(0x18)] {
                let v = resize(get32(buf, field)?)?;
                set32(buf, field, v)?;
            }
            used
        }
        ENTRY_VCN_ROOT => {
            let len = get16(buf, at.saturating_add(8))?;
            let vcn = at
                .saturating_add(len)
                .checked_sub(8)
                .ok_or("an index entry is too short")?;
            return put(buf, vcn, data);
        }
        FILE_NAME_ROOT => return put(buf, at.saturating_add(0x18), data),
        DATA_ROOT => {
            let value = at.saturating_add(get16(buf, at)?);
            return put(buf, value, data);
        }
        _ => return Err("an operation that does not change a file record"),
    };
    set32(buf, 0x18, new_used)
}

fn align8(n: usize) -> usize {
    n.saturating_add(7) & !7
}

/// Applies operation `code` to an `INDX` block (deprotected).
fn on_block(buf: &mut [u8], code: u16, n: &NtfsOp, data: &[u8]) -> Step {
    use op::*;
    // The index header is at 0x18; its used length counts from there.
    let used = get32(buf, 0x1C)?.saturating_add(0x18);
    let at = usize::from(n.record_offset).saturating_add(usize::from(n.attribute_offset));
    let new_used = match code {
        ADD_ENTRY_BLOCK => splice(buf, used, at, 0, data)?,
        DEL_ENTRY_BLOCK => {
            let len = get16(buf, at.saturating_add(8))?;
            splice(buf, used, at, len, &[])?
        }
        WRITE_BLOCK_END => {
            put(buf, at, data)?;
            at.saturating_add(data.len())
        }
        ENTRY_VCN_BLOCK => {
            let len = get16(buf, at.saturating_add(8))?;
            let vcn = at
                .saturating_add(len)
                .checked_sub(8)
                .ok_or("an index entry is too short")?;
            return put(buf, vcn, data);
        }
        FILE_NAME_BLOCK => return put(buf, at.saturating_add(0x18), data),
        DATA_BLOCK => {
            let value = at.saturating_add(get16(buf, at)?);
            return put(buf, value, data);
        }
        _ => return Err("an operation that does not change an index block"),
    };
    let new_used = new_used
        .checked_sub(0x18)
        .ok_or("an index block is too short")?;
    set32(buf, 0x1C, new_used)
}

struct Volume {
    overlay: Overlay,
    cluster: u64,
    clusters: u64,
    record: usize,
    block: usize,
}

impl Volume {
    /// Applies one operation. `lsn` is the record's when redoing (a structure that already
    /// has it is left alone), `None` when undoing. True when something changed.
    fn apply(
        &mut self,
        n: &NtfsOp,
        code: u16,
        data: &[u8],
        old: usize,
        lsn: Option<u64>,
    ) -> Result<std::result::Result<bool, Unreadable>> {
        let Some(kind) = kind_of(code) else {
            return Ok(Err("the log holds an operation this reader does not know"));
        };
        if kind == Kind::Nothing {
            return Ok(Ok(false));
        }
        if n.lcns.is_empty() {
            return Ok(Err("a change names no cluster"));
        }
        let target = Target {
            op: n,
            cluster: self.cluster,
            clusters: self.clusters,
        };
        macro_rules! step {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(why) => return Ok(Err(why)),
                }
            };
        }
        let at = usize::from(n.record_offset).saturating_add(usize::from(n.attribute_offset));
        if code == op::SET_BITS || code == op::CLEAR_BITS {
            let (Ok(first), Ok(count)) = (u32_at(data, 0), u32_at(data, 4)) else {
                return Ok(Err("a bitmap change is truncated"));
            };
            if count == 0 || count > 1 << 23 {
                return Ok(Err("a bitmap change covers an impossible range"));
            }
            let first = u64::from(first);
            let last = first.saturating_add(u64::from(count).saturating_sub(1));
            let byte = usize::try_from(first / 8).unwrap_or(usize::MAX);
            let len = usize::try_from((last / 8).saturating_sub(first / 8).saturating_add(1))
                .unwrap_or(usize::MAX);
            let skip = at.saturating_add(byte);
            let mut bits = step!(target.read(&self.overlay, skip, len)?);
            for bit in first..=last {
                let i = usize::try_from((bit / 8).saturating_sub(first / 8)).unwrap_or(usize::MAX);
                if let Some(b) = bits.get_mut(i) {
                    let mask = 1u8 << (bit % 8);
                    if code == op::SET_BITS {
                        *b |= mask;
                    } else {
                        *b &= !mask;
                    }
                }
            }
            step!(target.write(&mut self.overlay, skip, &bits)?);
            return Ok(Ok(true));
        }
        // A new index block is logged as a plain write of its bytes.
        let new_block = code == op::NONRESIDENT_VALUE && at == 0 && data.starts_with(b"INDX");
        if kind == Kind::Bytes && !new_block {
            // Bytes written as they are would leave a protected structure without its update
            // sequence: a whole `FILE` record, or part of one or of an index block, is not
            // something this was measured on.
            if code == op::NONRESIDENT_VALUE {
                let start = step!(target.read(&self.overlay, 0, 4)?);
                let inside = at > 0 && at < self.block && (start == b"INDX" || start == b"FILE");
                if inside || data.starts_with(b"FILE") || data.starts_with(b"INDX") {
                    return Ok(Err("a plain write changes a protected structure"));
                }
            }
            step!(target.write(&mut self.overlay, at, data)?);
            return Ok(Ok(true));
        }
        let size = if kind == Kind::Record {
            self.record
        } else {
            self.block
        };
        let magic: &[u8] = if kind == Kind::Record {
            b"FILE"
        } else {
            b"INDX"
        };
        let mut buf = step!(target.read(&self.overlay, 0, size)?);
        let whole = new_block || code == op::INIT_RECORD;
        let intact = buf.starts_with(magic)
            && apply_fixups(
                &mut buf,
                0x28,
                "NTFS logged structure",
                Location::Unspecified,
            )
            .is_ok();
        if intact {
            if let (Some(lsn), Ok(have)) = (lsn, u64_at(&buf, 8))
                && have >= lsn
            {
                return Ok(Ok(false));
            }
        } else if !whole {
            return Ok(Err("a change is to a structure that is not there"));
        }
        if new_block {
            buf.fill(0);
            step!(put(&mut buf, 0, data));
        } else if kind == Kind::Record {
            step!(on_record(&mut buf, code, n, data, old));
        } else {
            step!(on_block(&mut buf, code, n, data));
        }
        if let Some(lsn) = lsn {
            step!(put(&mut buf, 8, &lsn.to_le_bytes()));
        }
        step!(protect(&mut buf));
        step!(target.write(&mut self.overlay, 0, &buf)?);
        Ok(Ok(true))
    }
}

/// Replays `log` over `volume`.
pub fn replay(
    volume: Arc<dyn BlockSource>,
    geo: &Geometry,
    log: &Log,
) -> Result<std::result::Result<Replayed, Unreadable>> {
    let mut v = Volume {
        overlay: Overlay::new(volume),
        cluster: u64::from(geo.cluster_size),
        clusters: geo.cluster_count,
        record: usize::try_from(geo.record_size).unwrap_or(usize::MAX),
        block: usize::try_from(geo.index_block_size).unwrap_or(usize::MAX),
    };
    let limit = (log.restart.file_size / 64).clamp(MIN_SECTORS, MAX_SECTORS);
    v.overlay.limit = usize::try_from(limit).unwrap_or(0);
    if v.record > 1 << 16 || v.block > 1 << 20 {
        return Ok(Err("records or index blocks are too large to replay"));
    }
    let mut normal = Vec::new();
    for r in log.records.iter().filter(|r| r.kind == RECORD_NORMAL) {
        match r.ntfs_op() {
            Ok(n) => normal.push((r, n)),
            Err(why) => return Ok(Err(why)),
        }
    }
    let skip = match overtaken(&normal) {
        Ok(s) => s,
        Err(why) => return Ok(Err(why)),
    };
    let mut open: BTreeMap<u32, u64> = BTreeMap::new();
    let mut redone = 0;
    for ((r, n), skip) in normal.iter().zip(skip) {
        if n.redo_op == op::FORGET || n.redo_op == op::COMMIT {
            open.remove(&r.transaction);
            continue;
        }
        if r.transaction != 0 && n.undo_op != op::NOOP {
            open.insert(r.transaction, r.lsn);
        }
        if skip {
            continue;
        }
        match v.apply(n, n.redo_op, &n.redo, n.undo.len(), Some(r.lsn))? {
            Ok(true) => redone = usize::saturating_add(redone, 1),
            Ok(false) => {}
            Err(why) => return Ok(Err(why)),
        }
    }
    // Undo: follow each unfinished transaction's chain back, then apply newest first.
    let by_lsn: BTreeMap<u64, (&LogRecord, &NtfsOp)> =
        normal.iter().map(|(r, n)| (r.lsn, (*r, n))).collect();
    let mut todo = BTreeMap::new();
    for (_, mut lsn) in open {
        while lsn != 0 {
            let Some(&(r, n)) = by_lsn.get(&lsn) else {
                return Ok(Err("an unfinished transaction starts before the log does"));
            };
            if n.undo_op != op::COMPENSATION && n.undo_op != op::NOOP {
                todo.insert(lsn, n);
            }
            if r.undo_next >= lsn {
                return Ok(Err("a transaction's records do not lead back"));
            }
            lsn = r.undo_next;
        }
    }
    let mut undone = 0;
    for n in todo.values().rev() {
        match v.apply(n, n.undo_op, &n.undo, n.redo.len(), None)? {
            Ok(true) => undone = usize::saturating_add(undone, 1),
            Ok(false) => {}
            Err(why) => return Ok(Err(why)),
        }
    }
    Ok(Ok(Replayed {
        overlay: v.overlay,
        redone,
        undone,
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::*;
    use crate::{Ntfs, lfs};
    use atlas_fs_core::error::Error;
    use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
    use atlas_fs_core::io::block::{MemTarget, Slice};
    use atlas_fs_core::io::file::FileSource;

    /// The NTFS partition in the raw disk (or fixed VHD) image at `path`.
    fn partition(path: &Path) -> Option<Arc<dyn BlockSource>> {
        let file: Arc<dyn BlockSource> = Arc::new(FileSource::open(path).ok()?);
        let mut head = vec![0u8; usize::try_from(file.len().min(16 << 20)).ok()?];
        file.read_at(0, &mut head).ok()?;
        let at = (0..head.len() / 512)
            .map(|i| i * 512)
            .find(|&o| head.get(o + 3..o + 11) == Some(b"NTFS    "))?;
        let sectors = u64::from_le_bytes(head.get(at + 0x28..at + 0x30)?.try_into().ok()?);
        let slice = Slice::new(file, at as u64, (sectors + 1) * 512).ok()?;
        Some(Arc::new(slice))
    }

    /// What the crate's checker says of the volume, as it is.
    fn findings(volume: Arc<dyn BlockSource>) -> std::collections::BTreeSet<String> {
        crate::check::check(volume)
            .problems
            .into_iter()
            .map(|p| format!("{:?}: {}", p.kind, p.text))
            .collect()
    }

    /// Every path under the root with its size and contents (a folder has none); what
    /// cannot be read is its error.
    fn tree(fs: &Ntfs) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut todo = vec![(String::new(), fs.root(), 0)];
        while let Some((path, dir, depth)) = todo.pop() {
            let mut batch = DirBatch::default();
            let mut entries: Vec<(String, NodeId, NodeKind)> = Vec::new();
            let listed = fs.read_dir(dir).and_then(|mut stream| {
                loop {
                    batch.clear();
                    let progress = stream.next_batch(&mut batch, 256);
                    entries.extend(batch.iter().map(|e| (e.name.to_owned(), e.node, e.kind)));
                    if progress? == DirProgress::Done {
                        return Ok(());
                    }
                }
            });
            if let Err(e) = listed {
                out.insert(format!("{path}\\?"), format!("listing: {e}"));
            }
            for (name, node, kind) in entries {
                // A name that is listed is also found through the index.
                let found = fs.lookup(dir, &name);
                let path = format!("{path}\\{name}");
                if !matches!(found, Ok(Some(n)) if n == node) {
                    out.insert(format!("{path} (lookup)"), format!("{found:?}"));
                }
                if path.starts_with("\\System Volume Information") {
                    continue;
                }
                if kind == NodeKind::Directory {
                    out.insert(path.clone(), "folder".into());
                    if depth < 16 {
                        todo.push((path, node, depth + 1));
                    }
                    continue;
                }
                let data = fs.open(node, Stream::Data).and_then(|s| {
                    let mut buf = vec![0u8; usize::try_from(s.len()).unwrap_or(0)];
                    s.read_at(0, &mut buf)?;
                    Ok(buf)
                });
                let value = match data {
                    Ok(d) => {
                        use std::hash::{Hash, Hasher};
                        let mut h = std::collections::hash_map::DefaultHasher::new();
                        d.hash(&mut h);
                        format!("{} bytes {:016x}", d.len(), h.finish())
                    }
                    Err(e) => format!("read: {e}"),
                };
                out.insert(path, value);
            }
        }
        out
    }

    fn differences(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
        let mut out = Vec::new();
        for (path, v) in a {
            match b.get(path) {
                None => out.push(format!("extra {path} ({v})")),
                Some(w) if w != v => out.push(format!("differs {path}: {v} / {w}")),
                Some(_) => {}
            }
        }
        out.extend(
            b.keys()
                .filter(|p| !a.contains_key(*p))
                .map(|p| format!("missing {p}")),
        );
        out
    }

    /// `Y5_N1_SNAPS=<folder> cargo test --release --lib replay_measure -- --ignored --nocapture`:
    /// each `snap-*.img` replayed here against `snap-*.replayed.vhd`, which Windows replayed.
    #[test]
    #[ignore = "needs the Windows-made dirty images: set Y5_N1_SNAPS"]
    #[allow(clippy::print_stdout)]
    fn replay_measure() {
        let Ok(dir) = std::env::var("Y5_N1_SNAPS") else {
            return;
        };
        for i in 1..=12 {
            let dirty = Path::new(&dir).join(format!("snap-{i}.img"));
            let Some(raw) = partition(&dirty) else {
                continue;
            };
            println!("== snap {i}");
            let started = std::time::Instant::now();
            let before = crate::mount_raw(Arc::clone(&raw));
            let plain = started.elapsed();
            let started = std::time::Instant::now();
            let fs = crate::mount(Arc::clone(&raw));
            println!("  mount {:?}, without the log {plain:?}", started.elapsed());
            let windows_raw = partition(&dirty.with_extension("replayed.vhd"));
            let windows = windows_raw.clone().and_then(|p| crate::mount_raw(p).ok());
            let (Ok(before), Ok(fs), Some(windows), Some(windows_raw)) =
                (before, fs, windows, windows_raw)
            else {
                println!("  does not mount");
                continue;
            };
            println!("  log: {:?}", fs.log_status());
            let want = tree(&windows);
            let was = differences(&tree(&before), &want);
            let now = differences(&tree(&fs), &want);
            println!(
                "  {} entries; differences from Windows: {} unreplayed, {} replayed",
                want.len(),
                was.len(),
                now.len()
            );
            for d in now.iter().take(12) {
                println!("    {d}");
            }
            if let Ok(rs) = before.ctx().load(2).map(|n| n.data)
                && let Some(data) = rs
                && let Ok(Ok(log)) = lfs::read(&*data.source())
                && let Ok(Ok(done)) = replay(Arc::clone(&raw), before.geometry(), &log)
            {
                let sectors = done.overlay.changed_sectors();
                let ours = findings(Arc::new(done.overlay));
                let theirs = findings(Arc::clone(&windows_raw));
                println!(
                    "  {sectors} sectors changed; checker findings: {} unreplayed, {} replayed, {} Windows",
                    findings(Arc::clone(&raw)).len(),
                    ours.len(),
                    theirs.len()
                );
                for f in ours.symmetric_difference(&theirs).take(8) {
                    println!(
                        "    only {}: {f}",
                        if ours.contains(f) { "here" } else { "Windows" }
                    );
                }
            }
            // Which opcodes the log holds, to see what a snapshot exercised.
            if let Ok(Some(data)) = before.ctx().load(2).map(|n| n.data)
                && let Ok(Ok(log)) = lfs::read(&*data.source())
            {
                println!(
                    "  records {} redo ops {:?}",
                    log.records.len(),
                    log.report().redo_ops
                );
            }
        }
    }

    /// Y5 N1: a volume Windows left dirty is read through the replay and never written.
    #[test]
    #[ignore = "needs the Windows-made dirty images: set Y5_N1_SNAPS"]
    fn windows_dirty_volumes_are_refused_for_writing() {
        let Ok(dir) = std::env::var("Y5_N1_SNAPS") else {
            return;
        };
        let mut seen = 0;
        for i in 1..=12 {
            let Some(raw) = partition(&Path::new(&dir).join(format!("snap-{i}.img"))) else {
                continue;
            };
            let fs = crate::mount(Arc::clone(&raw)).unwrap();
            assert!(
                matches!(fs.log_status(), crate::LogStatus::Replayed { .. }),
                "snap {i}: {:?}",
                fs.log_status()
            );
            // health() says the same, and that the reading is through a replay.
            let health = atlas_fs_core::fs::FileSystem::health(&fs);
            let journal = atlas_fs_core::fs::FileSystem::info(&fs).journal;
            assert!(
                matches!(
                    journal,
                    Some(atlas_fs_core::fs::JournalState::ReplayedChanges { .. })
                ),
                "{journal:?}"
            );
            let flag = atlas_fs_core::fs::HealthFlag::UnreplayedJournal;
            assert!(health.flags.contains(&flag), "{health:?}");
            assert!(
                matches!(fs.check_writable(), Err(Error::ReadOnly { .. })),
                "snap {i}"
            );
            let mut bytes = vec![0u8; usize::try_from(raw.len()).unwrap()];
            raw.read_at(0, &mut bytes).unwrap();
            let target = Arc::new(MemTarget::new(bytes.clone()));
            assert!(
                matches!(
                    crate::write::engine::mount_writable(target.clone(), Default::default()),
                    Err(Error::ReadOnly { .. })
                ),
                "snap {i}"
            );
            assert!(
                target.snapshot() == bytes,
                "snap {i}: something was written"
            );
            seen += 1;
        }
        assert!(seen > 0, "no image found");
    }
}
