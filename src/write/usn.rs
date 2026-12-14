// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The change journal, `$Extend\$UsnJrnl` (design §6.7), and the quota flag
//! (§6.9).
//!
//! **What Windows writes** (measured on `usn-on.vhd` and `quota-on.vhd`,
//! design "Changes during build", N6):
//!
//! - `$Max` is 32 bytes: maximum size, allocation delta, journal id, lowest
//!   valid USN, each 8 bytes. `$J` is sparse; its data size ends at the last
//!   record and its allocation grows in whole delta steps.
//! - The records are `USN_RECORD_V2` at 8-byte alignment (header 60 bytes,
//!   name, no terminator). A record's USN is its byte offset in `$J`.
//! - The reasons are **cumulative** per file: a create that writes data is
//!   `FILE_CREATE`, then `FILE_CREATE | DATA_EXTEND`, then the same with
//!   `CLOSE`. Nothing is logged for the parent folder.
//!
//! An operation notes its events ([`Vol::usn_note`]); `prepare` turns them
//! into records appended to `$J` in the same commit ([`Vol::stage_usn`]),
//! sets each file's `$STANDARD_INFORMATION` USN, grows `$J` in delta steps
//! and trims its front (a hole, whole delta steps) when it passes the maximum
//! size plus one delta.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::data;
use super::engine::{Step, Vol};
use super::index::{Entry, IndexWriter};
use super::links;
use super::mft::append_runs;
use super::record::{Attr, Rec, Value};
use super::stream::RunsStore;
use super::stream::refuse;
use crate::attr;
use crate::le::other;
use crate::runs::Run;
use atlas_fs_core::error::{Location, Result};

const STRUCTURE: &str = "NTFS write";
/// `$J` records never straddle a page of this size (zero padding).
pub(crate) const PAGE: u64 = 4096;
/// The fixed part of `USN_RECORD_V2`.
const HEADER: usize = 60;
/// The offset of the USN in a 72-byte `$STANDARD_INFORMATION`.
const SI_USN: usize = 0x40;
/// Sparse attribute flag.
const SPARSE: u16 = 0x8000;

/// `USN_REASON_*` (Microsoft's documented values).
pub(crate) mod reason {
    pub const DATA_EXTEND: u32 = 0x2;
    pub const DATA_TRUNCATION: u32 = 0x4;
    pub const NAMED_DATA_EXTEND: u32 = 0x20;
    pub const NAMED_DATA_TRUNCATION: u32 = 0x40;
    pub const HARD_LINK_CHANGE: u32 = 0x1_0000;
    pub const OBJECT_ID_CHANGE: u32 = 0x8_0000;
    pub const REPARSE_POINT_CHANGE: u32 = 0x10_0000;
    pub const STREAM_CHANGE: u32 = 0x20_0000;
    pub const FILE_CREATE: u32 = 0x100;
    pub const FILE_DELETE: u32 = 0x200;
    pub const SECURITY_CHANGE: u32 = 0x800;
    pub const RENAME_OLD_NAME: u32 = 0x1000;
    pub const RENAME_NEW_NAME: u32 = 0x2000;
    pub const BASIC_INFO_CHANGE: u32 = 0x8000;
    pub const COMPRESSION_CHANGE: u32 = 0x2_0000;
    /// As an event's bit: the handle closes here. Its close record is written
    /// and the file's mask starts again (Windows adds a stream with one
    /// handle and writes it with another).
    pub const CLOSE: u32 = 0x8000_0000;
}

/// One thing that happened to a file in the running transaction.
pub(crate) struct Event {
    /// The record number.
    pub n: u64,
    /// The file reference (record and sequence number).
    pub file_ref: u64,
    /// The parent's file reference, as the name at this moment has it.
    pub parent: u64,
    /// The Win32 attributes (folders carry `0x10`).
    pub attrs: u32,
    /// The name at this moment.
    pub name: Vec<u16>,
    /// The bit this event adds to the file's mask.
    pub bit: u32,
}

/// The Win32 attribute bits a USN record carries for an item with the
/// standard-information attributes `si`.
pub(crate) fn win32_attrs(si: u32, is_dir: bool) -> u32 {
    (si & 0xFFFF) | if is_dir { 0x10 } else { 0 }
}

/// The journal's own numbers, read from its record.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Meta {
    pub max: u64,
    pub delta: u64,
    pub lowest: u64,
    pub end: u64,
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(<[u8; 8]>::try_from(s).ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(<[u8; 4]>::try_from(s).ok()?))
}

fn le16(b: &[u8], at: usize) -> Option<usize> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes(
        <[u8; 2]>::try_from(s).ok()?,
    )))
}

fn max_name() -> Vec<u16> {
    "$Max".encode_utf16().collect()
}

fn j_name() -> Vec<u16> {
    "$J".encode_utf16().collect()
}

fn rem(a: u64, b: u64) -> u64 {
    a.checked_rem(b).unwrap_or(0)
}

fn mul(a: u64, b: u64) -> u64 {
    a.saturating_mul(b)
}

/// Reads and validates the journal in `rec` (rule 2: every number checked).
pub(crate) fn read_meta(rec: &Rec, cs: u64) -> Result<Meta> {
    let bad = |why: &'static str| {
        refuse(format!(
            "This volume's change journal is unusual ({why}): read-only"
        ))
    };
    let Some(Value::Resident { data, .. }) = rec.find(attr::DATA, &max_name()).map(|a| &a.value)
    else {
        return Err(bad("no $Max"));
    };
    let (Some(max), Some(delta), Some(lowest)) = (le64(data, 0), le64(data, 8), le64(data, 24))
    else {
        return Err(bad("$Max is short"));
    };
    let Some(nr) = super::ops::merged(rec, attr::DATA, &j_name()) else {
        return Err(bad("$J is missing or resident"));
    };
    let nr = &nr;
    let unit_bytes = mul(data::sparse_unit(cs).0, cs);
    let covered = mul(
        nr.runs.iter().fold(0u64, |a, r| a.saturating_add(r.len)),
        cs,
    );
    let ok = nr.start_vcn == 0
        && delta != 0
        && rem(delta, PAGE) == 0
        && rem(delta, unit_bytes) == 0
        && max >= delta
        && max <= 1 << 50
        && delta <= 1 << 40
        && nr.real <= nr.allocated
        && nr.init == nr.real
        && lowest <= nr.real
        && covered == nr.allocated
        && rem(nr.allocated, cs) == 0;
    if !ok {
        return Err(bad("sizes that do not fit"));
    }
    // Holes only at the start.
    let mut seen_data = false;
    for r in &nr.runs {
        if r.lcn.is_some() {
            seen_data = true;
        } else if seen_data {
            return Err(bad("a hole after data"));
        }
    }
    Ok(Meta {
        max,
        delta,
        lowest,
        end: nr.real,
    })
}

/// The size of the record `e` makes: header and name, to 8 bytes.
fn record_len(e: &Event) -> u64 {
    let n = HEADER.saturating_add(e.name.len().saturating_mul(2));
    (n.saturating_add(7) & !7) as u64
}

/// Encodes one `USN_RECORD_V2`.
fn encode(e: &Event, usn: u64, time: u64, mask: u32) -> Vec<u8> {
    let name_len = e.name.len().saturating_mul(2);
    let len = usize::try_from(record_len(e)).unwrap_or(HEADER);
    let mut b = vec![0u8; len];
    let mut put = |at: usize, v: &[u8]| {
        if let Some(d) = at.checked_add(v.len()).and_then(|end| b.get_mut(at..end)) {
            d.copy_from_slice(v);
        }
    };
    put(0, &u32::try_from(len).unwrap_or(0).to_le_bytes());
    put(4, &2u16.to_le_bytes());
    put(8, &e.file_ref.to_le_bytes());
    put(16, &e.parent.to_le_bytes());
    put(24, &usn.to_le_bytes());
    put(32, &time.to_le_bytes());
    put(40, &mask.to_le_bytes());
    // Source info 0, security id 0.
    put(52, &e.attrs.to_le_bytes());
    put(56, &u16::try_from(name_len).unwrap_or(0).to_le_bytes());
    put(58, &u16::try_from(HEADER).unwrap_or(0).to_le_bytes());
    for (i, u) in e.name.iter().enumerate() {
        put(HEADER.saturating_add(i.saturating_mul(2)), &u.to_le_bytes());
    }
    b
}

/// Appends `e` as one record at `pos`, padding to the next page first when it
/// would straddle one. Returns the record's USN.
fn emit(e: &Event, mask: u32, time: u64, out: &mut Vec<u8>, pos: &mut u64) -> u64 {
    let len = record_len(e);
    let room = PAGE.saturating_sub(rem(*pos, PAGE));
    if len > room {
        out.resize(
            out.len().saturating_add(usize::try_from(room).unwrap_or(0)),
            0,
        );
        *pos = pos.saturating_add(room);
    }
    let usn = *pos;
    let bytes = encode(e, usn, time, mask);
    *pos = pos.saturating_add(len);
    out.extend_from_slice(&bytes);
    usn
}

impl Vol {
    /// Notes that something happened to a file; a no-op without a journal.
    pub(crate) fn usn_note(&mut self, e: Event) {
        if self.usn.is_some() {
            self.txn.usn.push(e);
        }
    }

    /// Notes an event of the loaded file `n` (its current non-DOS name).
    pub(crate) fn usn_note_file(&mut self, n: u64, bit: u32) -> Result<()> {
        if self.usn.is_none() {
            return Ok(());
        }
        let l = self.file(n)?;
        let rec = &l.rec;
        let main = links::names_of(rec)?
            .into_iter()
            .map(|(_, v)| v)
            .find(|v| v.namespace != super::dos::DOS);
        let si = super::ops::si_attributes(rec).unwrap_or(0);
        let ev = main.map(|v| Event {
            n,
            file_ref: super::record::file_ref(n, rec.seq),
            parent: v.parent,
            attrs: win32_attrs(si, rec.flags & crate::record::IS_DIR != 0),
            name: v.name,
            bit,
        });
        if let Some(ev) = ev {
            self.txn.usn.push(ev);
        }
        Ok(())
    }

    /// Turns the noted events into records appended to `$J`, in this
    /// transaction (design §6.7). Runs in `prepare`, before the files are
    /// placed, so that their `$STANDARD_INFORMATION` carries the USN.
    pub(crate) fn stage_usn(&mut self) -> Result<()> {
        let Some(jn) = self.usn else {
            return Ok(());
        };
        let events = std::mem::take(&mut self.txn.usn);
        if events.is_empty() {
            return Ok(());
        }
        let now = self.now();
        let cs = self.cs;
        let mut rec = self.file(jn)?.rec.clone();
        let meta = read_meta(&rec, cs)?;
        // Records, grouped by file in the order the files first appear.
        let mut order: Vec<u64> = Vec::new();
        let mut groups: BTreeMap<u64, Vec<&Event>> = BTreeMap::new();
        for e in &events {
            if !groups.contains_key(&e.n) {
                order.push(e.n);
            }
            groups.entry(e.n).or_default().push(e);
        }
        let start = meta.end;
        let mut pos = start;
        let mut out: Vec<u8> = Vec::new();
        let mut last_usn: BTreeMap<u64, u64> = BTreeMap::new();
        for n in order {
            let Some(list) = groups.get(&n) else { continue };
            let mut mask = 0u32;
            let mut usn = 0;
            let mut last: Option<&Event> = None;
            for (i, e) in list.iter().enumerate() {
                if e.bit == reason::CLOSE {
                    usn = emit(e, mask | reason::CLOSE, now, &mut out, &mut pos);
                    mask = 0;
                    last = None;
                    continue;
                }
                // The old name of a rename is a record of its own: the mask the
                // new name and the close carry does not include it (measured).
                let own = e.bit == reason::RENAME_OLD_NAME;
                if !own {
                    mask |= e.bit;
                }
                last = Some(*e);
                if own {
                    usn = emit(e, e.bit, now, &mut out, &mut pos);
                    last = None;
                    continue;
                }
                // Windows logs a delete as the close record alone (measured).
                if e.bit == reason::FILE_DELETE && i.saturating_add(1) == list.len() {
                    continue;
                }
                usn = emit(e, mask, now, &mut out, &mut pos);
            }
            if let Some(e) = last {
                usn = emit(e, mask | reason::CLOSE, now, &mut out, &mut pos);
            }
            last_usn.insert(n, usn);
        }
        let new_end = pos;
        let mut j = super::ops::merged(&rec, attr::DATA, &j_name())
            .ok_or_else(|| other(STRUCTURE, Location::Object(jn), "no $J"))?;
        let mut flags = rec
            .attrs
            .iter()
            .find(|a| a.ty == attr::DATA && a.name == j_name())
            .map_or(0, |a| a.flags);
        // Growth in whole delta steps.
        let mut allocated = j.allocated;
        if new_end > allocated {
            let steps = new_end.saturating_sub(allocated).div_ceil(meta.delta);
            let extra = mul(steps, meta.delta);
            let new_runs = self.clusters.alloc(extra.checked_div(cs).unwrap_or(0))?;
            append_runs(
                &mut j.runs,
                allocated.checked_div(cs).unwrap_or(0),
                &new_runs,
            );
            allocated = allocated.saturating_add(extra);
        }
        // Trimming: past max + delta the front becomes a hole.
        let mut lowest = meta.lowest;
        let mut sparse = flags & SPARSE != 0;
        if new_end > meta.max.saturating_add(meta.delta) {
            let steps = new_end
                .saturating_sub(meta.max)
                .checked_div(meta.delta)
                .unwrap_or(0);
            let target = mul(steps, meta.delta);
            let cut = mul(
                j.runs
                    .iter()
                    .take_while(|r| r.lcn.is_none())
                    .fold(0u64, |a, r| a.saturating_add(r.len)),
                cs,
            );
            if target > cut {
                let (runs, freed) = punch(
                    &j.runs,
                    cut.checked_div(cs).unwrap_or(0),
                    target.checked_div(cs).unwrap_or(0),
                );
                j.runs = runs;
                self.txn.free_runs.extend(freed);
                sparse = true;
            }
            lowest = lowest.max(target);
        }
        j.allocated = allocated;
        j.real = new_end;
        j.init = new_end;
        if sparse {
            flags |= SPARSE;
            let with_data = j
                .runs
                .iter()
                .filter(|r| r.lcn.is_some())
                .fold(0u64, |a, r| a.saturating_add(r.len));
            j.compressed = Some(mul(with_data, cs));
            j.unit_shift = data::sparse_unit(cs).1;
        }
        let runs = Arc::new(j.runs.clone());
        super::ops::set_attr(&mut rec, attr::DATA, "$J", flags, Value::NonResident(j))?;
        // $Max: the lowest valid USN moves with the trim.
        if lowest != meta.lowest {
            for a in &mut rec.attrs {
                if a.ty == attr::DATA
                    && a.name == max_name()
                    && let Value::Resident { data, .. } = &mut a.value
                    && let Some(d) = data.get_mut(24..32)
                {
                    d.copy_from_slice(&lowest.to_le_bytes());
                }
            }
        }
        self.file(jn)?.rec = rec;
        // The bytes go before the record that makes them part of the data.
        self.txn.steps.push((10, Step::Runs(runs, start, out)));
        // Each touched file carries its last USN.
        for (n, usn) in last_usn {
            if let Some(l) = self.txn.files.get_mut(&n)
                && !l.deleted
            {
                set_si_usn(&mut l.rec, usn);
            }
        }
        Ok(())
    }
}

/// Sets the USN of a 72-byte `$STANDARD_INFORMATION`.
fn set_si_usn(rec: &mut Rec, usn: u64) {
    for a in &mut rec.attrs {
        if a.ty == attr::STANDARD_INFORMATION
            && let Value::Resident { data, .. } = &mut a.value
            && let Some(d) = data.get_mut(SI_USN..SI_USN.saturating_add(8))
        {
            d.copy_from_slice(&usn.to_le_bytes());
        }
    }
}

/// Makes the clusters `[from, to)` (VCNs) a hole; returns the new runs and
/// the clusters that were freed by it.
pub(crate) fn punch(runs: &[Run], from: u64, to: u64) -> (Vec<Run>, Vec<Run>) {
    fn push(out: &mut Vec<Run>, vcn: u64, len: u64, lcn: Option<u64>) {
        if len == 0 {
            return;
        }
        if let Some(last) = out.last_mut() {
            let joins = match (last.lcn, lcn) {
                (None, None) => true,
                (Some(a), Some(b)) => a.saturating_add(last.len) == b,
                _ => false,
            };
            if joins {
                last.len = last.len.saturating_add(len);
                return;
            }
        }
        out.push(Run { vcn, len, lcn });
    }
    let mut out: Vec<Run> = Vec::new();
    let mut freed: Vec<Run> = Vec::new();
    for r in runs {
        let (a, b) = (r.vcn, r.vcn.saturating_add(r.len));
        let lo = from.clamp(a, b);
        let hi = to.clamp(a, b).max(lo);
        let at = |v: u64| r.lcn.map(|l| l.saturating_add(v.saturating_sub(a)));
        push(&mut out, a, lo.saturating_sub(a), at(a));
        if hi > lo {
            push(&mut out, lo, hi.saturating_sub(lo), None);
            if let Some(l) = at(lo) {
                freed.push(Run {
                    vcn: lo,
                    len: hi.saturating_sub(lo),
                    lcn: Some(l),
                });
            }
        }
        push(&mut out, hi, b.saturating_sub(hi), at(hi));
    }
    (out, freed)
}

// ---- the quota flag (design §6.9) ----

/// `$Quota:$Q`'s owner id of the defaults entry.
const DEFAULTS_OWNER: u32 = 1;
/// "Tracking Enabled" (Flatcap's `$Quota` page: 0x01 default limits, 0x10 tracking
/// enabled, 0x20 enforcement enabled, 0x40 tracking requested, 0x200 out of
/// date); `usn-on.vhd` has 0x01 and `quota-on.vhd` 0x71.
pub(crate) const QUOTA_TRACKING_ENABLED: u32 = 0x10;
/// Windows rebuilds the usage figures at the next mount.
pub(crate) const QUOTA_OUT_OF_DATE: u32 = 0x200;

fn q_name() -> Vec<u16> {
    "$Q".encode_utf16().collect()
}

impl Vol {
    /// Finds `$Reparse`, `$ObjId`, `$UsnJrnl` and `$Quota` in `$Extend`, and
    /// validates the last two (rule 2; the view indexes are checked as they
    /// are opened).
    /// A journal the writer cannot keep right refuses the writable mount
    /// with the reason; a quota database is only read here.
    pub(crate) fn probe_extend(&mut self, fs: &crate::Ntfs) -> Result<()> {
        for (name, n) in super::volume::extend_children(fs)? {
            if name.eq_ignore_ascii_case("$Reparse") {
                self.reparse_index = Some(n);
            } else if name.eq_ignore_ascii_case("$ObjId") {
                self.objid_index = Some(n);
            } else if name.eq_ignore_ascii_case("$UsnJrnl") {
                let l = self.load_file(n)?;
                let has_max = l.rec.find(attr::DATA, &max_name()).is_some();
                let has_j = l.rec.find(attr::DATA, &j_name()).is_some();
                if has_max || has_j {
                    read_meta(&l.rec, self.cs)?;
                    self.usn = Some(n);
                }
            } else if name.eq_ignore_ascii_case("$Quota") {
                let l = self.load_file(n)?;
                if let Some((_, _, e)) = self.quota_defaults(&l.rec, n)? {
                    let f = quota_flags(&e)?;
                    if f & QUOTA_TRACKING_ENABLED != 0 {
                        self.quota = Some(n);
                        self.quota_pending = f & QUOTA_OUT_OF_DATE == 0;
                    }
                }
            }
        }
        Ok(())
    }

    /// The `$Q` index of `$Quota` opened, with its defaults entry (owner id
    /// 1); `None` when the record has no such index or entry.
    fn quota_defaults(
        &mut self,
        rec: &Rec,
        n: u64,
    ) -> Result<Option<(QuotaIndex, Vec<u8>, Entry)>> {
        let Some(Value::Resident { data, .. }) =
            rec.find(attr::INDEX_ROOT, &q_name()).map(|a| &a.value)
        else {
            return Ok(None);
        };
        let block = u64::from(le32(data, 8).unwrap_or(0));
        if block == 0 || block > 1 << 16 || !block.is_power_of_two() {
            return Err(refuse("This volume's quota database is damaged: read-only"));
        }
        let (mut w, old) = super::ops::open_named_index(
            rec,
            n,
            self.index_source(),
            (self.cs, self.rs, block),
            self.up.clone(),
            "$Q",
        )?;
        Ok(w.get(&DEFAULTS_OWNER.to_le_bytes())?
            .map(|e| (QuotaIndex { w, block }, old, e)))
    }

    /// Sets the out-of-date flag in `$Quota` once per mount, in the first
    /// transaction (Windows then rebuilds the usage at the next mount).
    pub(crate) fn stage_quota(&mut self) -> Result<()> {
        let Some(q) = self.quota.filter(|_| self.quota_pending) else {
            return Ok(());
        };
        let rec = self.file(q)?.rec.clone();
        let Some((mut qi, old_bitmap, mut e)) = self.quota_defaults(&rec, q)? else {
            return Ok(());
        };
        let f = quota_flags(&e)? | QUOTA_OUT_OF_DATE;
        if let Some(d) = e.data.get_mut(4..8) {
            d.copy_from_slice(&f.to_le_bytes());
        }
        if !qi.w.replace(e)? {
            return Err(other(
                STRUCTURE,
                Location::Object(q),
                "quota entry vanished",
            ));
        }
        self.txn.dirs.insert(
            q,
            super::engine::DirIndex {
                w: qi.w,
                adds: true,
                removes: false,
                old_bitmap,
                name: "$Q".to_string(),
                block: qi.block,
            },
        );
        self.quota_staged = true;
        Ok(())
    }
}

/// The `$Q` index and its block size.
struct QuotaIndex {
    w: IndexWriter<RunsStore>,
    block: u64,
}

/// The flags word of a defaults entry.
fn quota_flags(e: &Entry) -> Result<u32> {
    le32(&e.data, 4).ok_or_else(|| refuse("This volume's quota database is unusual: read-only"))
}

// ---- the checker's invariants ----

/// The invariants of the journal in `rec` (a `$UsnJrnl` record): sizes that
/// fit, holes only at the start and not past the lowest valid USN, records
/// that parse as V2, never straddle a page, carry their own offset as USN and
/// have a reason. One text per problem.
pub(crate) fn check_journal(
    rec: &Rec,
    source: &dyn atlas_fs_core::io::block::BlockSource,
    cs: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    let meta = match read_meta(rec, cs) {
        Ok(m) => m,
        Err(e) => return vec![format!("the change journal: {e}")],
    };
    let Some(Attr {
        value: Value::NonResident(j),
        ..
    }) = rec
        .attrs
        .iter()
        .find(|a| a.ty == attr::DATA && a.name == j_name())
    else {
        return out;
    };
    let cut = mul(
        j.runs
            .iter()
            .take_while(|r| r.lcn.is_none())
            .fold(0u64, |a, r| a.saturating_add(r.len)),
        cs,
    );
    if cut > meta.lowest {
        out.push(format!(
            "$J has a hole up to {cut}, past the lowest valid USN {}",
            meta.lowest
        ));
    }
    // The records, page by page, from the first byte that exists.
    let mut page_at = cut.checked_div(PAGE).map_or(0, |p| mul(p, PAGE));
    let mut page = vec![0u8; 4096];
    let mut last_usn: Option<u64> = None;
    let mut pages = 0u32;
    while page_at < meta.end && pages < 1 << 20 {
        pages = pages.saturating_add(1);
        let take = meta.end.saturating_sub(page_at).min(PAGE);
        let Some(buf) = page.get_mut(..usize::try_from(take).unwrap_or(0)) else {
            break;
        };
        if let Err(e) = super::stream::read(source, &j.runs, cs, page_at, buf) {
            out.push(format!("$J cannot be read at {page_at}: {e}"));
            break;
        }
        let mut at = 0usize;
        while at < buf.len() {
            let Some(len) = le32(buf, at).and_then(|l| usize::try_from(l).ok()) else {
                break;
            };
            let here = page_at.saturating_add(at as u64);
            if len == 0 {
                // The padding runs to the end of the page.
                if buf.get(at..).is_some_and(|t| t.iter().any(|&b| b != 0)) {
                    out.push(format!("$J has bytes after a zero length at {here}"));
                }
                break;
            }
            let ok = len >= HEADER
                && len % 8 == 0
                && at.saturating_add(len) <= buf.len()
                && le16(buf, at.saturating_add(4)) == Some(2);
            if !ok {
                out.push(format!("$J record at {here} has a bad length {len}"));
                break;
            }
            let usn = le64(buf, at.saturating_add(24));
            if usn != Some(here) {
                out.push(format!("$J record at {here} says it is USN {usn:?}"));
            }
            if last_usn.is_some_and(|l| here <= l) {
                out.push(format!("$J record at {here} does not ascend"));
            }
            last_usn = Some(here);
            if le32(buf, at.saturating_add(40)) == Some(0) {
                out.push(format!("$J record at {here} has no reason"));
            }
            let name_len = le16(buf, at.saturating_add(56)).unwrap_or(usize::MAX);
            let name_off = le16(buf, at.saturating_add(58)).unwrap_or(usize::MAX);
            if name_off < HEADER || name_off.saturating_add(name_len) > len {
                out.push(format!("$J record at {here} has a name outside it"));
            }
            at = at.saturating_add(len);
        }
        page_at = page_at.saturating_add(PAGE);
    }
    out
}
