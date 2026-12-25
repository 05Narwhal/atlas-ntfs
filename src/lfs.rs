// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `$LogFile` read side: the log service's pages and records, and what the NTFS client
//! logged. Nothing here writes. Every number comes from the disk and is checked before use; a
//! page or record that does not hold together makes the whole log "not readable" with a reason,
//! never a panic and never a guess (a half-replayed volume is worse than a refused one).
//!
//! Layout (from the published NTFS documentation, then measured on logs Windows made):
//! two restart pages (`RSTR`) then record pages (`RCRD`) in a ring. An LSN is a sequence number
//! in the high bits and, in the low bits, the byte offset of the record header divided by 8: so
//! a record is found directly from its LSN. The newest record is the one with the highest
//! `last_lsn` of any page; every record links to the previous one by `client_previous_lsn`.

use std::collections::BTreeMap;

use super::le::{u16_at, u32_at, u64_at};
use super::record::apply_fixups;
use atlas_fs_core::error::{Location, Result};
use atlas_fs_core::io::block::BlockSource;

const STRUCTURE: &str = "NTFS $LogFile";

/// Most records one log is followed for (a 64 MiB log holds well under a million).
const MAX_RECORDS: usize = 1 << 22;
/// Most pages one record may span.
const MAX_SPAN_PAGES: usize = 64;
/// Most client data one record carries.
const MAX_RECORD_DATA: usize = 1 << 20;
/// Largest log file read (bytes).
const MAX_LOG: u64 = 1 << 31;
/// A record header, and the page header the data starts after.
const RECORD_HEADER: usize = 0x30;
const PAGE_HEADER: usize = 0x40;
/// The NTFS client's log record header, before the LCN list.
const OP_HEADER: usize = 0x20;

/// `record_type` of a normal log record.
pub const RECORD_NORMAL: u32 = 1;
/// `record_type` of a client restart record (the NTFS client's checkpoint).
pub const RECORD_CLIENT_RESTART: u32 = 2;

/// One log service record: the header and the client data that follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    /// This record's LSN.
    pub lsn: u64,
    /// The LSN of the client's previous record (0 for the first).
    pub prev: u64,
    /// The LSN the undo pass continues at.
    pub undo_next: u64,
    /// The client's `(sequence number, index)`.
    pub client: (u16, u16),
    /// [`RECORD_NORMAL`] or [`RECORD_CLIENT_RESTART`].
    pub kind: u32,
    /// The transaction (0 for a record outside one).
    pub transaction: u32,
    /// The record flags (bit 0: the record spans pages).
    pub flags: u16,
    /// The client data.
    pub data: Vec<u8>,
}

/// What the NTFS client logged in one record, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsOp {
    /// The operation that redoes the change.
    pub redo_op: u16,
    /// The operation that takes it back.
    pub undo_op: u16,
    /// The data of the redo operation.
    pub redo: Vec<u8>,
    /// The data of the undo operation.
    pub undo: Vec<u8>,
    /// The index into the open attribute table of the attribute this changes.
    pub target_attribute: u16,
    /// Where the attribute starts in its MFT record, or the entry in its index block.
    pub record_offset: u16,
    /// The offset of the change inside that attribute or entry.
    pub attribute_offset: u16,
    /// The 512-byte piece of the cluster where the target starts.
    pub cluster_index: u16,
    /// The virtual cluster of the target inside its attribute.
    pub target_vcn: u64,
    /// The clusters on disk that hold the target.
    pub lcns: Vec<u64>,
}

impl LogRecord {
    /// Decodes the client data of a normal record as an NTFS operation.
    pub fn ntfs_op(&self) -> std::result::Result<NtfsOp, &'static str> {
        let d = &self.data;
        let g16 = |o: usize| u16_at(d, o).map_err(|_| "operation record is truncated");
        let redo_len = usize::from(g16(6)?);
        let undo_len = usize::from(g16(0xA)?);
        let redo_at = usize::from(g16(4)?);
        let undo_at = usize::from(g16(8)?);
        let count = usize::from(g16(0xE)?);
        // Windows leaves out data that is all zero: the record ends where it would start.
        let slice = |at: usize, len: usize| {
            if len > 0 && at >= d.len() && len <= MAX_RECORD_DATA {
                return Ok(vec![0; len]);
            }
            let end = at.checked_add(len).ok_or("operation data overflows")?;
            d.get(at..end)
                .map(<[u8]>::to_vec)
                .ok_or("operation data is outside the record")
        };
        if count > 64 {
            return Err("operation names too many clusters");
        }
        let mut lcns = Vec::with_capacity(count);
        for i in 0..count {
            let o = OP_HEADER.saturating_add(i.saturating_mul(8));
            lcns.push(u64_at(d, o).map_err(|_| "operation cluster list is truncated")?);
        }
        Ok(NtfsOp {
            redo_op: g16(0)?,
            undo_op: g16(2)?,
            redo: slice(redo_at, redo_len)?,
            undo: slice(undo_at, undo_len)?,
            target_attribute: g16(0xC)?,
            record_offset: g16(0x10)?,
            attribute_offset: g16(0x12)?,
            cluster_index: g16(0x14)?,
            target_vcn: u64_at(d, 0x18).map_err(|_| "operation record is truncated")?,
            lcns,
        })
    }
}

/// The log's geometry and its one client, from the newer restart page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restart {
    /// `(major, minor)`: 1.1 or 2.0.
    pub version: (u16, u16),
    /// Bytes per restart page.
    pub system_page: u32,
    /// Bytes per record page.
    pub log_page: u32,
    /// Bits of an LSN that hold its sequence number.
    pub seq_bits: u32,
    /// The size of the log, in bytes.
    pub file_size: u64,
    /// The log's current LSN.
    pub current_lsn: u64,
    /// The restart area's flags.
    pub flags: u16,
    /// `(oldest_lsn, client_restart_lsn)` of the client in use.
    pub client: Option<(u64, u64)>,
}

/// A log that was read: the geometry and the records from the checkpoint to the end, oldest
/// first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    /// The log's geometry and client, from the newer restart page.
    pub restart: Restart,
    /// The records, oldest first.
    pub records: Vec<LogRecord>,
}

/// Why a log could not be read. The text is shown to the user.
pub type Unreadable = &'static str;

/// A summary of a readable log: what a replay would have to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// How many records the log holds.
    pub records: usize,
    /// Records per `redo_op` code.
    pub redo_ops: BTreeMap<u16, usize>,
    /// Records per `undo_op` code.
    pub undo_ops: BTreeMap<u16, usize>,
    /// How many transactions the records belong to.
    pub transactions: usize,
}

impl Log {
    /// Counts the operations the records carry.
    pub fn report(&self) -> Report {
        let mut r = Report {
            records: self.records.len(),
            ..Report::default()
        };
        let mut txns = std::collections::BTreeSet::new();
        for rec in &self.records {
            if rec.kind != RECORD_NORMAL {
                continue;
            }
            txns.insert(rec.transaction);
            if let Ok(op) = rec.ntfs_op() {
                let count = r.redo_ops.entry(op.redo_op).or_default();
                *count = count.saturating_add(1);
                let count = r.undo_ops.entry(op.undo_op).or_default();
                *count = count.saturating_add(1);
            }
        }
        r.transactions = txns.len();
        r
    }
}

/// Reads the newer valid restart page.
fn read_restart(log: &dyn BlockSource) -> Result<std::result::Result<Restart, Unreadable>> {
    let len = log.len();
    if !(0x4000..=MAX_LOG).contains(&len) {
        return Ok(Err("log file has an unusable size"));
    }
    let mut head = [0u8; 0x20];
    log.read_at(0, &mut head)?;
    let sps = u32_at(&head, 0x10)?;
    if !sps.is_power_of_two() || !(4096..=65536).contains(&sps) {
        return Ok(Err("restart page has no valid page size"));
    }
    let mut best: Option<(u64, Restart)> = None;
    let mut why = "both restart pages are damaged";
    for i in 0..2u64 {
        let mut page = vec![0u8; usize::try_from(sps).unwrap_or(4096)];
        log.read_at(u64::from(sps).saturating_mul(i), &mut page)?;
        match parse_restart(&mut page, sps, len) {
            Ok(r) => {
                if best.as_ref().is_none_or(|(lsn, _)| r.current_lsn > *lsn) {
                    best = Some((r.current_lsn, r));
                }
            }
            Err(reason) => why = reason,
        }
    }
    Ok(best.map(|(_, r)| r).ok_or(why))
}

fn parse_restart(page: &mut [u8], sps: u32, len: u64) -> std::result::Result<Restart, Unreadable> {
    if page.get(..4) != Some(b"RSTR") && page.get(..4) != Some(b"CHKD") {
        return Err("restart page has no RSTR or CHKD signature");
    }
    apply_fixups(page, 0x1E, STRUCTURE, Location::Byte(0))
        .map_err(|_| "restart page fails its update sequence check")?;
    let t = |_| "restart page is truncated";
    if u32_at(page, 0x10).map_err(t)? != sps {
        return Err("restart pages disagree on the system page size");
    }
    let log_page = u32_at(page, 0x14).map_err(t)?;
    if !log_page.is_power_of_two() || !(4096..=65536).contains(&log_page) {
        return Err("log page size is not usable");
    }
    let at = usize::from(u16_at(page, 0x18).map_err(t)?);
    if at < 0x1E || at.checked_add(0x28).is_none_or(|e| e > page.len()) {
        return Err("restart area is outside the page");
    }
    let f = |o: usize| at.saturating_add(o);
    let seq_bits = u32_at(page, f(0x10)).map_err(t)?;
    if !(8..=48).contains(&seq_bits) {
        return Err("log sequence number size is not usable");
    }
    let file_size = u64_at(page, f(0x18)).map_err(t)?;
    if file_size > len || file_size < u64::from(sps).saturating_mul(2) {
        return Err("restart area's log size disagrees with the file");
    }
    let clients = usize::from(u16_at(page, f(8)).map_err(t)?);
    let in_use = u16_at(page, f(0xC)).map_err(t)?;
    let array = at.saturating_add(usize::from(u16_at(page, f(0x16)).map_err(t)?));
    let client = if in_use == 0xFFFF {
        None
    } else {
        let idx = usize::from(in_use);
        if idx >= clients || clients > 64 {
            return Err("restart area names a client outside its array");
        }
        let c = array.saturating_add(idx.saturating_mul(0xA0));
        Some((
            u64_at(page, c).map_err(|_| "client record is outside the page")?,
            u64_at(page, c.saturating_add(8)).map_err(|_| "client record is outside the page")?,
        ))
    };
    Ok(Restart {
        version: (
            u16_at(page, 0x1C).map_err(t)?,
            u16_at(page, 0x1A).map_err(t)?,
        ),
        system_page: sps,
        log_page,
        seq_bits,
        file_size,
        current_lsn: u64_at(page, at).map_err(t)?,
        flags: u16_at(page, f(0xE)).map_err(t)?,
        client,
    })
}

impl Restart {
    /// The byte offset of the record header an LSN names, or `None` outside the log.
    pub fn offset_of(&self, lsn: u64) -> Option<u64> {
        let bits = self.seq_bits;
        let off = lsn.checked_shl(bits)?.checked_shr(bits.checked_sub(3)?)?;
        (off >= u64::from(self.system_page).saturating_mul(2) && off < self.file_size)
            .then_some(off)
    }
}

/// Ring pages start after the two restart pages and the tail copies: 32 of them in a version
/// 2.0 log (measured on logs Windows 11 left dirty). A version 1.1 log is not replayed:
/// no dirty one has been measured.
const TAIL_PAGES_2_0: usize = 32;
/// Largest log read into memory for a replay (NTFS logs are 2 to 64 MiB).
const MAX_REPLAY_LOG: usize = 1 << 28;

fn align8(n: usize) -> usize {
    n.saturating_add(7) & !7
}

/// The log's record pages, each read from its ring place or from a newer tail copy. Windows
/// writes the page it is filling into the tail area first and to its place later.
struct Pages<'a> {
    rs: &'a Restart,
    /// The first ring page, as a page number.
    first: usize,
    /// Bytes of one page.
    size: usize,
    /// The whole log, read once, with the fixups of its record pages applied.
    data: Vec<u8>,
    /// Which pages are intact record pages.
    intact: Vec<bool>,
    /// Ring pages a tail copy is newer than: page number to the copy's page number.
    newer: BTreeMap<usize, usize>,
    /// The highest `last_end_lsn` of any page as it is read.
    highest_end: u64,
}

impl<'a> Pages<'a> {
    /// The bytes of page `page` of the file, when it is an intact record page.
    fn raw(&self, page: usize) -> Option<&[u8]> {
        if !self.intact.get(page).copied().unwrap_or(false) {
            return None;
        }
        let at = page.checked_mul(self.size)?;
        self.data.get(at..at.checked_add(self.size)?)
    }

    /// The ring page number `page`, from its place or from a newer tail copy.
    fn get(&self, page: usize) -> Option<&[u8]> {
        self.raw(self.newer.get(&page).copied().unwrap_or(page))
    }

    fn end_of(&self, page: usize) -> Option<u64> {
        u64_at(self.raw(page)?, 0x20).ok()
    }

    /// Takes the copy in page `copy` for ring page `home` when it is newer than what is there.
    fn place(&mut self, home: usize, end: u64, copy: usize) {
        let have = self.get(home).and_then(|p| u64_at(p, 0x20).ok());
        if home >= self.first && home < self.intact.len() && have.is_none_or(|h| end > h) {
            self.newer.insert(home, copy);
        }
    }

    /// The page number and offset in it of the record an LSN names.
    fn position(&self, lsn: u64) -> Option<(usize, usize)> {
        let off = usize::try_from(self.rs.offset_of(lsn)?).ok()?;
        Some((off.checked_div(self.size)?, off.checked_rem(self.size)?))
    }

    fn open(
        log: &dyn BlockSource,
        rs: &'a Restart,
    ) -> Result<std::result::Result<Self, Unreadable>> {
        const SIZE: Unreadable = "log file is too large to replay";
        let (Ok(size), Ok(len), Ok(system)) = (
            usize::try_from(rs.log_page),
            usize::try_from(rs.file_size),
            usize::try_from(rs.system_page),
        ) else {
            return Ok(Err(SIZE));
        };
        let restart = system.saturating_mul(2).checked_div(size).unwrap_or(0);
        let first = restart.saturating_add(TAIL_PAGES_2_0);
        let pages = len.checked_div(size).unwrap_or(0);
        if first >= pages {
            return Ok(Err("log file is too small for its tail pages"));
        }
        let mut data = Vec::new();
        if len > MAX_REPLAY_LOG || data.try_reserve_exact(len).is_err() {
            return Ok(Err(SIZE));
        }
        data.resize(len, 0);
        for (i, chunk) in data.chunks_mut(1 << 20).enumerate() {
            log.read_bulk(
                u64::try_from(i).unwrap_or(u64::MAX).saturating_mul(1 << 20),
                chunk,
            )?;
        }
        let intact = data
            .chunks_exact_mut(size)
            .enumerate()
            .map(|(p, page)| {
                let at = Location::Byte(u64::try_from(p.saturating_mul(size)).unwrap_or(0));
                page.starts_with(b"RCRD") && apply_fixups(page, 0x28, STRUCTURE, at).is_ok()
            })
            .collect();
        let mut this = Self {
            rs,
            first,
            size,
            data,
            intact,
            newer: BTreeMap::new(),
            highest_end: 0,
        };
        // Where each tail copy belongs. A copy holding the header of its own `last_end_lsn`
        // is the page that header names. One that does not holds the end of a record that
        // started on an earlier page, which that record's header (read in a second pass, once
        // the first copies are in place) says.
        let mut continued = Vec::new();
        for copy in restart..first {
            let Some(end) = this.end_of(copy) else {
                continue;
            };
            let Some((page, in_page)) = this.position(end) else {
                continue;
            };
            let here = this.raw(copy).and_then(|p| u64_at(p, in_page).ok());
            if in_page >= PAGE_HEADER && here == Some(end) {
                this.place(page, end, copy);
            } else {
                continued.push((copy, page, in_page, end));
            }
        }
        for (copy, page, in_page, end) in continued {
            let Some(header) = this.get(page) else {
                continue;
            };
            if u64_at(header, in_page).ok() != Some(end) {
                continue;
            }
            let Ok(dlen) = u32_at(header, in_page.saturating_add(0x18)) else {
                continue;
            };
            let here = this
                .size
                .saturating_sub(in_page)
                .saturating_sub(RECORD_HEADER);
            let rest = usize::try_from(dlen).unwrap_or(0).saturating_sub(here);
            if rest == 0 {
                continue;
            }
            let span = this.size.saturating_sub(PAGE_HEADER).max(1);
            let mut home = page.saturating_add(rest.div_ceil(span));
            if home >= pages {
                home = home.saturating_sub(pages).saturating_add(first);
            }
            this.place(home, end, copy);
        }
        this.highest_end = (first..pages)
            .filter_map(|p| u64_at(this.get(p)?, 0x20).ok())
            .max()
            .unwrap_or(0);
        Ok(Ok(this))
    }

    /// The record at `lsn` and the LSN the next one has. `None` when the log holds no such
    /// record: that is where it ends.
    fn record(&self, lsn: u64) -> Result<Option<(LogRecord, u64)>> {
        let lp = self.size;
        let Some((mut at, h)) = self.position(lsn) else {
            return Ok(None);
        };
        if at < self.first || h < PAGE_HEADER || h.saturating_add(RECORD_HEADER) > lp {
            return Ok(None);
        }
        let Some(page) = self.get(at) else {
            return Ok(None);
        };
        if u64_at(page, h)? != lsn {
            return Ok(None);
        }
        let dlen = usize::try_from(u32_at(page, h.saturating_add(0x18))?).unwrap_or(usize::MAX);
        if dlen > MAX_RECORD_DATA {
            return Ok(None);
        }
        let mut data = Vec::with_capacity(dlen);
        let start = h.saturating_add(RECORD_HEADER);
        let mut end = start.saturating_add(dlen).min(lp);
        data.extend_from_slice(page.get(start..end).unwrap_or(&[]));
        let pages = self.intact.len();
        let mut wrapped = 0u64;
        let mut spans = 0usize;
        while data.len() < dlen {
            spans = spans.saturating_add(1);
            if spans > MAX_SPAN_PAGES {
                return Ok(None);
            }
            at = at.saturating_add(1);
            if at >= pages {
                at = self.first;
                wrapped = wrapped.saturating_add(1);
            }
            let Some(next) = self.get(at) else {
                return Ok(None);
            };
            end = PAGE_HEADER
                .saturating_add(dlen.saturating_sub(data.len()))
                .min(lp);
            data.extend_from_slice(next.get(PAGE_HEADER..end).unwrap_or(&[]));
        }
        let rec = LogRecord {
            lsn,
            prev: u64_at(page, h.saturating_add(8))?,
            undo_next: u64_at(page, h.saturating_add(0x10))?,
            client: (
                u16_at(page, h.saturating_add(0x1C))?,
                u16_at(page, h.saturating_add(0x1E))?,
            ),
            kind: u32_at(page, h.saturating_add(0x20))?,
            transaction: u32_at(page, h.saturating_add(0x24))?,
            flags: u16_at(page, h.saturating_add(0x28))?,
            data,
        };
        // The next record follows, aligned; a header that no longer fits starts the next page.
        let mut next = align8(end);
        let mut seq = lsn
            .checked_shr(64u32.saturating_sub(self.rs.seq_bits))
            .unwrap_or(0)
            .saturating_add(wrapped);
        if lp.saturating_sub(next) < RECORD_HEADER {
            at = at.saturating_add(1);
            next = PAGE_HEADER;
            if at >= pages {
                at = self.first;
                seq = seq.saturating_add(1);
            }
        }
        let byte = u64::try_from(at.saturating_mul(lp).saturating_add(next)).unwrap_or(u64::MAX);
        let next_lsn = seq
            .checked_shl(64u32.saturating_sub(self.rs.seq_bits))
            .unwrap_or(0)
            | (byte / 8);
        Ok(Some((rec, next_lsn)))
    }
}

/// Reads the log: the restart area, then every record from the client's oldest one to the end
/// of the log, oldest first. `Ok(Err(reason))` for a log that cannot be followed with
/// certainty.
pub fn read(log: &dyn BlockSource) -> Result<std::result::Result<Log, Unreadable>> {
    let rs = match read_restart(log)? {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    let Some((oldest, restart_lsn)) = rs.client else {
        return Ok(Ok(Log {
            restart: rs,
            records: Vec::new(),
        }));
    };
    if rs.version != (2, 0) {
        return Ok(Err("a version 1.1 log is not replayed"));
    }
    let pages = match Pages::open(log, &rs)? {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let mut records = Vec::new();
    let mut total = 0u64;
    let mut lsn = oldest;
    while let Some((rec, next)) = pages.record(lsn)? {
        total = total.saturating_add(
            u64::try_from(rec.data.len())
                .unwrap_or(u64::MAX)
                .saturating_add(0x30),
        );
        if records.len() >= MAX_RECORDS || total > rs.file_size {
            return Ok(Err("the log holds more records than fit in it"));
        }
        if next <= lsn {
            return Ok(Err("log records do not advance"));
        }
        records.push(rec);
        lsn = next;
    }
    let last = records.last().map_or(0, |r: &LogRecord| r.lsn);
    if last < restart_lsn {
        return Ok(Err("the log ends before the client's restart record"));
    }
    if pages.highest_end > last {
        return Ok(Err("the log goes on past a record that cannot be read"));
    }
    Ok(Ok(Log {
        restart: rs,
        records,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runs::Resident;

    #[test]
    fn a_reset_or_zero_log_is_unreadable_not_a_panic() {
        for fill in [0u8, 0xFF] {
            let r = read(&Resident(vec![fill; 0x10000])).unwrap();
            assert!(r.is_err());
        }
    }

    #[test]
    fn hostile_logs_never_panic() {
        // Every single-byte flip of the restart header decides without panicking.
        let good = super::super::write::logfile::tests::page(b"RSTR", 10, 0, 0);
        let mut v = good.clone();
        v.extend_from_slice(&good);
        v.resize(0x10000, 0xFF);
        for i in 0..0x80 {
            let mut w = v.clone();
            w[i] ^= 0xFF;
            let _ = read(&Resident(w));
        }
    }

    #[test]
    fn lsn_to_offset_rejects_what_is_outside_the_log() {
        let rs = Restart {
            version: (2, 0),
            system_page: 4096,
            log_page: 4096,
            seq_bits: 40,
            file_size: 0x10000,
            current_lsn: 0,
            flags: 0,
            client: None,
        };
        assert_eq!(rs.offset_of(0x2000 / 8), Some(0x2000));
        assert_eq!(rs.offset_of(0x20000 / 8), None);
        assert_eq!(rs.offset_of(0), None);
        assert_eq!(rs.offset_of(u64::MAX), None);
    }
}
