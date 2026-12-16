// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `$LogFile` read side (Y5 N1): the log service's pages and records, and what the NTFS client
//! logged. Nothing here writes. Every number comes from the disk and is checked before use; a
//! page or record that does not hold together makes the whole log "not readable" with a reason,
//! never a panic and never a guess (a half-replayed volume is worse than a refused one).
//!
//! Layout (from the published NTFS documentation, then measured on logs Windows made, Y5 N1):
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
/// Largest log file read (bytes).
const MAX_LOG: u64 = 1 << 31;
/// A record header, and the page header the data starts after.
const RECORD_HEADER: usize = 0x30;
const PAGE_HEADER: usize = 0x40;
/// The NTFS client's log record header, before the LCN list.
const OP_HEADER: usize = 0x20;

/// `record_type` of a normal record and of a client restart record.
pub const RECORD_NORMAL: u32 = 1;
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
    pub redo_op: u16,
    pub undo_op: u16,
    pub redo: Vec<u8>,
    pub undo: Vec<u8>,
    /// The index into the open attribute table of the attribute this changes.
    pub target_attribute: u16,
    pub record_offset: u16,
    pub attribute_offset: u16,
    pub cluster_index: u16,
    pub target_vcn: u64,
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
        let slice = |at: usize, len: usize| {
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
    pub system_page: u32,
    pub log_page: u32,
    pub seq_bits: u32,
    pub file_size: u64,
    pub current_lsn: u64,
    pub flags: u16,
    /// `(oldest_lsn, client_restart_lsn)` of the client in use.
    pub client: Option<(u64, u64)>,
}

/// A log that was read: the geometry and the records from the checkpoint to the end, oldest
/// first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub restart: Restart,
    pub records: Vec<LogRecord>,
}

/// Why a log could not be read. The text is shown to the user.
pub type Unreadable = &'static str;

/// A summary of a readable log: what a replay would have to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub records: usize,
    /// Records per `redo_op` code.
    pub redo_ops: BTreeMap<u16, usize>,
    /// Records per `undo_op` code.
    pub undo_ops: BTreeMap<u16, usize>,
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
                *r.redo_ops.entry(op.redo_op).or_default() += 1;
                *r.undo_ops.entry(op.undo_op).or_default() += 1;
            }
        }
        r.transactions = txns.len();
        r
    }
}

/// Reads the newer valid restart page.
fn read_restart(log: &dyn BlockSource) -> Result<std::result::Result<Restart, Unreadable>> {
    let len = log.len();
    if len < 0x4000 || len > MAX_LOG {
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

fn parse_restart(
    page: &mut [u8],
    sps: u32,
    len: u64,
) -> std::result::Result<Restart, Unreadable> {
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

/// The page header fields the walk uses.
struct PageHead {
    last_lsn: u64,
    last_end_lsn: u64,
    flags: u32,
}

fn page_head(log: &dyn BlockSource, rs: &Restart, index: u64) -> Result<Option<PageHead>> {
    let at = index.saturating_mul(u64::from(rs.log_page));
    let mut h = [0u8; PAGE_HEADER];
    log.read_at(at, &mut h)?;
    if &h[..4] != b"RCRD" {
        return Ok(None);
    }
    Ok(Some(PageHead {
        last_lsn: u64_at(&h, 8)?,
        flags: u32_at(&h, 0x10)?,
        last_end_lsn: u64_at(&h, 0x20)?,
    }))
}

/// Reads the page at `at` whole, with its fixups applied.
fn read_page(
    log: &dyn BlockSource,
    rs: &Restart,
    at: u64,
) -> Result<std::result::Result<Vec<u8>, Unreadable>> {
    let mut page = vec![0u8; usize::try_from(rs.log_page).unwrap_or(4096)];
    log.read_at(at, &mut page)?;
    if page.get(..4) != Some(b"RCRD") {
        return Ok(Err("a record page has no RCRD signature"));
    }
    Ok(apply_fixups(&mut page, 0x28, STRUCTURE, Location::Byte(at))
        .map(|()| page)
        .map_err(|_| "a record page fails its update sequence check"))
}

/// Reads the record whose header is at byte `off`, following it onto the next pages when it
/// spans them.
fn read_record(
    log: &dyn BlockSource,
    rs: &Restart,
    lsn: u64,
    off: u64,
) -> Result<std::result::Result<LogRecord, Unreadable>> {
    let lp = u64::from(rs.log_page);
    let page_at = off - off % lp;
    let in_page = usize::try_from(off - page_at).unwrap_or(usize::MAX);
    if in_page < PAGE_HEADER || in_page.saturating_add(RECORD_HEADER) > usize::try_from(lp).unwrap_or(0) {
        return Ok(Err("a record header is outside its page"));
    }
    let page = match read_page(log, rs, page_at)? {
        Ok(p) => p,
        Err(e) => return Ok(Err(e)),
    };
    let t = |_| "record header is truncated";
    let h = in_page;
    let (this, prev, undo_next) = (
        u64_at(&page, h).map_err(t),
        u64_at(&page, h + 8).map_err(t),
        u64_at(&page, h + 0x10).map_err(t),
    );
    let (Ok(this), Ok(prev), Ok(undo_next)) = (this, prev, undo_next) else {
        return Ok(Err("record header is truncated"));
    };
    if this != lsn {
        return Ok(Err("a record's LSN is not the one its position names"));
    }
    let hdr = |o: usize| u32_at(&page, h + o).map_err(t);
    let (Ok(dlen), Ok(kind), Ok(txn)) = (hdr(0x18), hdr(0x20), hdr(0x24)) else {
        return Ok(Err("record header is truncated"));
    };
    let (Ok(cseq), Ok(cidx), Ok(flags)) = (
        u16_at(&page, h + 0x1C).map_err(t),
        u16_at(&page, h + 0x1E).map_err(t),
        u16_at(&page, h + 0x28).map_err(t),
    ) else {
        return Ok(Err("record header is truncated"));
    };
    let dlen = usize::try_from(dlen).unwrap_or(usize::MAX);
    if dlen > 1 << 20 {
        return Ok(Err("a record's data is larger than any log record"));
    }
    let mut data = Vec::with_capacity(dlen);
    let first = page.len().saturating_sub(h + RECORD_HEADER).min(dlen);
    data.extend_from_slice(&page[h + RECORD_HEADER..h + RECORD_HEADER + first]);
    let mut at = page_at;
    let mut spans = 0;
    while data.len() < dlen {
        spans += 1;
        if spans > MAX_SPAN_PAGES {
            return Ok(Err("a record spans too many pages"));
        }
        at = at.saturating_add(lp);
        if at >= rs.file_size {
            at = u64::from(rs.system_page) * 2; // the ring wraps to its first record page
        }
        let next = match read_page(log, rs, at)? {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        let take = (dlen - data.len()).min(next.len().saturating_sub(PAGE_HEADER));
        data.extend_from_slice(&next[PAGE_HEADER..PAGE_HEADER + take]);
    }
    Ok(Ok(LogRecord {
        lsn,
        prev,
        undo_next,
        client: (cseq, cidx),
        kind,
        transaction: txn,
        flags,
        data,
    }))
}

/// Reads the log: the restart area, then every record from the client's checkpoint to the end
/// of the log, oldest first. `Ok(Err(reason))` for a log that cannot be followed with certainty.
pub fn read(log: &dyn BlockSource) -> Result<std::result::Result<Log, Unreadable>> {
    let rs = match read_restart(log)? {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    let Some((oldest, _restart_lsn)) = rs.client else {
        return Ok(Ok(Log {
            restart: rs,
            records: Vec::new(),
        }));
    };
    // The newest record: the highest `last_lsn` of any page that holds one.
    let lp = u64::from(rs.log_page);
    let first = u64::from(rs.system_page).saturating_mul(2) / lp;
    let pages = rs.file_size / lp;
    let mut newest = 0u64;
    for p in first..pages {
        if let Some(h) = page_head(log, &rs, p)? {
            // Flag 0x2: the `last_lsn` field holds the page's file offset instead.
            if h.flags & 2 == 0 {
                newest = newest.max(h.last_lsn);
            }
            newest = newest.max(h.last_end_lsn);
        }
    }
    if newest == 0 {
        return Ok(Err("the log holds no records but a client has it open"));
    }
    // Walk back from the newest record along `client_previous_lsn` to the checkpoint.
    let mut chain = Vec::new();
    let mut lsn = newest;
    loop {
        if chain.len() >= MAX_RECORDS {
            return Ok(Err("the log has more records than any log can"));
        }
        let Some(off) = rs.offset_of(lsn) else {
            return Ok(Err("a record's LSN points outside the log"));
        };
        let rec = match read_record(log, &rs, lsn, off)? {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        let (prev, restart_end) = (rec.prev, rec.kind == RECORD_CLIENT_RESTART && rec.prev == 0);
        chain.push(rec);
        // A client restart record (the checkpoint) is not linked to what came before it.
        if lsn <= oldest || restart_end {
            break;
        }
        if prev == 0 || prev >= lsn {
            return Ok(Err("the record chain does not reach the client's oldest record"));
        }
        lsn = prev;
    }
    chain.reverse();
    Ok(Ok(Log {
        restart: rs,
        records: chain,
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

    /// The log of the NTFS partition in the raw disk image at `path`.
    fn log_of(path: &std::path::Path) -> Option<Vec<u8>> {
        let file = std::fs::read(path).ok()?;
        let at = (0..file.len().min(16 << 20) / 512)
            .map(|i| i * 512)
            .find(|&o| file.get(o + 3..o + 11) == Some(b"NTFS    "))?;
        let sectors = u64::from_le_bytes(file[at + 0x28..at + 0x30].try_into().ok()?);
        let len = usize::try_from((sectors + 1) * 512).ok()?;
        let part = file.get(at..at.checked_add(len)?)?.to_vec();
        let fs = crate::mount(std::sync::Arc::new(atlas_fs_core::io::block::MemSource::new(part))).ok()?;
        let node = fs.ctx().load(2).ok()?;
        let data = node.data?;
        let mut out = vec![0u8; usize::try_from(data.len()).ok()?];
        data.source().read_at(0, &mut out).ok()?;
        Some(out)
    }

    /// `Y5_N1_SNAPS=<folder of snap-*.img> cargo test --lib lfs_measure -- --ignored --nocapture`
    #[test]
    #[ignore = "needs the Windows-made dirty images: set Y5_N1_SNAPS"]
    #[allow(clippy::print_stdout)]
    fn lfs_measure() {
        let Ok(dir) = std::env::var("Y5_N1_SNAPS") else {
            return;
        };
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).collect();
        names.sort();
        for path in names.iter().filter(|p| p.extension().is_some_and(|e| e == "img")) {
            println!("== {}", path.display());
            let Some(log) = log_of(path) else {
                println!("  no log");
                continue;
            };
            println!("  check: {:?}", super::super::write::logfile::check(&Resident(log.clone())).unwrap());
            let rs = read_restart(&Resident(log.clone())).unwrap();
            println!("  restart {rs:?}");
            if let Ok(rs) = &rs {
                let lp = u64::from(rs.log_page);
                let mut shown = 0;
                for p in (u64::from(rs.system_page) * 2 / lp)..rs.file_size / lp {
                    if let Some(h) = page_head(&Resident(log.clone()), rs, p).unwrap() {
                        if shown < 4 { println!("  page {p}: last_lsn {:#x} last_end {:#x} flags {:#x}", h.last_lsn, h.last_end_lsn, h.flags); shown += 1; }
                    }
                }
            }
            if let Ok(rs) = &rs {
                let src = Resident(log.clone());
                let mut lsn = rs.current_lsn;
                for _ in 0..8 {
                    let Some(off) = rs.offset_of(lsn) else { println!("  lsn {lsn:#x} outside"); break };
                    match read_record(&src, rs, lsn, off).unwrap() {
                        Ok(r) => { println!("  walk lsn {:#x} @ {off:#x} prev {:#x} undo_next {:#x} kind {} txn {} flags {} dlen {} client {:?} data {:02x?}", r.lsn, r.prev, r.undo_next, r.kind, r.transaction, r.flags, r.data.len(), r.client, &r.data[..r.data.len().min(112)]); if r.prev == 0 { break } lsn = r.prev; }
                        Err(e) => { println!("  walk lsn {lsn:#x} @ {off:#x}: {e}"); break }
                    }
                }
            }
            match read(&Resident(log)).unwrap() {
                Err(why) => println!("  unreadable: {why}"),
                Ok(l) => {
                    println!("  {:?}", l.restart);
                    println!("  {:?}", l.report());
                    for r in l.records.iter().rev().take(6) {
                        println!("  lsn {:#x} prev {:#x} kind {} txn {} len {} {:?}", r.lsn, r.prev, r.kind, r.transaction, r.data.len(), r.ntfs_op().map(|o| (o.redo_op, o.undo_op, o.redo.len(), o.undo.len())));
                    }
                }
            }
        }
    }

    #[test]
    fn lsn_to_offset_rejects_what_is_outside_the_log() {
        let rs = Restart {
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
