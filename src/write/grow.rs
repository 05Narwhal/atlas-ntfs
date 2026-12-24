// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Growing `$MFT` when the free records run low (design §5.2). A growth is
//! its own small commit, done before the operation that needs the records
//! starts: the new clusters' bits, the zeroed new records, record 0's
//! extension records, then record 0 and its mirror copy.

use std::sync::RwLock;

use super::engine::Vol;
use super::mft::{self, GrowParams};
use super::record::{Rec, Value};
use super::stream::{self, refuse};
use crate::attr;
use crate::runs::Run;
use crate::{Ntfs, mount};
use atlas_fs_core::error::Result;

/// Records an operation may need beyond the one it creates: extension
/// records of the files it changes.
pub(crate) const FREE_RECORDS_WANTED: u64 = 8;

/// All runs of the unnamed attribute `ty` over the records, in VCN order.
fn runs_of(recs: &[Rec], ty: u32) -> Vec<Run> {
    let mut ex: Vec<(u64, &Vec<Run>)> = recs
        .iter()
        .flat_map(|r| r.attrs.iter())
        .filter(|a| a.ty == ty && a.name.is_empty())
        .filter_map(|a| match &a.value {
            Value::NonResident(n) => Some((n.start_vcn, &n.runs)),
            Value::Resident { .. } => None,
        })
        .collect();
    ex.sort_by_key(|(v, _)| *v);
    ex.into_iter()
        .flat_map(|(_, r)| r.iter().cloned())
        .collect()
}

/// The cluster after `$MFT`'s last one, as `growth` lays it out.
fn end_of(growth: &mft::Growth) -> u64 {
    runs_of(&growth.placed.records, attr::DATA)
        .iter()
        .rev()
        .find_map(|r| r.lcn.map(|l| l.saturating_add(r.len)))
        .unwrap_or(0)
}

impl Vol {
    /// Grows `$MFT` when fewer than [`FREE_RECORDS_WANTED`] records are free.
    pub(crate) fn ensure_free_records(&mut self, reader: &RwLock<Ntfs>) -> Result<()> {
        self.ensure_free_records_n(reader, FREE_RECORDS_WANTED)
    }

    /// Grows `$MFT` until `wanted` records are free.
    fn ensure_free_records_n(&mut self, reader: &RwLock<Ntfs>, wanted: u64) -> Result<()> {
        // One growth adds 64 records, and a file has at most
        // [`crate::MAX_EXT_RECORDS`] extension records.
        for _ in 0..=(crate::MAX_EXT_RECORDS / 32) {
            if self.records.has_free_n(wanted)? {
                return Ok(());
            }
            self.grow_mft(reader)?;
        }
        Err(refuse("the MFT could not grow enough"))
    }

    /// Makes room for rewriting file `n`: its extension records are written
    /// into fresh records each time (`Vol::place_files`), so a file with an
    /// attribute list needs as many free records as it has now, and some.
    pub(crate) fn room_for(&mut self, reader: &RwLock<Ntfs>, n: u64) -> Result<()> {
        self.commit_pending(reader)?;
        if self.failed {
            return Ok(());
        }
        // A record that cannot be read is the operation's own error.
        let Ok(mut raw) = self.read_raw(n) else {
            return Ok(());
        };
        let Ok(base) = Rec::parse(&mut raw, n) else {
            return Ok(());
        };
        if !base.attrs.iter().any(|a| a.ty == attr::ATTRIBUTE_LIST) {
            return Ok(());
        }
        let Ok(l) = self.load_file(n) else {
            return Ok(());
        };
        let have = u64::try_from(l.exts.len()).unwrap_or(0);
        self.ensure_free_records_n(reader, have.saturating_add(FREE_RECORDS_WANTED))
    }

    fn grow_mft(&mut self, reader: &RwLock<Ntfs>) -> Result<()> {
        let l = self.load_file(0)?;
        let target = self.target.clone();
        let mruns = self.mft_runs.clone();
        let (rs, cs) = (self.rs, self.cs);
        let mut header = |n: u64| -> Result<(bool, u16)> {
            let mut b = [0u8; 0x18];
            stream::read(&*target, &mruns, cs, n.saturating_mul(rs as u64), &mut b)?;
            let flags = u16::from_le_bytes([b[0x16], b[0x17]]);
            Ok((flags & 1 != 0, u16::from_le_bytes([b[0x10], b[0x11]])))
        };
        let up = self.up.clone();
        let free = self.clusters.free_clusters()?.saturating_mul(cs);
        let add = mft::growth_size(self.records.records(), rs as u64, free);
        let growth = mft::grow(
            l.rec,
            GrowParams {
                record_size: rs,
                cluster_size: cs,
                upcase: &up,
                reuse: l.exts,
                add,
            },
            &mut self.clusters,
            &mut self.records,
            &mut header,
        )?;
        // The space after `$MFT` stays the reserved zone, so that the next
        // growth finds it free.
        self.clusters.reserve_zone(end_of(&growth));
        // From here on a failure leaves a half-grown MFT: poison the writer.
        let r = self.write_growth(growth, &l.list_runs);
        if r.is_err() {
            self.failed = true;
            return r;
        }
        self.mft_grew = true;
        let mut guard = reader
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = mount(guard.source.clone())?;
        Ok(())
    }

    /// `old_list` is where record 0's attribute list was, freed once the new
    /// record 0 no longer names it.
    fn write_growth(&mut self, g: mft::Growth, old_list: &[Run]) -> Result<()> {
        self.ensure_dirty()?;
        for (off, bytes) in self.clusters.take_dirty() {
            stream::write(&*self.target, &self.bitmap_runs, self.cs, off, &bytes)?;
        }
        self.target.flush()?;
        // The new layout is the one the records are written through.
        self.mft_runs = runs_of(&g.placed.records, attr::DATA);
        if let Some(r) = g.bitmap_runs {
            self.mbitmap_runs = r;
        }
        for (off, bytes) in &g.bitmap_write {
            stream::write(&*self.target, &self.mbitmap_runs, self.cs, *off, bytes)?;
        }
        // The new records, all zero, in large writes.
        let rs = self.rs as u64;
        let zeros = vec![0u8; 1 << 20];
        let end = g.new_records.end.saturating_mul(rs);
        let mut at = g.new_records.start.saturating_mul(rs);
        while at < end {
            let chunk = usize::try_from(end.saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(zeros.len());
            let piece = zeros.get(..chunk).unwrap_or(&zeros);
            stream::write(&*self.target, &self.mft_runs, self.cs, at, piece)?;
            at = at.saturating_add(chunk as u64);
        }
        // A list too long for record 0 has clusters of its own.
        if let Some(list) = g.placed.list {
            stream::write(&*self.target, &list.runs, self.cs, 0, &list.bytes)?;
        }
        let mut recs = g.placed.records;
        if recs.is_empty() {
            return Err(refuse("MFT growth placed no record"));
        }
        let base = recs.remove(0);
        for r in &recs {
            self.write_record_at(r.number, &r.encode(self.rs)?)?;
        }
        self.target.flush()?;
        self.write_record_mirrored(0, &base.encode(self.rs)?)?;
        self.target.flush()?;
        // The bitmap pieces the growth did not rewrite.
        for (off, bytes) in self.records.take_dirty() {
            stream::write(&*self.target, &self.mbitmap_runs, self.cs, off, &bytes)?;
        }
        if !old_list.is_empty() {
            self.clusters.free(old_list)?;
            self.clusters.commit_frees()?;
            for (off, bytes) in self.clusters.take_dirty() {
                stream::write(&*self.target, &self.bitmap_runs, self.cs, off, &bytes)?;
            }
        }
        self.target.flush()
    }
}
