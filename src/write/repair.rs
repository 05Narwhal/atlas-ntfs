// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Repair inside a write: what `chkdsk /f` puts right on the two space maps without asking,
//! under the contract of [`atlas_fs_core::repair`].
//!
//! * clusters marked used that nothing holds are freed;
//! * clusters a file holds that are marked free are marked used;
//! * records of `$MFT` marked used that hold no file are freed, and records in use that are
//!   marked free are marked used.
//!
//! The mount reads every record of `$MFT` for this, only when the caller gave a journal, and
//! nothing is changed until the first write. What it finds decides:
//!
//! * a record in use that cannot be read, two owners of one cluster, or a run outside the
//!   volume: the volume is damaged and is not written;
//! * space marked wrong, and then anything else the whole check reports ([`crate::check`]):
//!   nothing is repaired (what it cannot account for might hold a cluster or a record), and
//!   the volume is written as without a journal;
//! * space of files marked free that cannot all be repaired: the volume is not written,
//!   because a write could put new data over it;
//! * space nothing holds that cannot be freed (the journal cannot keep the old bytes): it
//!   stays, and the write goes on.
//!
//! `$MFTMirr` is not repaired: `chkdsk /f` copies the `$MFT` record over it (measured), and
//! the mount refuses a volume where the two disagree, since nothing says which one is right.
//! A dirty volume or a log that is not clean is refused before any of this.

use std::ops::Range;
use std::sync::{Arc, PoisonError, RwLock};

use super::engine::Vol;
use super::record::{Rec, Value};
use super::stream::{self, refuse};
use super::volume::source_of;
use crate::record::{IN_USE, REF_MASK};
use crate::runs::Run;
use crate::{Ntfs, attr, check};
use atlas_fs_core::error::Result;
use atlas_fs_core::fs::FileSystem;
use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::repair::{RepairJournal, Saved};

/// Why a volume with space in use marked free is not written when it cannot be repaired.
const UNDER_MARKED: &str =
    "The free-space map marks space of files as free: run chkdsk on Windows first";
/// Why a volume the scan finds broken is not written.
const BROKEN: &str = "This volume is damaged: run chkdsk on Windows first";

/// Most stretches or records of one kind a repair takes on.
const MAX_FAULTS: usize = 4096;
/// Bytes of `$MFT` read at once.
const MFT_PIECE: usize = 4 << 20;
/// Most bytes of `$MFT:$BITMAP` read.
const MAX_MFT_BITMAP: u64 = 16 << 20;
/// Records below this one are never freed: `chkdsk` and Windows keep their own rules there.
const FIRST_FILE: u64 = super::mft::FIRST_FILE;

/// What is wrong with the two space maps.
#[derive(Debug, Default)]
pub(crate) struct Faults {
    /// Clusters marked used that nothing holds, `(first, count)`.
    pub lost: Vec<(u64, u64)>,
    /// Clusters held that are marked free.
    pub missing: Vec<(u64, u64)>,
    /// Records marked used that hold nothing.
    pub records_lost: Vec<u64>,
    /// Records in use that are marked free.
    pub records_missing: Vec<u64>,
    /// There were more of the two `missing` kinds than are listed.
    pub missing_cut_short: bool,
}

impl Faults {
    fn is_empty(&self) -> bool {
        self.lost.is_empty()
            && self.missing.is_empty()
            && self.records_lost.is_empty()
            && self.records_missing.is_empty()
    }

    /// A write could put new data over a file.
    fn under_marked(&self) -> bool {
        !self.missing.is_empty() || !self.records_missing.is_empty()
    }
}

/// What a mount found, for the first write.
pub(crate) struct Repair {
    journal: Arc<dyn RepairJournal>,
    /// The volume's name, for the journal.
    volume: String,
    faults: Faults,
    /// Why nothing is repaired: something else is wrong with the volume.
    skip: Option<String>,
}

/// Looks at the volume `fs` for a writer that may repair it.
pub(crate) fn plan(
    fs: &Ntfs,
    journal: Arc<dyn RepairJournal>,
    reserved: Option<&[Range<u64>]>,
) -> Result<Option<Repair>> {
    let Scan {
        mut faults,
        mut damage,
    } = scan(fs)?;
    if let Some(reserved) = reserved {
        faults.lost = without(faults.lost, reserved, u64::from(fs.geo.cluster_size));
    }
    if faults.is_empty() {
        return Ok(None);
    }
    if damage.is_none() {
        damage = check::other_problems(fs.source.clone(), reserved.is_some());
    }
    if faults.missing_cut_short || (faults.under_marked() && damage.is_some()) {
        return Err(refuse(UNDER_MARKED));
    }
    let name = fs.info().name;
    Ok(Some(Repair {
        journal,
        volume: if name.is_empty() {
            "NTFS".to_owned()
        } else {
            name
        },
        faults,
        skip: damage,
    }))
}

/// `lost` without the clusters that touch a range BitLocker owns: whether a file record holds
/// them or not, they are never freed.
fn without(lost: Vec<(u64, u64)>, reserved: &[Range<u64>], cluster: u64) -> Vec<(u64, u64)> {
    let cluster = cluster.max(1);
    let ranges = reserved.iter().filter(|r| r.end > r.start);
    ranges.fold(lost, |lost, r| {
        let lo = r.start.checked_div(cluster).unwrap_or(0);
        let hi = r.end.div_ceil(cluster);
        lost.into_iter()
            .flat_map(|(first, count)| {
                let end = first.saturating_add(count);
                [(first, end.min(lo)), (first.max(hi), end)]
            })
            .filter(|&(from, to)| from < to)
            .map(|(from, to)| (from, to.saturating_sub(from)))
            .collect()
    })
}

struct Scan {
    faults: Faults,
    /// Something that keeps a repair from knowing what holds what.
    damage: Option<String>,
}

/// One bit per cluster.
struct Owned {
    words: Vec<u64>,
    clusters: u64,
}

impl Owned {
    fn new(clusters: u64) -> Result<Self> {
        let n = usize::try_from(clusters.div_ceil(64)).map_err(|_| refuse(BROKEN))?;
        let mut words = Vec::new();
        words.try_reserve_exact(n).map_err(|_| refuse(BROKEN))?;
        words.resize(n, 0);
        Ok(Self { words, clusters })
    }

    /// Marks `[lcn, lcn + len)` as held. A second holder, or a run outside the volume, is
    /// damage.
    fn hold(&mut self, lcn: u64, len: u64) -> Result<()> {
        let end = lcn
            .checked_add(len)
            .filter(|&end| end <= self.clusters)
            .ok_or_else(|| refuse(BROKEN))?;
        let mut at = lcn;
        while at < end {
            let bit = at % 64;
            let take = end.saturating_sub(at).min(64u64.saturating_sub(bit));
            // `bit + take` is at most 64.
            let mask = low_bits(take) << bit;
            let word = usize::try_from(at / 64)
                .ok()
                .and_then(|i| self.words.get_mut(i))
                .ok_or_else(|| refuse(BROKEN))?;
            if *word & mask != 0 {
                return Err(refuse(BROKEN));
            }
            *word |= mask;
            at = at.saturating_add(take);
        }
        Ok(())
    }
}

/// A word whose low `n` bits are set (64 or more: all of them).
fn low_bits(n: u64) -> u64 {
    u32::try_from(n)
        .ok()
        .filter(|&n| n < 64)
        .map_or(u64::MAX, |n| !(u64::MAX << n))
}

/// Adds cluster `c` to the last stretch of `list` or starts one; false when the list is full.
fn add(list: &mut Vec<(u64, u64)>, c: u64) -> bool {
    if let Some(last) = list.last_mut()
        && last.0.saturating_add(last.1) == c
    {
        last.1 = last.1.saturating_add(1);
        return true;
    }
    let room = list.len() < MAX_FAULTS;
    if room {
        list.push((c, 1));
    }
    room
}

/// Reads every record of `$MFT` and compares what they hold with the two space maps.
fn scan(fs: &Ntfs) -> Result<Scan> {
    let size = usize::try_from(fs.geo.record_size).map_err(|_| refuse(BROKEN))?;
    let records = fs
        .mft
        .len()
        .checked_div(size as u64)
        .ok_or_else(|| refuse(BROKEN))?;
    let mut owned = Owned::new(fs.geo.cluster_count)?;
    let per_piece = MFT_PIECE.checked_div(size).unwrap_or(0).max(1);
    let mut piece = vec![0u8; per_piece.saturating_mul(size)];
    // Whether each record is in use, and whether an unused one holds bytes that are no
    // file record.
    let mut used = Vec::new();
    let mut odd = Vec::new();
    let mut first = 0u64;
    while first < records {
        let count = records.saturating_sub(first).min(per_piece as u64);
        let take = usize::try_from(count)
            .unwrap_or(per_piece)
            .saturating_mul(size);
        let buf = piece.get_mut(..take).ok_or_else(|| refuse(BROKEN))?;
        fs.mft.read_at(first.saturating_mul(size as u64), buf)?;
        for (i, raw) in buf.chunks_exact_mut(size).enumerate() {
            let n = first.saturating_add(i as u64);
            let is_record = raw.starts_with(b"FILE");
            let in_use = is_record
                && raw
                    .get(0x16..0x18)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .is_some_and(|b| u16::from_le_bytes(b) & IN_USE != 0);
            used.push(in_use);
            odd.push(!is_record && raw.iter().any(|&b| b != 0));
            if !in_use {
                continue;
            }
            let rec = Rec::parse(raw, n).map_err(|_| refuse(BROKEN))?;
            for a in &rec.attrs {
                if let Value::NonResident(nr) = &a.value {
                    for run in &nr.runs {
                        if let Some(lcn) = run.lcn {
                            owned.hold(lcn, run.len)?;
                        }
                    }
                }
            }
        }
        first = first.saturating_add(count);
    }
    let mut faults = Faults::default();
    compare_clusters(fs, &owned, &mut faults)?;
    let damage = compare_records(fs, &used, &odd, &mut faults)?;
    Ok(Scan { faults, damage })
}

fn compare_clusters(fs: &Ntfs, owned: &Owned, faults: &mut Faults) -> Result<()> {
    let map = fs.bitmap()?;
    let bytes = owned.clusters.div_ceil(8);
    if map.len() < bytes {
        return Err(refuse(BROKEN));
    }
    let mut buf = vec![0u8; MFT_PIECE];
    let mut at = 0u64;
    let mut words = owned.words.iter();
    let mut base = 0u64;
    while at < bytes {
        let take =
            usize::try_from(bytes.saturating_sub(at)).map_or(MFT_PIECE, |n| n.min(MFT_PIECE));
        let part = buf.get_mut(..take).ok_or_else(|| refuse(BROKEN))?;
        map.read_at(at, part)?;
        for chunk in part.chunks(8) {
            let mut le = [0u8; 8];
            le.get_mut(..chunk.len())
                .ok_or_else(|| refuse(BROKEN))?
                .copy_from_slice(chunk);
            let set = u64::from_le_bytes(le);
            let own = words.next().copied().unwrap_or(0);
            // The bits past the volume's last cluster are padding.
            let valid = low_bits(owned.clusters.saturating_sub(base));
            let mut wrong = (set ^ own) & valid;
            while wrong != 0 {
                let bit = u64::from(wrong.trailing_zeros());
                let c = base.saturating_add(bit);
                if own >> bit & 1 != 0 {
                    faults.missing_cut_short |= !add(&mut faults.missing, c);
                } else {
                    add(&mut faults.lost, c);
                }
                wrong &= wrong.wrapping_sub(1);
            }
            base = base.saturating_add(64);
        }
        at = at.saturating_add(take as u64);
    }
    Ok(())
}

fn compare_records(
    fs: &Ntfs,
    used: &[bool],
    odd: &[bool],
    faults: &mut Faults,
) -> Result<Option<String>> {
    let attrs = fs.ctx().attributes(0)?;
    let found = attrs
        .iter()
        .find(|a| a.ty == attr::BITMAP && a.name.is_empty())
        .ok_or_else(|| refuse(BROKEN))?;
    let source = source_of(&found.body);
    let len = source.len().min(MAX_MFT_BITMAP);
    let mut bits = vec![0u8; usize::try_from(len).map_err(|_| refuse(BROKEN))?];
    source.read_at(0, &mut bits)?;
    // A map that does not reach every record cannot be judged.
    if (bits.len() as u64).saturating_mul(8) < used.len() as u64 {
        return Err(refuse(BROKEN));
    }
    let mut damage = None;
    for (n, (&in_use, &odd)) in used.iter().zip(odd).enumerate() {
        let set = bits.get(n / 8).is_some_and(|b| b >> (n % 8) & 1 != 0);
        let n = n as u64;
        match (set, in_use) {
            (false, true) => {
                if faults.records_missing.len() < MAX_FAULTS {
                    faults.records_missing.push(n);
                } else {
                    faults.missing_cut_short = true;
                }
            }
            (true, false) if n >= FIRST_FILE => {
                if odd {
                    damage.get_or_insert_with(|| {
                        format!("record {n} is marked used and holds no file record")
                    });
                } else if faults.records_lost.len() < MAX_FAULTS {
                    faults.records_lost.push(n & REF_MASK);
                }
            }
            _ => {}
        }
    }
    Ok(damage)
}

impl Vol {
    /// Puts right what the mount found, before the first write. A journal that cannot keep
    /// the old bytes skips the repair, unless going on without it could overwrite a file.
    pub(super) fn run_repair(&mut self, reader: &RwLock<Ntfs>) -> Result<()> {
        let Some(repair) = self.repair.take() else {
            return Ok(());
        };
        if let Some(why) = &repair.skip {
            repair.journal.note(
                &repair.volume,
                &format!("repair skipped, the volume has other faults: {why}"),
            );
            return Ok(());
        }
        let f = &repair.faults;
        // In memory first: the pieces that changes are what the journal must keep.
        self.clusters.mend(&f.lost, &f.missing)?;
        self.records.mend(&f.records_lost, &f.records_missing)?;
        let clusters = self.clusters.take_dirty();
        let records = self.records.take_dirty();
        let kept = self
            .old_bytes(&clusters, &records)
            .and_then(|saved| repair.journal.save(&repair.volume, &saved));
        if let Err(error) = kept {
            // Take the change back: the pieces must not go out later, unsaved.
            self.clusters.mend(&f.missing, &f.lost)?;
            self.records.mend(&f.records_missing, &f.records_lost)?;
            self.clusters.take_dirty();
            self.records.take_dirty();
            repair.journal.note(
                &repair.volume,
                &format!("repair skipped, the old bytes could not be kept: {error}"),
            );
            if f.under_marked() {
                self.repair = Some(repair);
                return Err(refuse(UNDER_MARKED));
            }
            return Ok(());
        }
        if let Err(error) = self.write_mended(&clusters, &records) {
            // A volume left half written may not go on.
            self.failed = true;
            repair
                .journal
                .note(&repair.volume, &format!("repair failed: {error}"));
            return Err(error);
        }
        repair.journal.note(&repair.volume, &said(f));
        let mut guard = reader.write().unwrap_or_else(PoisonError::into_inner);
        self.refresh(&mut guard)
    }

    fn write_mended(
        &mut self,
        clusters: &[(u64, Vec<u8>)],
        records: &[(u64, Vec<u8>)],
    ) -> Result<()> {
        self.ensure_dirty()?;
        for (at, bytes) in clusters {
            stream::write(&*self.target, &self.bitmap_runs, self.cs, *at, bytes)?;
        }
        for (at, bytes) in records {
            stream::write(&*self.target, &self.mbitmap_runs, self.cs, *at, bytes)?;
        }
        self.target.flush()
    }

    /// What the repair is about to change, as it is on the volume now: the pieces of the two
    /// maps, and `$Volume`'s record and its mirror (the dirty flag).
    fn old_bytes(
        &self,
        clusters: &[(u64, Vec<u8>)],
        records: &[(u64, Vec<u8>)],
    ) -> Result<Vec<Saved>> {
        let rs = self.rs as u64;
        let volume_record = [(rs.saturating_mul(3), self.rs as u64)];
        let mut spans: Vec<(&[Run], u64, u64)> = Vec::new();
        for (at, len) in volume_record {
            spans.push((&self.mft_runs, at, len));
            spans.push((&self.mirror_runs, at, len));
        }
        spans.extend(
            clusters
                .iter()
                .map(|(at, b)| (self.bitmap_runs.as_slice(), *at, b.len() as u64)),
        );
        spans.extend(
            records
                .iter()
                .map(|(at, b)| (self.mbitmap_runs.as_slice(), *at, b.len() as u64)),
        );
        let mut saved = Vec::new();
        for (runs, at, len) in spans {
            for (offset, len) in stream::extents(runs, self.cs, at, len)? {
                let mut bytes = vec![0u8; usize::try_from(len).map_err(|_| refuse(BROKEN))?];
                self.target.read_at(offset, &mut bytes)?;
                saved.push(Saved { offset, bytes });
            }
        }
        Ok(saved)
    }
}

/// The line for the journal.
fn said(faults: &Faults) -> String {
    let clusters = |runs: &[(u64, u64)]| runs.iter().fold(0u64, |sum, r| sum.saturating_add(r.1));
    let mut parts = Vec::new();
    if !faults.lost.is_empty() {
        parts.push(format!(
            "freed {} clusters nothing held",
            clusters(&faults.lost)
        ));
    }
    if !faults.missing.is_empty() {
        parts.push(format!(
            "marked {} clusters in use that were marked free",
            clusters(&faults.missing)
        ));
    }
    if !faults.records_lost.is_empty() {
        parts.push(format!(
            "freed {} MFT records nothing held",
            faults.records_lost.len()
        ));
    }
    if !faults.records_missing.is_empty() {
        parts.push(format!(
            "marked {} MFT records in use that were marked free",
            faults.records_missing.len()
        ));
    }
    parts.join("; ")
}
