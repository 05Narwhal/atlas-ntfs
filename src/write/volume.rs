// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The checks that come before any write: is this volume one the writer will
//! write?
//!
//! [`preflight`] reads the volume and refuses, with a [`Error::ReadOnly`]
//! whose reason is written for a person to read, when Windows left the volume in a
//! state only Windows should repair or resume (dirty flag, unclean log,
//! hibernation or Fast Startup), when its own structures disagree (the MFT
//! and its mirror, the boot sector and its backup, the bitmaps), or when its
//! layout is one the writer does not handle. It reads only. The writable
//! mount calls it before the first write.

use std::borrow::Cow;
use std::sync::Arc;

use super::super::index::{self, Tree, Walker};
use super::super::node::{RawAttr, RawBody};
use super::super::record::{self, IN_USE};
use super::super::runs::Resident;
use super::super::volinfo::{self, VolumeState};
use super::super::{Ntfs, ROOT_RECORD, attr, boot, count_set, le};
use super::logfile::{self, LogState};
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::fs::{HealthFlag, NodeId, VolumeHealth, WriteVerdict};
use atlas_fs_core::io::block::BlockSource;

/// `$MFTMirr`, `$LogFile`, `$Secure` and `$Extend`.
const MIRROR_RECORD: u64 = 1;
const LOG_RECORD: u64 = 2;
const SECURE_RECORD: u64 = 9;
const EXTEND_RECORD: u64 = 11;

/// The system files whose clusters the bitmap check looks at: `$MFT`,
/// `$MFTMirr`, `$LogFile`, `$Volume`, `$AttrDef`, `$Bitmap`, `$Boot`,
/// `$Secure` (with its `$SDS`), `$UpCase` and `$Extend`. `$BadClus` is left
/// out: its stream is one sparse run. The children of `$Extend` are added
/// from its index.
const METADATA_RECORDS: [u64; 10] = [0, 1, 2, 3, 4, 6, 7, 9, 10, 11];
/// Most children of `$Extend` the check follows (Windows has four).
const MAX_EXTEND_CHILDREN: usize = 64;
/// Most runs the bitmap check looks at.
const MAX_RUNS_CHECKED: usize = 1 << 20;
/// Most bytes of `$MFT:$BITMAP` read.
const MAX_MFT_BITMAP: u64 = 16 << 20;
/// Most MFT records the "marked free but in use" check reads.
const MAX_RECORD_PROBES: u64 = 1 << 16;
/// Records of `$MFTMirr` compared: the four the writer keeps in step
/// (`$MFT`, `$MFTMirr`, `$LogFile`, `$Volume`). A volume whose mirror is
/// larger leaves the rest to Windows, as the writer does.
const MAX_MIRROR_RECORDS: u64 = 4;
/// Bytes of `$MFT` read at once by the "marked free but in use" check.
const MFT_PIECE: u64 = 1 << 20;

const VERSION: &str = "This NTFS version";
const DIRTY: &str = "Windows marked this volume as needing a check: run chkdsk on Windows first";
const NOT_SHUT_DOWN: &str =
    "Windows did not shut this volume down cleanly. Open it on Windows and shut down fully";
const HIBERNATED: &str = "Windows is hibernated or used Fast Startup on this volume. Start Windows, then shut down fully (Shift + Shut down)";
const MIRROR: &str = "The MFT and its mirror disagree: run chkdsk on Windows";
const BOOT_BACKUP: &str = "The boot sector and its backup disagree: run chkdsk on Windows";
const UPCASE: &str = "This volume's case table is damaged";
const FREE_MAP: &str = "The free-space map is damaged: run chkdsk";
const RESERVED: &str = "BitLocker's own space is not marked used: the volume stays read-only";
const SHORT: &str = "The image is shorter than the volume";
const LAYOUT: &str = "Unusual volume layout: read-only";
const MISSING: &str = "This volume is missing system files: run chkdsk";
const DAMAGED: &str = "A system file is damaged: run chkdsk";

fn refuse(reason: impl Into<Cow<'static, str>>) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

/// Turns the errors that mean "the volume is damaged" into a refusal and
/// leaves the others (a failed read) as they are.
fn damaged<T>(r: Result<T>, reason: &'static str) -> Result<T> {
    r.map_err(|e| match e {
        Error::Corrupt(_) | Error::NotFound { .. } | Error::OutOfBounds { .. } => refuse(reason),
        other => other,
    })
}

/// Everything the writer needs to be true of a volume before it writes.
/// Returns `Err(Error::ReadOnly { reason })` for the first thing that is not,
/// and another error only when a read fails.
pub fn preflight(fs: &Ntfs) -> Result<()> {
    preflight_with(fs, false)
}

/// [`preflight`], with the backup boot sector BitLocker leaves (all `0x57`)
/// accepted when `under_bitlocker` is true: only the caller knows the volume
/// is the decrypted view of a BitLocker volume.
fn preflight_with(fs: &Ntfs, under_bitlocker: bool) -> Result<()> {
    before_the_space_maps(fs, under_bitlocker)?;
    mft_bitmap_covers_used_records(fs)
}

/// The preflight of a writer that repairs: everything but the `$MFT:$BITMAP` probe, which
/// its own scan of every record replaces. `reserved` is what BitLocker owns, when the
/// volume is under it.
pub(super) fn preflight_for_repair(
    fs: &Ntfs,
    reserved: Option<&[std::ops::Range<u64>]>,
) -> Result<()> {
    before_the_space_maps(fs, reserved.is_some())?;
    match reserved {
        Some(ranges) => fs.check_reserved_in_use(ranges),
        None => Ok(()),
    }
}

/// The checks of the volume's state, in the order the write mount makes them: the mount stops
/// at the first refusal and [`health_of`] collects every one. The second argument is
/// `under_bitlocker`.
const STATE_CHECKS: [fn(&Ntfs, bool) -> Result<()>; 9] = [
    |fs, _| layout(fs),
    |fs, _| version_and_flags(fs),
    |fs, _| system_files_present(fs),
    |fs, _| {
        if upcase_is_usable(fs) {
            Ok(())
        } else {
            Err(refuse(UPCASE))
        }
    },
    |fs, _| log_is_clean(fs),
    |fs, _| {
        if hibernated(fs)? {
            Err(refuse(HIBERNATED))
        } else {
            Ok(())
        }
    },
    |fs, _| mirror_matches(fs),
    backup_boot_sector_matches,
    |fs, _| bitmap_covers_system_files(fs),
];

fn before_the_space_maps(fs: &Ntfs, under_bitlocker: bool) -> Result<()> {
    STATE_CHECKS
        .iter()
        .try_for_each(|check| check(fs, under_bitlocker))
}

/// What a refusal's words mean as a health flag.
fn flag_of(reason: &str) -> HealthFlag {
    match reason {
        DIRTY => HealthFlag::Dirty,
        NOT_SHUT_DOWN => HealthFlag::UnreplayedJournal,
        HIBERNATED => HealthFlag::Hibernated,
        LAYOUT => HealthFlag::ReadOnlyFeature,
        r if r.starts_with(VERSION) => HealthFlag::ReadOnlyFeature,
        r if r.starts_with("Windows ") || r.starts_with("chkdsk ") => HealthFlag::Unfinished,
        _ => HealthFlag::ErrorsRecorded,
    }
}

/// What a write mount would say about `fs` as it is on disk, from the same checks
/// ([`STATE_CHECKS`]); a check that cannot be made leaves the verdict unknown. Two things the
/// write mount can still refuse are left to it: an `$MFT:$BITMAP` that calls a used record
/// free (finding it reads all of `$MFT`; a mount with a journal repairs it), and unusual
/// layouts the writer's own opening finds (a system file, the change journal, the quota
/// database).
pub(crate) fn health_of(fs: &Ntfs) -> VolumeHealth {
    let mut flags: Vec<HealthFlag> = Vec::new();
    let mut refused = None;
    let mut unknown = false;
    // The writer's own opening refuses a resident `$MFT:$BITMAP`, and seeing that is cheap.
    let resident_bitmap: fn(&Ntfs, bool) -> Result<()> = |fs, _| {
        let attrs = damaged(fs.ctx().attributes(0), DAMAGED)?;
        let resident = attrs.iter().any(|a| {
            a.ty == attr::BITMAP && a.name.is_empty() && matches!(a.body, RawBody::Resident(_))
        });
        if resident {
            Err(refuse(LAYOUT))
        } else {
            Ok(())
        }
    };
    for check in STATE_CHECKS.into_iter().chain([resident_bitmap]) {
        match check(fs, false) {
            Ok(()) => {}
            Err(Error::ReadOnly { reason }) => {
                // BitLocker's filled backup sector: only the caller knows the volume is under
                // it, so this cannot say which way the write mount goes.
                if reason == BOOT_BACKUP && backup_boot_sector_matches(fs, true).is_ok() {
                    unknown = true;
                    continue;
                }
                let flag = flag_of(&reason);
                refused.get_or_insert(flag);
                if !flags.contains(&flag) {
                    flags.push(flag);
                }
            }
            Err(_) => unknown = true,
        }
    }
    let write = match refused {
        Some(flag) => WriteVerdict::Refused(flag),
        None if unknown => WriteVerdict::Unknown,
        None => WriteVerdict::Allowed,
    };
    VolumeHealth::new(flags, write)
}

impl Ntfs {
    /// Checks that this volume is one the writer will write; see
    /// [`preflight`]. Reads only.
    pub fn check_writable(&self) -> Result<()> {
        preflight(self)
    }

    /// [`Ntfs::check_writable`] for the decrypted view of a BitLocker volume:
    /// the all-`0x57` backup boot sector BitLocker leaves is accepted, and
    /// `reserved` (the byte ranges BitLocker owns, from
    /// `BitLocker::reserved_ranges`) must be marked used in `$Bitmap`
    /// ([`Ntfs::check_reserved_in_use`]). One call, so neither check can be
    /// left out. [`Ntfs::check_writable`] refuses that backup sector.
    pub fn check_writable_under_bitlocker(&self, reserved: &[std::ops::Range<u64>]) -> Result<()> {
        preflight_with(self, true)?;
        self.check_reserved_in_use(reserved)
    }
}

/// Record and index block sizes the writer handles, and a target that
/// holds the whole volume and its backup boot sector.
fn layout(fs: &Ntfs) -> Result<()> {
    let g = &fs.geo;
    if !matches!(g.record_size, 1024 | 4096) || g.index_block_size != 4096 {
        return Err(refuse(LAYOUT));
    }
    // The backup boot sector is the sector after the volume's last sector.
    let need = g.volume_bytes.checked_add(u64::from(g.bytes_per_sector));
    if need.is_none_or(|n| fs.source.len() < n) {
        return Err(refuse(SHORT));
    }
    Ok(())
}

/// The volume has its own 65,536-unit `$UpCase`, and it folds the ASCII
/// letters as every Windows table does (a table of zeros has the right size
/// and would order every name the same).
fn upcase_is_usable(fs: &Ntfs) -> bool {
    fs.upcase.is_volume_table()
        && (0u16..0x80).all(|u| {
            let want = if (0x61..=0x7A).contains(&u) {
                u.saturating_sub(0x20)
            } else {
                u
            };
            fs.upcase.fold(u) == want
        })
}

fn version_and_flags(fs: &Ntfs) -> Result<()> {
    let state: VolumeState = damaged(fs.volume_state(), MISSING)?;
    if (state.major, state.minor) != (3, 1) {
        return Err(refuse(format!(
            "{VERSION} ({}.{}) is read-only in Disk Atlas",
            state.major, state.minor
        )));
    }
    let specific: [(u16, &'static str); 5] = [
        (volinfo::FLAG_DIRTY, DIRTY),
        (
            volinfo::FLAG_RESIZE_LOG_FILE,
            "Windows has a pending resize of this volume's log file: run chkdsk on Windows first",
        ),
        (
            volinfo::FLAG_UPGRADE_ON_MOUNT,
            "Windows has a pending upgrade of this volume: mount it on Windows first",
        ),
        (
            volinfo::FLAG_DELETE_USN_UNDERWAY,
            "Windows is deleting this volume's change journal: run chkdsk on Windows first",
        ),
        (
            volinfo::FLAG_CHKDSK_UNDERWAY,
            "chkdsk was running on this volume and did not finish: run chkdsk on Windows again",
        ),
    ];
    for (flag, reason) in specific {
        if state.has(flag) {
            return Err(refuse(reason));
        }
    }
    Ok(())
}

/// True when record `n` exists and is in use.
fn in_use(fs: &Ntfs, n: u64) -> bool {
    fs.ctx().record(n).is_ok_and(|(_, h)| h.flags & IN_USE != 0)
}

/// The names and record numbers in `$Extend`'s index.
#[cfg(test)]
pub(super) fn extend_children_for_tests(fs: &Ntfs) -> Result<Vec<(String, u64)>> {
    extend_children(fs)
}

/// The names and record numbers in `$Extend`'s index.
pub(crate) fn extend_children(fs: &Ntfs) -> Result<Vec<(String, u64)>> {
    let tree = fs.tree_of(NodeId(EXTEND_RECORD))?;
    let mut walker = Walker::new(tree);
    let mut out = Vec::new();
    while let Some(found) = walker.next_entry()? {
        if out.len() >= MAX_EXTEND_CHILDREN {
            break;
        }
        out.push((walker.name.clone(), found.file_ref & record::REF_MASK));
    }
    Ok(out)
}

fn system_files_present(fs: &Ntfs) -> Result<()> {
    if !in_use(fs, SECURE_RECORD) || !in_use(fs, EXTEND_RECORD) {
        return Err(refuse(MISSING));
    }
    let children = damaged(extend_children(fs), MISSING)?;
    let reparse = children
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("$Reparse"));
    match reparse {
        Some((_, n)) if in_use(fs, *n) => Ok(()),
        _ => Err(refuse(MISSING)),
    }
}

fn log_is_clean(fs: &Ntfs) -> Result<()> {
    // A volume read through a replay is one Windows did not close, whatever its log says now.
    if fs.log_status() != crate::LogStatus::Clean {
        return Err(refuse(NOT_SHUT_DOWN));
    }
    let node = damaged(fs.ctx().load(LOG_RECORD), NOT_SHUT_DOWN)?;
    let Some(data) = node.data else {
        return Err(refuse(NOT_SHUT_DOWN));
    };
    match logfile::check(&*data.source())? {
        LogState::Reset | LogState::Clean => Ok(()),
        LogState::NotClean(_) => Err(refuse(NOT_SHUT_DOWN)),
    }
}

/// True when the root has a `hiberfil.sys` whose first bytes say `hibr`
/// (any case): Windows hibernated, or Fast Startup saved the kernel there.
fn hibernated(fs: &Ntfs) -> Result<bool> {
    let tree: Tree = damaged(fs.tree_of(NodeId(ROOT_RECORD)), MISSING)?;
    let want: Vec<u16> = "hiberfil.sys".encode_utf16().collect();
    let found = if tree.is_file_name_collation() {
        index::lookup(&tree, &fs.upcase, &want)?
    } else {
        index::lookup_scan(&tree, &fs.upcase, &want)?
    };
    let Some(number) = found else {
        return Ok(false);
    };
    let node = damaged(fs.ctx().load(number), DAMAGED)?;
    let Some(data) = node.data else {
        return Ok(false);
    };
    if data.len() < 4 {
        return Ok(false);
    }
    let mut head = [0u8; 4];
    data.source().read_at(0, &mut head)?;
    Ok(head.eq_ignore_ascii_case(b"hibr"))
}

/// Record `n` of `$MFT` read raw (its fixups not applied).
pub(super) fn raw_mft_record(fs: &Ntfs, n: u64) -> Result<Vec<u8>> {
    let size = u64::from(fs.geo.record_size);
    let at = n.checked_mul(size).ok_or(Error::NotFound { node: n })?;
    let mut buf = vec![0u8; le::to_usize(size, "NTFS $MFT", "record size")?];
    fs.mft.read_at(at, &mut buf)?;
    Ok(buf)
}

pub(crate) fn mirror_matches(fs: &Ntfs) -> Result<()> {
    let node = damaged(fs.ctx().load(MIRROR_RECORD), MIRROR)?;
    let Some(mirror) = node.data else {
        return Err(refuse(MIRROR));
    };
    let size = u64::from(fs.geo.record_size);
    let count = mirror
        .len()
        .checked_div(size)
        .unwrap_or(0)
        .min(MAX_MIRROR_RECORDS);
    if count == 0 {
        return Err(refuse(MIRROR));
    }
    let source = mirror.source();
    for n in 0..count {
        let mut copy = vec![0u8; le::to_usize(size, "NTFS $MFTMirr", "record size")?];
        source.read_at(n.saturating_mul(size), &mut copy)?;
        let mut original = damaged(raw_mft_record(fs, n), MIRROR)?;
        let loc = Location::Object(n);
        for buf in [&mut original, &mut copy] {
            damaged(record::apply_fixups(buf, 0, "NTFS $MFTMirr", loc), MIRROR)?;
            // The update sequence number is a property of each copy's last
            // write, not of the record's content: leave it out of the
            // comparison. (apply_fixups checked the array offset.)
            let array = usize::from(le::u16_at(buf, 4)?);
            if let Some(usn) = buf.get_mut(array..array.saturating_add(2)) {
                usn.fill(0);
            }
        }
        if original != copy {
            return Err(refuse(MIRROR));
        }
    }
    Ok(())
}

/// What BitLocker leaves in the last sector of a volume it encrypts, where
/// the backup boot sector was: every byte `0x57` (`W`). Measured on volumes
/// Windows encrypted (all four methods); chkdsk accepts them, so the writer
/// does too, but only when the caller says the volume is under BitLocker
/// (Julian, e1130070942521): no other volume was measured with it, so a plain
/// volume with that last sector stays read-only.
const BITLOCKER_BACKUP_FILL: u8 = 0x57;

pub(crate) fn backup_boot_sector_matches(fs: &Ntfs, under_bitlocker: bool) -> Result<()> {
    let mut sector = [0u8; boot::BOOT_LEN];
    fs.source.read_at(fs.geo.volume_bytes, &mut sector)?;
    if under_bitlocker && sector.iter().all(|&b| b == BITLOCKER_BACKUP_FILL) {
        return Ok(());
    }
    match boot::parse(&sector) {
        Ok(backup) if backup == fs.geo => Ok(()),
        _ => Err(refuse(BOOT_BACKUP)),
    }
}

impl Ntfs {
    /// Checks that every cluster that touches one of `ranges` (byte ranges of
    /// this volume) is marked used in `$Bitmap`. A volume under BitLocker
    /// has space the encryption owns (the three FVE metadata blocks and the
    /// stored copy of the first sectors): Windows accounts for it as files in
    /// `System Volume Information`, measured on volumes it made. Writing
    /// through BitLocker is only safe when this holds, because the writer
    /// would otherwise hand that space to a new file.
    pub fn check_reserved_in_use(&self, ranges: &[std::ops::Range<u64>]) -> Result<()> {
        let cluster = u64::from(self.geo.cluster_size).max(1);
        let bitmap = damaged(self.bitmap(), FREE_MAP)?;
        let mut piece = Vec::new();
        for r in ranges {
            if r.end <= r.start {
                continue;
            }
            let lcn = r.start.checked_div(cluster).unwrap_or(0);
            let end = r.end.div_ceil(cluster);
            if end > self.geo.volume_bytes.div_ceil(cluster) {
                return Err(refuse(RESERVED));
            }
            let used = damaged(count_set(&*bitmap, lcn, end, &mut piece), FREE_MAP)?;
            if used != end.saturating_sub(lcn) {
                return Err(refuse(RESERVED));
            }
        }
        Ok(())
    }
}

pub(super) fn source_of(body: &RawBody) -> Arc<dyn BlockSource> {
    match body {
        RawBody::Resident(v) => Arc::new(Resident(v.clone())),
        RawBody::NonResident(f) => f.clone(),
    }
}

/// `$Bitmap` marks every cluster that a system file uses as in use.
fn bitmap_covers_system_files(fs: &Ntfs) -> Result<()> {
    let bitmap = damaged(fs.bitmap(), FREE_MAP)?;
    let mut records: Vec<u64> = METADATA_RECORDS.to_vec();
    records.extend(
        damaged(extend_children(fs), MISSING)?
            .into_iter()
            .map(|(_, n)| n),
    );
    records.sort_unstable();
    records.dedup();
    let mut piece = Vec::new();
    let mut checked = 0usize;
    for n in records {
        // Every one of these records is in use on every volume: one that
        // cannot be read is damage.
        let attrs: Vec<RawAttr> = damaged(fs.ctx().attributes(n), DAMAGED)?;
        for a in &attrs {
            let RawBody::NonResident(file) = &a.body else {
                continue;
            };
            for run in file.runs().runs() {
                let Some(lcn) = run.lcn else { continue };
                checked = checked.saturating_add(1);
                if checked > MAX_RUNS_CHECKED {
                    return Ok(());
                }
                let end = lcn.saturating_add(run.len);
                let used = damaged(count_set(&*bitmap, lcn, end, &mut piece), FREE_MAP)?;
                if used != end.saturating_sub(lcn) {
                    return Err(refuse(FREE_MAP));
                }
            }
        }
    }
    Ok(())
}

/// `$MFT:$BITMAP` marks every record that is in use as in use. Looks at the
/// records the bitmap calls free: at most [`MAX_RECORD_PROBES`] of them.
fn mft_bitmap_covers_used_records(fs: &Ntfs) -> Result<()> {
    let attrs = damaged(fs.ctx().attributes(0), DAMAGED)?;
    let Some(found) = attrs
        .iter()
        .find(|a| a.ty == attr::BITMAP && a.name.is_empty())
    else {
        return Err(refuse(FREE_MAP));
    };
    let source = source_of(&found.body);
    let bytes = source.len().min(MAX_MFT_BITMAP);
    let mut bits = vec![0u8; le::to_usize(bytes, "NTFS $MFT:$BITMAP", "length")?];
    source.read_at(0, &mut bits)?;
    let size = u64::from(fs.geo.record_size);
    let records = fs.mft.len().checked_div(size).unwrap_or(0);
    let is_free = |n: u64| {
        let byte = usize::try_from(n / 8)
            .ok()
            .and_then(|i| bits.get(i))
            .copied()
            .unwrap_or(0);
        byte & (1u8 << (n % 8)) == 0
    };
    // Whole pieces of `$MFT` are read in order, and only the pieces that
    // hold a record the bitmap calls free: sequential reads, no per-record
    // seeks. At most MAX_RECORD_PROBES free records are looked at.
    let per_piece = MFT_PIECE.checked_div(size).unwrap_or(1).max(1);
    let mut piece = vec![0u8; le::to_usize(per_piece.saturating_mul(size), "NTFS $MFT", "piece")?];
    let mut probes = 0u64;
    let mut first = 0u64;
    while first < records {
        let last = first.saturating_add(per_piece).min(records);
        let free: Vec<u64> = (first..last).filter(|&n| is_free(n)).collect();
        if !free.is_empty() {
            let take = le::to_usize(
                last.saturating_sub(first).saturating_mul(size),
                "NTFS $MFT",
                "piece",
            )?;
            let Some(dst) = piece.get_mut(..take) else {
                break;
            };
            fs.mft.read_at(first.saturating_mul(size), dst)?;
            for n in free {
                probes = probes.saturating_add(1);
                if probes > MAX_RECORD_PROBES {
                    return Ok(());
                }
                let at = le::to_usize(
                    n.saturating_sub(first).saturating_mul(size),
                    "NTFS $MFT",
                    "record",
                )?;
                // `FILE` and the in-use flag (offset 0x16); both sit in the
                // first stride, which the fixups never touch.
                let head = le::bytes(dst, at, 0x18)?;
                if head.starts_with(b"FILE") && le::u16_at(head, 0x16)? & IN_USE != 0 {
                    return Err(refuse(FREE_MAP));
                }
            }
        }
        first = last;
    }
    Ok(())
}
