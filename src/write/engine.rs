// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writable mount (`mount_writable`) and the transaction every operation
//! runs in (design §4): the log reset and the dirty bit on the first write,
//! the commit order of §4.3, the failed flag, `close`.
//!
//! One operation = one transaction. The operation loads the records and
//! indexes it changes into `Txn` (memory only), takes its clusters and
//! records from the allocators (savepoints), streams file data straight into
//! its clusters, and ends in [`Vol::commit`], which writes in this order:
//! file data (already written) → flush → `$Bitmap` and `$MFT:$BITMAP` with
//! the allocations → flush → index blocks and records by priority → flush →
//! frees → flush → `$MFTMirr`. Frees stay withheld in the allocators until
//! then. An error before the first metadata write rolls the allocators back;
//! one after it poisons the writer (every later call says `ReadOnly`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use super::alloc::{Bits, ClusterMap};
use super::index::IndexWriter;
use super::mft::RecordMap;
use super::record::{Rec, Value};
use super::stream::{self, RunsStore, refuse};
use crate::attr;
use crate::boot::Geometry;
use crate::le::other;
use crate::node::RawBody;

use crate::Ntfs;
use crate::runs::Run;
use atlas_fs_core::error::{Error, Location, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use atlas_fs_core::repair::RepairJournal;

const STRUCTURE: &str = "NTFS write";
/// Shown when an earlier commit failed half way.
const FAILED: &str =
    "a write to this volume failed; Windows will check it the next time it is connected";
/// `$Volume`'s dirty flag.
pub const VOLUME_DIRTY: u16 = 0x0001;
/// Ticks between 1601-01-01 and 1970-01-01.
const EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// How the writer is set up.
#[derive(Debug, Clone, Default)]
pub struct WriteOptions {
    /// A fixed "now" (FILETIME) for tests; `None` reads the clock.
    pub fixed_now: Option<u64>,
    /// Largest index `$BITMAP` kept in the record (`None`: 128 bytes); tests
    /// set 0 to exercise the non-resident form.
    pub resident_bitmap_max: Option<usize>,
    /// The byte ranges BitLocker owns when the target is the decrypted view
    /// of a BitLocker volume (`BitLocker::reserved_ranges`): the all-`0x57`
    /// backup boot sector is accepted and the ranges must be in use in
    /// `$Bitmap` (design §9). `None` for a plain volume.
    pub under_bitlocker: Option<Vec<std::ops::Range<u64>>>,
    /// Where a repair inside a write keeps what it changes. `None`: nothing is repaired.
    /// With one, the mount reads every MFT record, and the first write mends the two space
    /// maps (`$Bitmap`, `$MFT:$BITMAP`); see [`atlas_fs_core::repair`].
    pub repair: Option<Arc<dyn RepairJournal>>,
}

impl WriteOptions {
    /// Lets the writer repair the space maps inside its first write, keeping the old
    /// bytes in `journal`.
    #[must_use]
    pub fn with_repair(mut self, journal: Arc<dyn RepairJournal>) -> Self {
        self.repair = Some(journal);
        self
    }
}

/// One write that belongs to the commit.
pub(crate) enum Step {
    /// A record, encoded, at its MFT slot.
    Record(u64, Vec<u8>),
    /// Bytes at an offset of a stream given by its runs (an index block, an
    /// attribute list, an index bitmap): the runs as they stand after this
    /// transaction extended the attribute.
    Runs(Arc<Vec<Run>>, u64, Vec<u8>),
    /// What was written so far reaches the disk before what follows.
    Flush,
}

/// A file as the operation sees it: base and extension records merged.
pub(crate) struct Loaded {
    pub rec: Rec,
    /// The extension records it had, `(number, sequence)`.
    pub exts: Vec<(u64, u16)>,
    /// The old non-resident attribute list's clusters, freed on re-placement.
    pub list_runs: Vec<Run>,
    pub deleted: bool,
    /// The commit priority of its record (5 new, 20 changed, 30 only index
    /// entries removed, 40 freed).
    pub prio: u8,
}

/// The index of a folder being changed.
pub(crate) struct DirIndex {
    pub w: IndexWriter<RunsStore>,
    pub adds: bool,
    pub removes: bool,
    /// The index `$BITMAP` as it was on disk (the union with the new one is
    /// written before the blocks, design §4.3).
    pub old_bitmap: Vec<u8>,
    /// The index's attribute name (`$I30` for folders, `$Q` for quotas).
    pub name: String,
    /// Bytes per index block.
    pub block: u64,
}

/// What one transaction has staged.
#[derive(Default)]
pub(crate) struct Txn {
    pub files: BTreeMap<u64, Loaded>,
    pub dirs: BTreeMap<u64, DirIndex>,
    /// `(priority, step)`; lower priorities are written first.
    pub steps: Vec<(u8, Step)>,
    /// Clusters to free once the metadata is on disk.
    pub free_runs: Vec<Run>,
    /// Records to free once the metadata is on disk.
    pub free_records: Vec<u64>,
    /// Journal events of this transaction (design §6.7).
    pub usn: Vec<super::usn::Event>,
    /// `$Secure`'s `$SII` and `$SDH` when a descriptor is added: record 9
    /// holds two indexes, so they are not in `dirs`.
    pub secure_indexes: Vec<DirIndex>,
    /// This transaction changed what the mount knows about `$Secure`.
    pub secure_touched: bool,
    /// The running operation has started to change what is staged: if it
    /// fails now, the staged changes of earlier operations cannot be kept.
    pub mutating: bool,
}

/// The staged, uncommitted transaction of a batch: the allocator marks it
/// began at, and how many operations it holds.
pub(crate) struct Pending {
    mc: super::alloc::Mark,
    mr: super::mft::Mark,
    ops: usize,
}

/// A batch commits after this many operations.
pub(crate) const BATCH_OPS: usize = 1024;

/// The write state of a volume.
pub(crate) struct Vol {
    pub target: Arc<dyn BlockTarget>,
    pub geo: Geometry,
    pub up: Arc<crate::upcase::Upcase>,
    pub rs: usize,
    pub cs: u64,
    /// `$MFT`'s `$DATA` runs and the `$MFTMirr` runs.
    pub mft_runs: Vec<Run>,
    pub mirror_runs: Vec<Run>,
    pub mirror_bytes: u64,
    pub bitmap_runs: Vec<Run>,
    pub mbitmap_runs: Vec<Run>,
    pub clusters: ClusterMap,
    pub records: RecordMap,
    pub opts: WriteOptions,
    /// The volume's dirty bit is set on disk.
    pub dirty: bool,
    pub failed: bool,
    /// The volume makes DOS names (sampled at mount, design §6.6).
    pub dos_names: bool,
    /// A metadata write of the running commit has reached the disk.
    pub touched: bool,
    pub txn: Txn,
    /// `$MFT` grew in the last commit: the reader is mounted again.
    pub mft_grew: bool,
    /// The record of `$UsnJrnl` when the volume has an active journal.
    pub usn: Option<u64>,
    /// The record of `$Quota` when quota tracking is on.
    pub quota: Option<u64>,
    /// The records of `$Extend\$Reparse` (`$R`) and `$ObjId` (`$O`).
    pub reparse_index: Option<u64>,
    pub objid_index: Option<u64>,
    /// The out-of-date flag is not yet set on disk.
    pub quota_pending: bool,
    /// The running transaction sets it.
    pub quota_staged: bool,
    /// `$Secure` as read on first use.
    pub secure: Option<crate::security::write::SecureState>,
    /// `txn` belongs to a batch and is not committed yet.
    pub pending: Option<Pending>,
    /// Batched transactions whose operations were dropped or not committed.
    pub lost: u64,
    /// What the mount found wrong with the space maps, mended before the first write.
    pub repair: Option<super::repair::Repair>,
}

fn runs_of(body: &RawBody) -> Option<(Vec<Run>, u64)> {
    match body {
        RawBody::NonResident(fd) => Some((fd.runs().runs().to_vec(), fd.len())),
        RawBody::Resident(_) => None,
    }
}

impl Vol {
    fn open(target: Arc<dyn BlockTarget>, fs: &Ntfs, opts: WriteOptions) -> Result<Self> {
        let geo = fs.geo.clone();
        let (rs, cs) = (geo.record_size as usize, u64::from(geo.cluster_size));
        let ctx = fs.ctx();
        let stream_of =
            |n: u64, ty: u32, name: &[u8]| -> Result<(Vec<Run>, u64, Arc<dyn BlockSource>)> {
                let attrs = ctx.attributes(n)?;
                for a in &attrs {
                    if a.ty == ty
                        && a.name == name
                        && let RawBody::NonResident(fd) = &a.body
                    {
                        let src: Arc<dyn BlockSource> = fd.clone();
                        return Ok((fd.runs().runs().to_vec(), fd.len(), src));
                    }
                }
                Err(refuse("A system file has an unusual layout: read-only"))
            };
        let (mft_runs, mft_len, _) = stream_of(0, attr::DATA, &[])?;
        let (mirror_runs, mirror_bytes, _) = stream_of(1, attr::DATA, &[])?;
        let (bitmap_runs, _, bitmap_src) = stream_of(6, attr::DATA, &[])?;
        let (mbitmap_runs, _, mbitmap_src) = stream_of(0, attr::BITMAP, &[])
            .map_err(|_| refuse("The MFT bitmap is resident: unusual volume layout, read-only"))?;
        let mut clusters =
            ClusterMap::new(Bits::new(bitmap_src, geo.cluster_count)?, geo.cluster_count);
        // Metadata files' clusters are never handed out.
        for n in [0u64, 1, 2, 4, 6, 7, 8, 9, 10] {
            let Ok(attrs) = ctx.attributes(n) else {
                continue;
            };
            for a in &attrs {
                if let Some((runs, _)) = runs_of(&a.body) {
                    for r in runs {
                        if let Some(lcn) = r.lcn {
                            clusters.protect(lcn, r.len)?;
                        }
                    }
                }
            }
        }
        let mft_end = mft_runs
            .iter()
            .filter_map(|r| r.lcn.map(|l| l.saturating_add(r.len)))
            .max()
            .unwrap_or(0);
        let (zs, zl) = ClusterMap::default_zone(mft_end, geo.cluster_count);
        clusters.set_zone(zs, zl);
        let records = RecordMap::new(
            mbitmap_src,
            mft_len.checked_div(u64::from(geo.record_size)).unwrap_or(0),
        )?;
        let flags = fs.volume_state()?.flags;
        Ok(Self {
            target,
            geo,
            up: fs.upcase.clone(),
            rs,
            cs,
            mft_runs,
            mirror_runs,
            mirror_bytes,
            bitmap_runs,
            mbitmap_runs,
            clusters,
            records,
            opts,
            dirty: flags & VOLUME_DIRTY != 0,
            failed: false,
            dos_names: false,
            touched: false,
            txn: Txn::default(),
            mft_grew: false,
            usn: None,
            quota: None,
            reparse_index: None,
            objid_index: None,
            quota_pending: false,
            quota_staged: false,
            secure: None,
            pending: None,
            lost: 0,
            repair: None,
        })
    }

    /// The FILETIME of now.
    pub fn now(&self) -> u64 {
        if let Some(t) = self.opts.fixed_now {
            return t;
        }
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        EPOCH_TICKS
            .saturating_add(d.as_secs().saturating_mul(10_000_000))
            .saturating_add(u64::from(d.subsec_nanos()) / 100)
    }

    fn flush(&self) -> Result<()> {
        self.target.flush()
    }

    /// The bytes of record `n` as they are on disk (fixups still in).
    pub fn read_raw(&self, n: u64) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.rs];
        let at = n
            .checked_mul(self.rs as u64)
            .ok_or_else(|| other(STRUCTURE, Location::Object(n), "record offset overflows"))?;
        stream::read(&*self.target, &self.mft_runs, self.cs, at, &mut buf)
            .map_err(|_| Error::NotFound { node: n })?;
        Ok(buf)
    }

    pub(crate) fn write_record_at(&self, n: u64, bytes: &[u8]) -> Result<()> {
        self.write_record(n, bytes)
    }

    fn write_record(&self, n: u64, bytes: &[u8]) -> Result<()> {
        let at = n.saturating_mul(self.rs as u64);
        stream::write(&*self.target, &self.mft_runs, self.cs, at, bytes)
    }

    /// Writes record `n` and, for the first four, its mirror copy.
    pub(crate) fn write_record_mirrored(&self, n: u64, bytes: &[u8]) -> Result<()> {
        self.write_record(n, bytes)?;
        if self.mirrored(n) {
            let at = n.saturating_mul(self.rs as u64);
            if at.saturating_add(self.rs as u64) <= self.mirror_len() {
                stream::write(&*self.target, &self.mirror_runs, self.cs, at, bytes)?;
            }
        }
        Ok(())
    }

    /// Bytes of `$MFTMirr`'s data: its real size (4 records on Windows' volumes, a
    /// whole cluster of records on 64 KiB-cluster volumes made by mkntfs).
    fn mirror_len(&self) -> u64 {
        self.mirror_bytes
    }

    /// True when record `n` has a copy in `$MFTMirr`.
    fn mirrored(&self, n: u64) -> bool {
        n.saturating_add(1).saturating_mul(self.rs as u64) <= self.mirror_len()
    }

    /// Writes the dirty pieces of both bitmaps.
    fn write_bitmaps(&mut self) -> Result<()> {
        for (off, bytes) in self.clusters.take_dirty() {
            stream::write(&*self.target, &self.bitmap_runs, self.cs, off, &bytes)?;
        }
        for (off, bytes) in self.records.take_dirty() {
            stream::write(&*self.target, &self.mbitmap_runs, self.cs, off, &bytes)?;
        }
        Ok(())
    }

    /// Sets or clears the dirty flag of `$Volume` (record 3 and its mirror).
    fn set_dirty_flag(&mut self, on: bool) -> Result<()> {
        let mut raw = self.read_raw(3)?;
        let mut rec = Rec::parse(&mut raw, 3)?;
        let mut done = false;
        for a in &mut rec.attrs {
            if a.ty == attr::VOLUME_INFORMATION
                && let Value::Resident { data, .. } = &mut a.value
                && let Some(f) = data.get_mut(10..12)
                && let Ok(cur) = <[u8; 2]>::try_from(&*f)
            {
                let flags = u16::from_le_bytes(cur);
                let flags = if on {
                    flags | VOLUME_DIRTY
                } else {
                    flags & !VOLUME_DIRTY
                };
                f.copy_from_slice(&flags.to_le_bytes());
                done = true;
            }
        }
        if !done {
            return Err(other(
                STRUCTURE,
                Location::Object(3),
                "no $VOLUME_INFORMATION",
            ));
        }
        let bytes = rec.encode(self.rs)?;
        self.write_record_mirrored(3, &bytes)?;
        self.flush()?;
        self.dirty = on;
        Ok(())
    }

    /// The first write of any operation: the dirty bit. `$LogFile` is not
    /// touched: the mount refused a log that is not clean, we add no log
    /// records, and Windows rejects a log emptied by anyone else on a
    /// read-only mount (design §4.1, measured in N7).
    pub fn ensure_dirty(&mut self) -> Result<()> {
        if !self.dirty {
            self.set_dirty_flag(true)?;
        }
        Ok(())
    }

    /// Flush everything and clear the dirty bit.
    pub fn close(&mut self, reader: &RwLock<Ntfs>) -> Result<()> {
        self.commit_pending(reader)?;
        if self.failed {
            return Err(refuse(FAILED));
        }
        if self.dirty {
            self.flush()?;
            if let Err(e) = self.set_dirty_flag(false) {
                self.failed = true;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Runs `f` as one transaction and commits it. A pending batch is
    /// committed first.
    pub fn transact<T>(
        &mut self,
        reader: &RwLock<Ntfs>,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.commit_pending(reader)?;
        let (mc, mr) = self.begin(reader)?;
        let value = match f(self) {
            Ok(v) => v,
            Err(e) => {
                self.abandon(mc, mr);
                return Err(e);
            }
        };
        self.seal(reader, mc, mr)?;
        Ok(value)
    }

    /// Starts an empty transaction, with room in `$MFT` for it.
    fn begin(&mut self, reader: &RwLock<Ntfs>) -> Result<(super::alloc::Mark, super::mft::Mark)> {
        if self.failed {
            return Err(refuse(FAILED));
        }
        // Before anything is allocated from maps that may be wrong.
        self.run_repair(reader)?;
        self.ensure_free_records(reader)?;
        self.txn = Txn::default();
        self.touched = false;
        self.mft_grew = false;
        Ok((self.clusters.mark(), self.records.mark()))
    }

    /// Commits what is staged; on a failure before the first write the
    /// allocations since the marks are given back.
    fn seal(
        &mut self,
        reader: &RwLock<Ntfs>,
        mc: super::alloc::Mark,
        mr: super::mft::Mark,
    ) -> Result<()> {
        if let Err(e) = self.prepare() {
            self.abandon(mc, mr);
            return Err(e);
        }
        let mut guard = reader.write().unwrap_or_else(PoisonError::into_inner);
        let secured = self.txn.secure_touched;
        match self.commit() {
            Ok(()) => {
                if self.quota_staged {
                    self.quota_pending = false;
                    self.quota_staged = false;
                }
                self.refresh(&mut guard)?;
                if secured {
                    guard.forget_secure();
                }
                Ok(())
            }
            Err(e) => {
                if self.touched {
                    self.failed = true;
                } else {
                    self.abandon(mc, mr);
                }
                Err(e)
            }
        }
    }

    /// Runs `f` as one operation of a batch: staged, committed with the
    /// others. An operation that fails before it changed anything leaves the
    /// earlier ones staged; one that fails later drops them all (`lost`).
    pub fn batched<T>(
        &mut self,
        reader: &RwLock<Ntfs>,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        // `$MFT` grows only between commits, so room is made by committing.
        if self.pending.is_some() && !self.records.has_free_n(super::grow::FREE_RECORDS_WANTED)? {
            self.commit_pending(reader)?;
        }
        if self.pending.is_none() {
            let (mc, mr) = self.begin(reader)?;
            self.pending = Some(Pending { mc, mr, ops: 0 });
        }
        let (mc, mr) = (self.clusters.mark(), self.records.mark());
        let files: Vec<u64> = self.txn.files.keys().copied().collect();
        let dirs: Vec<u64> = self.txn.dirs.keys().copied().collect();
        let (events, freed) = (self.txn.usn.len(), self.txn.free_runs.len());
        self.txn.mutating = false;
        match f(self) {
            Ok(value) => {
                let full = self.pending.as_mut().is_some_and(|p| {
                    p.ops = p.ops.saturating_add(1);
                    p.ops >= BATCH_OPS
                });
                if full {
                    self.commit_pending(reader)?;
                }
                Ok(value)
            }
            Err(e) => {
                if self.txn.mutating {
                    if let Some(p) = self.pending.take() {
                        self.abandon(p.mc, p.mr);
                        self.lost = self.lost.saturating_add(1);
                    }
                } else {
                    // Only reads and new clusters: undo just this operation.
                    let _ = self.clusters.rollback(mc);
                    let _ = self.records.rollback(mr);
                    self.txn.files.retain(|n, _| files.binary_search(n).is_ok());
                    self.txn.dirs.retain(|n, _| dirs.binary_search(n).is_ok());
                    self.txn.usn.truncate(events);
                    self.txn.free_runs.truncate(freed);
                }
                Err(e)
            }
        }
    }

    /// Commits the batch's staged operations, if any.
    pub fn commit_pending(&mut self, reader: &RwLock<Ntfs>) -> Result<()> {
        let Some(p) = self.pending.take() else {
            return Ok(());
        };
        let result = if self.failed {
            Err(refuse(FAILED))
        } else {
            self.seal(reader, p.mc, p.mr)
        };
        if result.is_err() {
            self.lost = self.lost.saturating_add(1);
        }
        result
    }

    fn abandon(&mut self, mc: super::alloc::Mark, mr: super::mft::Mark) {
        // Rolling back bits this transaction set cannot fail.
        let _ = self.clusters.rollback(mc);
        let _ = self.records.rollback(mr);
        self.quota_staged = false;
        if self.txn.secure_touched {
            self.secure = None;
        }
        self.txn = Txn::default();
    }

    /// Builds every step from the loaded files and indexes (memory only).
    fn prepare(&mut self) -> Result<()> {
        self.stage_quota()?;
        self.finish_indexes()?;
        self.stage_usn()?;
        self.place_files()
    }

    /// The writes of one commit, in the order of design §4.3.
    fn commit(&mut self) -> Result<()> {
        // From the first write of any kind a failure poisons the writer.
        self.touched = true;
        self.ensure_dirty()?;
        // 1. File data is on disk already (streamed by the operation).
        self.flush()?;
        // 2. The allocations.
        self.write_bitmaps()?;
        self.flush()?;
        // 3. Index blocks, then records, by priority.
        let mut steps = std::mem::take(&mut self.txn.steps);
        steps.sort_by_key(|(p, _)| *p);
        let mut mirror: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut secure_pending = self.txn.secure_touched;
        for (prio, step) in &steps {
            // A new descriptor's indexes are on disk before anything carries
            // its id.
            if secure_pending && *prio > crate::security::write::P_SECURE_RECORD {
                self.flush()?;
                secure_pending = false;
            }
            match step {
                Step::Runs(runs, at, bytes) => {
                    stream::write(&*self.target, runs, self.cs, *at, bytes)?;
                }
                Step::Record(n, bytes) => {
                    self.write_record(*n, bytes)?;
                    if self.mirrored(*n) {
                        mirror.insert(*n, bytes.clone());
                    }
                }
                Step::Flush => self.flush()?,
            }
        }
        self.flush()?;
        // 4. The frees.
        let free_runs = std::mem::take(&mut self.txn.free_runs);
        let free_records = std::mem::take(&mut self.txn.free_records);
        if !free_runs.is_empty() || !free_records.is_empty() {
            self.clusters.free(&free_runs)?;
            for n in &free_records {
                self.records.free(*n)?;
            }
        }
        self.clusters.commit_frees()?;
        self.records.commit_frees()?;
        self.clusters.finish();
        self.records.finish();
        self.write_bitmaps()?;
        self.flush()?;
        // 5. The mirror.
        if !mirror.is_empty() {
            for (n, bytes) in &mirror {
                let at = n.saturating_mul(self.rs as u64);
                if at.saturating_add(self.rs as u64) <= self.mirror_len() {
                    stream::write(&*self.target, &self.mirror_runs, self.cs, at, bytes)?;
                }
            }
            self.flush()?;
        }
        self.txn = Txn::default();
        Ok(())
    }

    /// Brings the reader up to date with what was written.
    pub(super) fn refresh(&mut self, reader: &mut Ntfs) -> Result<()> {
        // The write may have taken or freed records.
        reader.records = std::sync::OnceLock::new();
        if self.mft_grew {
            let keys = Arc::clone(&reader.keys);
            *reader = crate::mount_raw(reader.source.clone())?;
            reader.keys = keys;
        } else {
            let free = self.clusters.free_clusters()?;
            reader.info.free_bytes = Some(free.saturating_mul(self.cs));
        }
        Ok(())
    }
}

/// A volume mounted for writing. Reads and operations may come from any thread.
pub struct NtfsWrite {
    pub(crate) vol: Mutex<Vol>,
    pub(crate) reader: RwLock<Ntfs>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NtfsWrite>();
};

/// Mounts the NTFS volume in `target` for writing: the read mount, then every
/// refusal of [`super::volume::preflight`]. Nothing is written by the mount.
pub fn mount_writable(target: Arc<dyn BlockTarget>, opts: WriteOptions) -> Result<NtfsWrite> {
    let source: Arc<dyn BlockSource> = target.clone();
    let reader = crate::mount_raw(source)?;
    let repair = match &opts.repair {
        // The repair's scan reads every record, and decides about `$MFT:$BITMAP` itself.
        Some(journal) => {
            super::volume::preflight_for_repair(&reader, opts.under_bitlocker.as_deref())?;
            super::repair::plan(
                &reader,
                Arc::clone(journal),
                opts.under_bitlocker.as_deref(),
            )?
        }
        None => {
            match &opts.under_bitlocker {
                Some(reserved) => reader.check_writable_under_bitlocker(reserved)?,
                None => reader.check_writable()?,
            }
            None
        }
    };
    let mut vol = Vol::open(target, &reader, opts)?;
    vol.repair = repair;
    vol.dos_names = super::dos::volume_makes_dos_names(&reader)?;
    vol.probe_extend(&reader)?;
    Ok(NtfsWrite {
        vol: Mutex::new(vol),
        reader: RwLock::new(reader),
    })
}

impl NtfsWrite {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Vol> {
        self.vol.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Chooses where encrypted (EFS) files get their keys from; see
    /// [`Ntfs::set_key_provider`]. The choice survives the re-mounts a write causes.
    pub fn set_key_provider(&self, provider: Option<Arc<dyn crate::efs::KeyProvider>>) {
        self.read().set_key_provider(provider);
    }

    /// What an encrypted file's `$EFS` stream says; see [`Ntfs::efs_info`].
    pub fn efs_info(&self, node: atlas_fs_core::fs::NodeId) -> Result<Option<crate::efs::EfsInfo>> {
        self.read().efs_info(node)
    }

    /// Whether the key provider has a key for an encrypted file; see [`Ntfs::efs_access`].
    pub fn efs_access(
        &self,
        node: atlas_fs_core::fs::NodeId,
    ) -> Result<Option<crate::efs::Access>> {
        self.read().efs_access(node)
    }

    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Ntfs> {
        self.reader.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[allow(dead_code)]
    pub(crate) fn read_mut(&self) -> RwLockWriteGuard<'_, Ntfs> {
        self.reader.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// True while the volume's dirty bit is set on disk.
    pub fn is_dirty(&self) -> bool {
        self.lock().dirty
    }
}
