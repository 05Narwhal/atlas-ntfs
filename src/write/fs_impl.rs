// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `NtfsWrite` as a `FileSystem` (the reader answers) and a
//! `FileSystemWrite` (the writer, one transaction per call).

use std::borrow::Cow;
use std::ops::{ControlFlow, Range};
use std::sync::{Arc, TryLockError};

use super::engine::NtfsWrite;
use super::ops::{Carry, FIRST_USER, ROOT, What, restriction};
use atlas_fs_core::capability::Capabilities;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    AllocationMap, Allowed, ApplySecurity, DirStream, Extent, FileAttributes, FileSystem,
    FileSystemWrite, HealthFlag, LinkKind, Metadata, NewFile, NewTimes, NodeId, NodeKind,
    ScanEntry, ScanSummary, SetTimes, Stream, VolumeHealth, VolumeIdentity, VolumeInfo, VolumeUuid,
    WriteSupport, XattrInfo,
};
use atlas_fs_core::io::block::BlockSource;

const FAILED_REASON: &str =
    "a write to this volume failed; Windows will check it the next time it is connected";

impl FileSystem for NtfsWrite {
    fn info(&self) -> VolumeInfo {
        self.read().info()
    }

    fn root(&self) -> NodeId {
        self.read().root()
    }

    fn capabilities(&self) -> Option<&'static Capabilities> {
        self.read().capabilities()
    }

    fn volume_uuid(&self) -> Option<VolumeUuid> {
        self.read().volume_uuid()
    }

    fn link_count(&self, node: NodeId) -> Result<Option<u32>> {
        self.read().link_count(node)
    }

    /// The mount passed every check. After a write failed the volume is left marked dirty.
    fn health(&self) -> VolumeHealth {
        let failed = match self.vol.try_lock() {
            Ok(volume) => volume.failed,
            Err(TryLockError::Poisoned(p)) => p.into_inner().failed,
            Err(TryLockError::WouldBlock) => false,
        };
        if failed {
            VolumeHealth::refused(HealthFlag::Dirty)
        } else {
            VolumeHealth::clean()
        }
    }

    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        self.read().metadata(node)
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        self.read().lookup(dir, name)
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        self.read().read_dir(dir)
    }

    fn extents(&self, node: NodeId, stream: Stream) -> Result<Vec<Extent>> {
        self.read().extents(node, stream)
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        self.read().open(node, stream)
    }

    fn xattrs(&self, node: NodeId) -> Result<Vec<XattrInfo>> {
        self.read().xattrs(node)
    }

    fn read_xattr(&self, node: NodeId, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        self.read().read_xattr(node, name, max)
    }

    fn security(&self, node: NodeId) -> Result<Option<Arc<[u8]>>> {
        self.read().security(node)
    }

    fn file_attributes(&self, node: NodeId) -> Result<Option<FileAttributes>> {
        self.read().file_attributes(node)
    }

    fn holes(&self, node: NodeId) -> Result<Vec<Range<u64>>> {
        self.read().holes(node)
    }

    fn allocation_map(&self, buckets: usize) -> Result<AllocationMap> {
        self.read().allocation_map(buckets)
    }

    fn scan(&self, visit: &mut dyn FnMut(ScanEntry<'_>) -> ControlFlow<()>) -> Result<ScanSummary> {
        self.read().scan(visit)
    }

    fn identity(&self) -> Option<VolumeIdentity> {
        self.read().identity()
    }

    fn writer(&self) -> Option<&dyn FileSystemWrite> {
        Some(self)
    }
}

/// A name that listed with U+FFFD is not what is on disk and finds nothing:
/// `Unsupported`, so the caller renames the node instead.
fn as_listed(name: &str) -> Result<()> {
    if name.contains('\u{FFFD}') {
        return Err(Error::unsupported("this name cannot be looked up"));
    }
    Ok(())
}

impl FileSystemWrite for NtfsWrite {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        let n = node.0;
        // A running operation holds the lock: the answer must not wait for it.
        let (failed, rec) = match self.vol.try_lock() {
            Ok(v) => {
                // The whole file: names and a reparse point may be in
                // extension records.
                let rec = v.load_file(n).ok().map(|l| (l.rec, v.up.clone()));
                (v.failed, rec)
            }
            Err(TryLockError::Poisoned(p)) => (p.into_inner().failed, None),
            Err(TryLockError::WouldBlock) => (false, None),
        };
        if failed {
            return WriteSupport::none(FAILED_REASON);
        }
        let no = |reason: &'static str| Allowed::No(Cow::Borrowed(reason));
        let Some((rec, up)) = rec else {
            if n < FIRST_USER && n != ROOT {
                return WriteSupport::none("This is a system file of the volume");
            }
            return WriteSupport {
                links: Allowed::Yes,
                streams: Allowed::Yes,
                ..WriteSupport::all()
            };
        };
        let dir = rec.flags & super::super::record::IS_DIR != 0;
        let with = |what: What| restriction(&rec, what, &up).map_or(Allowed::Yes, no);
        WriteSupport {
            create: if dir {
                with(What::Create)
            } else {
                no("only folders can hold items")
            },
            rename: with(What::Rename),
            remove: with(What::Remove),
            overwrite: if dir {
                no("folders have no data to overwrite")
            } else {
                with(What::Overwrite)
            },
            // The top folder stands for the volume: files on it can have
            // several names, so a caller removes them by name.
            links: if n == ROOT {
                Allowed::Yes
            } else {
                with(What::Link)
            },
            streams: with(What::Streams),
            security: crate::security::write::security_refusal(&rec, n).map_or(Allowed::Yes, no),
            ..WriteSupport::all()
        }
    }

    /// Many new items and renames with one commit per
    /// [`BATCH_OPS`](super::engine::BATCH_OPS): `create_dir`, `create_file`,
    /// `create_file_with`, `rename`, `set_times` and `set_security` of one
    /// item are staged; any other call commits what
    /// is staged first. What is staged is not seen by reads until it is
    /// committed. An operation that fails after it began to change the volume
    /// (a full volume) drops the whole uncommitted group, and `batch` fails.
    fn batch(&self, f: &mut dyn FnMut(&dyn FileSystemWrite) -> Result<()>) -> Result<()> {
        let lost = self.lock().lost;
        let result = f(&Batch(self));
        let mut v = self.lock();
        let end = v.commit_pending(&self.reader);
        let dropped = v.lost != lost;
        drop(v);
        result?;
        end?;
        if dropped {
            return Err(Error::unsupported(
                "the last changes before a failed operation were not saved",
            ));
        }
        Ok(())
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        let mut v = self.lock();
        v.transact(&self.reader, |v| v.do_create_dir(parent.0, name, times))
            .map(NodeId)
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let carry = Carry {
            len,
            times,
            holes: &[],
            compress: None,
            attributes: None,
        };
        let mut v = self.lock();
        v.transact(&self.reader, |v| {
            v.do_create_file(parent.0, name, data, progress, &carry)
        })
        .map(NodeId)
    }

    fn create_file_with(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        spec: &NewFile,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let carry = Carry {
            len: spec.len,
            times: &spec.times,
            holes: &spec.holes,
            compress: spec.compress,
            attributes: spec.attributes.map(|a| a.0),
        };
        let mut v = self.lock();
        v.transact(&self.reader, |v| {
            v.do_create_file(parent.0, name, data, progress, &carry)
        })
        .map(NodeId)
    }

    fn set_attributes(&self, node: NodeId, attributes: FileAttributes) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        // The old data, in case compressing or uncompressing rewrites it
        // (a folder has none).
        let old = self.read().open(node, Stream::Data).ok();
        v.transact(&self.reader, |v| {
            v.do_set_attributes(node.0, attributes.0, old)
        })
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| {
            v.do_overwrite(node.0, data, len, times, progress)
        })
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| {
            v.do_rename(node.0, new_parent.0, new_name)
        })
    }

    fn write_xattr(
        &self,
        node: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| {
            v.do_write_xattr(node.0, name, data, len, progress)
        })
    }

    fn remove_xattr(&self, node: NodeId, name: &str) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| v.do_remove_xattr(node.0, name))
    }

    fn link(&self, node: NodeId, new_parent: NodeId, name: &str) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| v.do_link(node.0, new_parent.0, name))
    }

    fn create_link(
        &self,
        parent: NodeId,
        name: &str,
        target: &str,
        kind: LinkKind,
        times: &NewTimes,
    ) -> Result<NodeId> {
        let mut v = self.lock();
        v.transact(&self.reader, |v| {
            v.do_create_link(parent.0, name, target, kind, times)
        })
        .map(NodeId)
    }

    fn rename_name(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
    ) -> Result<()> {
        as_listed(name)?;
        self.lock().commit_pending(&self.reader)?;
        let node = self.read().lookup(parent, name).ok().flatten();
        let mut v = self.lock();
        if let Some(node) = node {
            v.room_for(&self.reader, node.0)?;
        }
        v.transact(&self.reader, |v| {
            v.do_rename_name(parent.0, name, new_parent.0, new_name)
        })
    }

    fn remove_name(&self, parent: NodeId, name: &str) -> Result<()> {
        self.lock().commit_pending(&self.reader)?;
        // The item the name is of, for the room its record needs (a missing
        // name is the operation's own error).
        let node = self.read().lookup(parent, name).ok().flatten();
        let mut v = self.lock();
        if let Some(node) = node {
            v.room_for(&self.reader, node.0)?;
        }
        v.transact(&self.reader, |v| v.do_remove_name(parent.0, name))
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        let mut v = self.lock();
        v.transact(&self.reader, |v| v.do_remove(node.0))
    }

    fn set_times(&self, node: NodeId, times: &SetTimes) -> Result<()> {
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| v.do_set_times(node.0, times))
    }

    /// One item at a time: replacing the permissions of everything below a
    /// folder is a walk with progress, which the caller runs.
    fn set_security(&self, node: NodeId, descriptor: &[u8], apply: ApplySecurity) -> Result<()> {
        self.lock().commit_pending(&self.reader)?;
        if apply == ApplySecurity::ThisItemAndInheritors
            && self.read().metadata(node)?.kind == NodeKind::Directory
        {
            return Err(Error::unsupported(
                "the items below are changed one at a time",
            ));
        }
        let mut v = self.lock();
        v.room_for(&self.reader, node.0)?;
        v.transact(&self.reader, |v| v.do_set_security(node.0, descriptor))
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let mut v = self.lock();
        v.commit_pending(&self.reader)?;
        v.check_name(parent.0, name)
    }

    fn close(&self) -> Result<()> {
        self.lock().close(&self.reader)
    }
}

/// The writer [`NtfsWrite::batch`] hands to its caller.
struct Batch<'a>(&'a NtfsWrite);

impl Batch<'_> {
    fn flush(&self) -> Result<()> {
        self.0.lock().commit_pending(&self.0.reader)
    }

    fn create(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        carry: &Carry<'_>,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let mut v = self.0.lock();
        v.batched(&self.0.reader, |v| {
            v.do_create_file(parent.0, name, data, progress, carry)
        })
        .map(NodeId)
    }
}

impl FileSystemWrite for Batch<'_> {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        // A failed commit shows as "failed" in the answer.
        let _ = self.flush();
        self.0.write_support(node)
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        let mut v = self.0.lock();
        v.batched(&self.0.reader, |v| v.do_create_dir(parent.0, name, times))
            .map(NodeId)
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let carry = Carry {
            len,
            times,
            holes: &[],
            compress: None,
            attributes: None,
        };
        self.create(parent, name, data, &carry, progress)
    }

    fn create_file_with(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        spec: &NewFile,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let carry = Carry {
            len: spec.len,
            times: &spec.times,
            holes: &spec.holes,
            compress: spec.compress,
            attributes: spec.attributes.map(|a| a.0),
        };
        self.create(parent, name, data, &carry, progress)
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let mut v = self.0.lock();
        v.batched(&self.0.reader, |v| {
            v.do_rename(node.0, new_parent.0, new_name)
        })
    }

    fn rename_name(
        &self,
        parent: NodeId,
        name: &str,
        new_parent: NodeId,
        new_name: &str,
    ) -> Result<()> {
        as_listed(name)?;
        let mut v = self.0.lock();
        v.batched(&self.0.reader, |v| {
            v.do_rename_name(parent.0, name, new_parent.0, new_name)
        })
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        self.0.overwrite(node, data, len, times, progress)
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        self.0.remove(node)
    }

    fn set_attributes(&self, node: NodeId, attributes: FileAttributes) -> Result<()> {
        self.0.set_attributes(node, attributes)
    }

    fn set_security(&self, node: NodeId, descriptor: &[u8], apply: ApplySecurity) -> Result<()> {
        if apply != ApplySecurity::ThisItem {
            return self.0.set_security(node, descriptor, apply);
        }
        let mut v = self.0.lock();
        v.batched(&self.0.reader, |v| v.do_set_security(node.0, descriptor))
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        self.0.check_name(parent, name)
    }

    // The rest of the interface commits what is staged and goes to the volume,
    // so an operation the writer gains later behaves the same inside a batch.

    fn write_xattr(
        &self,
        node: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        self.flush()?;
        self.0.write_xattr(node, name, data, len, progress)
    }

    fn remove_xattr(&self, node: NodeId, name: &str) -> Result<()> {
        self.flush()?;
        self.0.remove_xattr(node, name)
    }

    fn link(&self, node: NodeId, new_parent: NodeId, name: &str) -> Result<()> {
        self.flush()?;
        self.0.link(node, new_parent, name)
    }

    fn remove_name(&self, parent: NodeId, name: &str) -> Result<()> {
        self.flush()?;
        self.0.remove_name(parent, name)
    }

    fn create_link(
        &self,
        parent: NodeId,
        name: &str,
        target: &str,
        kind: LinkKind,
        times: &NewTimes,
    ) -> Result<NodeId> {
        self.flush()?;
        self.0.create_link(parent, name, target, kind, times)
    }

    fn set_times(&self, node: NodeId, times: &SetTimes) -> Result<()> {
        let mut v = self.0.lock();
        v.batched(&self.0.reader, |v| v.do_set_times(node.0, times))
    }

    fn clone_file(&self, node: NodeId, new_parent: NodeId, name: &str) -> Result<NodeId> {
        self.flush()?;
        self.0.clone_file(node, new_parent, name)
    }

    fn close(&self) -> Result<()> {
        self.0.close()
    }
}
