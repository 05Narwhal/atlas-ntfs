// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! `NtfsWrite` as a `FileSystem` (the reader answers) and a
//! `FileSystemWrite` (the writer, one transaction per call).

use std::borrow::Cow;
use std::ops::ControlFlow;
use std::sync::{Arc, TryLockError};

use super::engine::NtfsWrite;
use super::ops::{Carry, FIRST_USER, ROOT, What, restriction};
use super::record::Rec;
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    AllocationMap, Allowed, ApplySecurity, DirStream, Extent, FileAttributes, FileSystem,
    FileSystemWrite, Metadata, NewFile, NewTimes, NodeId, NodeKind, ScanEntry, ScanSummary, Stream,
    VolumeIdentity, VolumeInfo, WriteSupport, XattrInfo,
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

impl FileSystemWrite for NtfsWrite {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        let n = node.0;
        // A running operation holds the lock: the answer must not wait for it.
        let (failed, rec) = match self.vol.try_lock() {
            Ok(v) => {
                let rec = v
                    .read_raw(n)
                    .ok()
                    .and_then(|mut raw| Rec::parse(&mut raw, n).ok())
                    .map(|r| (r, v.up.clone()));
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
            return WriteSupport::all();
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
            security: crate::security::write::security_refusal(&rec, n).map_or(Allowed::Yes, no),
            ..WriteSupport::all()
        }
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
        v.transact(&self.reader, |v| {
            v.do_overwrite(node.0, data, len, times, progress)
        })
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let mut v = self.lock();
        v.transact(&self.reader, |v| {
            v.do_rename(node.0, new_parent.0, new_name)
        })
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        let mut v = self.lock();
        v.transact(&self.reader, |v| v.do_remove(node.0))
    }

    /// One item at a time: replacing the permissions of everything below a
    /// folder is a walk with progress, which the caller runs.
    fn set_security(&self, node: NodeId, descriptor: &[u8], apply: ApplySecurity) -> Result<()> {
        if apply == ApplySecurity::ThisItemAndInheritors
            && self.read().metadata(node)?.kind == NodeKind::Directory
        {
            return Err(Error::unsupported(
                "the items below are changed one at a time",
            ));
        }
        let mut v = self.lock();
        v.transact(&self.reader, |v| v.do_set_security(node.0, descriptor))
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        self.lock().check_name(parent.0, name)
    }

    fn close(&self) -> Result<()> {
        self.lock().close()
    }
}
