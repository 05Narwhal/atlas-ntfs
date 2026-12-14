// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Passing a folder's permissions on to what is already below it (design
//! §7.4). NTFS itself changes one item at a time: the walk Windows runs in
//! `SetNamedSecurityInfo` ("automatic propagation") and in "Replace all
//! child object permission entries" is this one.

use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    ApplySecurity, DirBatch, DirProgress, FileSystem, FileSystemWrite, NodeId, NodeKind,
};

use super::inherit::{inherit, reinherit};
use super::write::{FIRST_USER, ROOT};
use super::{Acl, AclSlot, Descriptor, control};

/// What happens to the entries a child already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Below {
    /// The child keeps its own entries and takes the inherited ones again; a
    /// child that inherits nothing (protected) is left, with what is in it.
    Propagate,
    /// The child's own entries go and inheritance is turned back on, a
    /// protected child included. Its owner and group stay.
    Replace,
}

/// What the walk has done so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BelowReport {
    /// Items given new permissions.
    pub changed: u64,
    /// Items that already had what they would get.
    pub unchanged: u64,
    /// Items left as they were because they could not be read or changed, or
    /// would have been left with no permissions at all (a folder among them
    /// is not entered), and folders that could not be listed to the end.
    pub skipped: u64,
    /// `progress` stopped the walk.
    pub cancelled: bool,
}

/// What `child` gets below `parent`. `None` when it would be left with an
/// empty list where it had entries: nobody could then open it.
fn child_of(
    child: &Descriptor,
    parent: &Descriptor,
    is_folder: bool,
    mode: Below,
) -> Option<Descriptor> {
    let mut base = child.clone();
    match mode {
        // A list that is absent or null already lets everyone in; adding
        // inherited entries would shut them out.
        Below::Propagate if !matches!(child.dacl, AclSlot::Acl(_)) => return Some(base),
        Below::Propagate => {}
        Below::Replace => {
            base.control &= !control::DACL_PROTECTED;
            base.dacl = AclSlot::Acl(Acl::new(Vec::new()));
        }
    }
    let new = reinherit(&base, parent, is_folder);
    let empty = |d: &Descriptor| d.dacl.acl().is_some_and(|a| a.aces.is_empty());
    if empty(&new) && (mode == Below::Replace || !empty(child)) {
        return None;
    }
    Some(new)
}

fn descriptor_of(fs: &dyn FileSystem, node: NodeId) -> Option<Descriptor> {
    let raw = fs.security(node).ok()??;
    Descriptor::parse(&raw).ok()
}

/// What `set_security` refuses as the volume's own: left alone, not entered.
fn is_system(dir: NodeId, node: NodeId, name: &str) -> bool {
    (node.0 < FIRST_USER && node.0 != ROOT)
        || (dir.0 == ROOT && name.eq_ignore_ascii_case("System Volume Information"))
}

/// The entries of `dir` that are not the volume's own, and whether the
/// listing ran to its end.
fn entries(fs: &dyn FileSystem, dir: NodeId) -> (Vec<(NodeId, NodeKind)>, bool) {
    let mut out = Vec::new();
    let Ok(mut stream) = fs.read_dir(dir) else {
        return (out, false);
    };
    let mut batch = DirBatch::default();
    loop {
        let step = stream.next_batch(&mut batch, 1024);
        out.extend(
            batch
                .iter()
                .filter(|e| !is_system(dir, e.node, e.name))
                .map(|e| (e.node, e.kind)),
        );
        batch.clear();
        match step {
            Ok(DirProgress::More) => {}
            Ok(DirProgress::Done) => return (out, true),
            Err(_) => return (out, false),
        }
    }
}

/// Gives `folder` the permissions `descriptor` and everything below it what
/// follows from them. `reader` and `writer` are the same mounted volume;
/// what `reader` still shows of the folder does not matter. The volume's own
/// items are left alone.
///
/// Items are written in groups, so a cancel or a crash leaves a volume where
/// some items have the new permissions and the rest the old ones. Links and
/// junctions are changed themselves and never followed; every item is
/// visited once, whatever the tree claims.
///
/// # Errors
///
/// `NotADirectory`; `Corrupt` or `Unsupported` for a `descriptor` that
/// cannot be read, or `Replace` with one that passes nothing on; and any
/// refusal or failure while writing, which stops the walk (what was not yet
/// written to the volume is then dropped).
pub fn apply_below(
    reader: &dyn FileSystem,
    writer: &dyn FileSystemWrite,
    folder: NodeId,
    descriptor: &[u8],
    mode: Below,
    progress: &mut dyn FnMut(&BelowReport) -> ControlFlow<()>,
) -> Result<BelowReport> {
    if reader.metadata(folder)?.kind != NodeKind::Directory {
        return Err(Error::NotADirectory { node: folder.0 });
    }
    let top = Descriptor::parse(descriptor)?;
    if mode == Below::Replace && (inherit(&top, false).is_none() || inherit(&top, true).is_none()) {
        return Err(Error::unsupported(
            "these permissions include nothing that items inside would inherit",
        ));
    }
    let top = Arc::new(top);
    let mut report = BelowReport::default();
    writer.batch(&mut |w| {
        w.set_security(folder, descriptor, ApplySecurity::ThisItem)?;
        let mut seen = HashSet::from([folder.0]);
        let mut stack = vec![(folder, Arc::clone(&top))];
        while let Some((dir, parent)) = stack.pop() {
            let (children, whole) = entries(reader, dir);
            if !whole {
                report.skipped = report.skipped.saturating_add(1);
            }
            for (node, kind) in children {
                if !seen.insert(node.0) {
                    continue;
                }
                let is_folder = kind == NodeKind::Directory;
                let old = descriptor_of(reader, node);
                let new = old
                    .as_ref()
                    .and_then(|o| child_of(o, &parent, is_folder, mode));
                let done = match (old, new) {
                    (Some(old), Some(new)) if old == new => {
                        report.unchanged = report.unchanged.saturating_add(1);
                        Some(new)
                    }
                    (Some(_), Some(new)) if let Ok(bytes) = new.to_bytes() => {
                        // A failure here may have dropped the staged group, or
                        // the volume takes no more writes: nothing after it
                        // can be counted.
                        w.set_security(node, &bytes, ApplySecurity::ThisItem)?;
                        report.changed = report.changed.saturating_add(1);
                        Some(new)
                    }
                    _ => {
                        report.skipped = report.skipped.saturating_add(1);
                        None
                    }
                };
                if let Some(d) = done {
                    let closed =
                        mode == Below::Propagate && d.control & control::DACL_PROTECTED != 0;
                    if is_folder && !closed {
                        stack.push((node, Arc::new(d)));
                    }
                }
                if progress(&report).is_break() {
                    report.cancelled = true;
                    return Ok(());
                }
            }
        }
        Ok(())
    })?;
    Ok(report)
}
